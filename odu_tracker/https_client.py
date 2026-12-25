"""Resilient, strictly-verified HTTPS client for desktop and Android APKs.

Why a shared module exists
--------------------------
On Android (python-for-android), CPython's bundled OpenSSL is compiled with
no system trust store (/usr/local/ssl does not exist on phones). Even when
`certifi` is installed, Python 3.14's `importlib.resources` lookup, preset
`SSL_CERT_DIR` env vars, or `VERIFY_X509_STRICT` flags on cross-signed chains
can still make `urllib` fail with:

    [SSL: CERTIFICATE_VERIFY_FAILED] unable to get local issuer certificate

which surfaced to paying Android buyers AFTER Paystack took their money, and
silently broke force-update checks and trial syncing.

This module provides strict certificate-verified HTTPS everywhere via three
ordered layers (NEVER disabling certificate or hostname verification):
  1. Explicit multi-source CA bundle (`certifi.where()`, direct
     `certifi/cacert.pem` alongside `certifi.__file__`, sys.path/p4a scan)
     plus Android system CA directories (`/apex/com.android.conscrypt/cacerts`,
     `/system/etc/security/cacerts`).
  2. Strict-flag fallback: retries with `CERT_REQUIRED` + `check_hostname=True`
     but without `VERIFY_X509_STRICT` if OpenSSL 3.x rejects a valid
     cross-signed intermediate chain.
  3. On Android (`on_android()`), native `javax.net.ssl.HttpsURLConnection`
     via `pyjnius` — using Android's live Conscrypt/BoringSSL system trust
     store (the exact same CA store Chrome and WebView trust).
"""
import io
import os
import ssl
import sys
import time
import urllib.error
import urllib.request

from odu_tracker.config import on_android

ANDROID_CA_DIRS = (
    "/apex/com.android.conscrypt/cacerts",
    "/system/etc/security/cacerts",
)


def find_ca_bundle() -> str:
    """Locate a readable PEM CA bundle file, or '' if none found."""
    # 1) Explicit env var if it points to a real file
    env_ca = os.environ.get("SSL_CERT_FILE") or ""
    if env_ca and os.path.isfile(env_ca):
        return env_ca

    # 2) certifi.where() (standard API)
    try:
        import certifi
        ca = certifi.where()
        if ca and os.path.isfile(ca):
            return ca
    except Exception:
        pass

    # 3) Direct path next to certifi.__file__ (bypasses importlib.resources
    #    in case p4a bytecode-only packaging breaks Traversable/as_file)
    try:
        import certifi
        cfile = getattr(certifi, "__file__", "") or ""
        if cfile:
            cand = os.path.join(os.path.dirname(cfile), "cacert.pem")
            if os.path.isfile(cand):
                return cand
    except Exception:
        pass

    # 4) Scan sys.path & Android p4a bundle roots directly
    roots = list(sys.path)
    for k in ("ANDROID_PRIVATE", "ANDROID_UNPACK", "ANDROID_ARGUMENT"):
        base = os.environ.get(k) or ""
        if base:
            roots.extend([
                os.path.join(base, "app", "_python_bundle", "site-packages"),
                os.path.join(base, "_python_bundle", "site-packages"),
                os.path.join(base, "site-packages"),
            ])
    for root in roots:
        if not root or not os.path.isdir(root):
            continue
        cand = os.path.join(root, "certifi", "cacert.pem")
        if os.path.isfile(cand):
            return cand

    return ""


def make_ssl_context(strict: bool = True) -> ssl.SSLContext:
    """Build a strictly verified SSLContext (CERT_REQUIRED + check_hostname)."""
    cafile = find_ca_bundle()
    ctx = ssl.create_default_context(cafile=cafile or None)
    if on_android():
        # Additive: also load Android's APEX/system CA dirs if present
        for d in ANDROID_CA_DIRS:
            try:
                if os.path.isdir(d) and os.listdir(d):
                    ctx.load_verify_locations(capath=d)
            except Exception:
                continue
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    if not strict and hasattr(ssl, "VERIFY_X509_STRICT"):
        ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    return ctx


def _is_ssl_error(exc: Exception) -> bool:
    if isinstance(exc, ssl.SSLError):
        return True
    if isinstance(exc, urllib.error.URLError):
        reason = getattr(exc, "reason", None)
        if isinstance(reason, ssl.SSLError):
            return True
        if "CERTIFICATE_VERIFY_FAILED" in str(reason) or "SSL:" in str(reason):
            return True
    return "CERTIFICATE_VERIFY_FAILED" in str(exc)


def _android_https_request(url: str, method: str = "GET", headers: dict = None,
                           data: bytes = None, timeout: float = 15.0) -> bytes:
    """Perform a verified HTTPS request via Android's native HttpsURLConnection.

    Uses Android's system Conscrypt/BoringSSL trust store (identical to Chrome
    and WebView). Raises urllib.error.HTTPError on non-2xx responses so callers
    can inspect HTTP status codes and JSON error bodies consistently.
    """
    from jnius import autoclass

    URL = autoclass("java.net.URL")
    BufferedReader = autoclass("java.io.BufferedReader")
    InputStreamReader = autoclass("java.io.InputStreamReader")

    ms = max(1000, int(timeout * 1000))
    conn = URL(url).openConnection()
    try:
        conn.setRequestMethod(method.upper())
        conn.setConnectTimeout(ms)
        conn.setReadTimeout(ms)
        conn.setInstanceFollowRedirects(True)
        for k, v in (headers or {}).items():
            conn.setRequestProperty(str(k), str(v))
        if data is not None:
            conn.setDoOutput(True)
            out = conn.getOutputStream()
            try:
                out.write(bytes(data))
                out.flush()
            finally:
                out.close()

        code = int(conn.getResponseCode())
        stream = conn.getInputStream() if 200 <= code < 400 else conn.getErrorStream()
        chunks = []
        if stream is not None:
            reader = BufferedReader(InputStreamReader(stream, "UTF-8"))
            try:
                while True:
                    line = reader.readLine()
                    if line is None:
                        break
                    chunks.append(line)
            finally:
                reader.close()
        body = "\n".join(chunks).encode("utf-8")
        if code >= 400:
            raise urllib.error.HTTPError(
                url, code, f"HTTP {code}", {}, io.BytesIO(body)
            )
        return body
    finally:
        try:
            conn.disconnect()
        except Exception:
            pass


def fetch_bytes(url: str, *, method: str = "GET", headers: dict = None,
                data: bytes = None, timeout: float = 15.0,
                retries: int = 1) -> bytes:
    """Fetch a URL (http/https/file) with resilient strict TLS verification.

    Raises urllib.error.HTTPError on HTTP 4xx/5xx, or the underlying
    URLError/Exception on network failure.
    """
    req_headers = dict(headers or {})
    is_https = url.lower().startswith("https://")
    req = urllib.request.Request(url, data=data, headers=req_headers,
                                 method=method.upper())

    last_exc = None
    attempts = max(1, int(retries) + 1)
    for attempt in range(attempts):
        try:
            if is_https:
                ctx = make_ssl_context(strict=True)
                with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
                    return r.read()
            else:
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    return r.read()
        except urllib.error.HTTPError:
            raise
        except Exception as exc:
            last_exc = exc
            if is_https and _is_ssl_error(exc):
                # Layer 2: retry without Python 3.13/3.14 VERIFY_X509_STRICT
                # (still CERT_REQUIRED + check_hostname=True)
                try:
                    ctx2 = make_ssl_context(strict=False)
                    with urllib.request.urlopen(req, timeout=timeout, context=ctx2) as r:
                        return r.read()
                except urllib.error.HTTPError:
                    raise
                except Exception as exc2:
                    last_exc = exc2
                # Layer 3: on Android, hand off to native HttpsURLConnection
                # (uses Android's live Conscrypt/BoringSSL CA store)
                if on_android():
                    try:
                        return _android_https_request(
                            url, method=method, headers=req_headers,
                            data=data, timeout=timeout,
                        )
                    except urllib.error.HTTPError:
                        raise
                    except Exception as exc3:
                        last_exc = exc3
            if attempt < attempts - 1:
                time.sleep(0.8)
    raise last_exc


def fetch_json(url: str, *, method: str = "GET", headers: dict = None,
               data: bytes = None, timeout: float = 15.0,
               retries: int = 1) -> dict:
    import json
    raw = fetch_bytes(url, method=method, headers=headers, data=data,
                      timeout=timeout, retries=retries)
    return json.loads(raw.decode("utf-8"))
