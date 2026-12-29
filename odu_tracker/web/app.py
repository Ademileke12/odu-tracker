"""Flask application: dashboard UI + JSON API.

Session handling:
  * the dashboard itself is protected by the router admin password
    (what the user types on first run validates against the real router)
  * the router client keeps its own session with the device
"""
import json
import os
import sys
import threading
import time

from flask import Flask, jsonify, request, session, send_from_directory

from odu_tracker import store
from odu_tracker.config import Config, on_android
from odu_tracker import dns_proxy as _dp
from odu_tracker import portal as _portal
from odu_tracker.poller import Poller
from odu_tracker.router import (OduRouter, RouterError, LoginLocked,
                                open_router, probe_kind, probe_gateways)
from odu_tracker.security import normalize_mac
from odu_tracker import voucher
from odu_tracker import license as voucher_license
from odu_tracker import app_license
from odu_tracker import paystack
from odu_tracker import trial as app_trial
import os

def _resolve_static_dir():
    """Dev: <pkg>/web/static. Frozen (PyInstaller): bundled under _MEIPASS."""
    here = os.path.dirname(os.path.abspath(__file__))
    cand = os.path.join(here, "static")
    if os.path.isdir(cand):
        return cand
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass and os.path.isdir(os.path.join(meipass, "static")):
        return os.path.join(meipass, "static")
    return cand


STATIC_DIR = _resolve_static_dir()


def create_app(cfg: Config, poller: Poller):
    app = Flask("odu_tracker", static_folder=STATIC_DIR)
    app.secret_key = cfg.session_secret
    app.json.sort_keys = False
    from datetime import timedelta
    app.config.update(
        SESSION_COOKIE_NAME="odu_session",
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_HTTPONLY=True,
        PERMANENT_SESSION_LIFETIME=timedelta(days=30),
        SEND_FILE_MAX_AGE_DEFAULT=0,   # always serve the newest UI
    )
    from odu_tracker.speedtest import SpeedTestRunner
    runner = SpeedTestRunner()
    voucher.init()          # voucher/claim tables (idempotent)
    voucher_license.init(cfg, store)   # grandfather prior voucher users

    # ------------------------------------------------------------------ ui
    @app.route("/")
    def index():
        return send_from_directory(os.path.join(STATIC_DIR), "index.html")

    @app.route("/mobile")
    def mobile():
        """Phone-first dashboard - what the Android app's WebView loads.
        Same APIs, thumb-sized UI (the desktop dashboard is unusable on a
        phone screen)."""
        return send_from_directory(os.path.join(STATIC_DIR), "mobile.html")

    # ------------------------------------------------------------- helpers
    # First /api/meta of each process performs the remote fetches (fresh
    # update policy + trial pinning) - that call IS the app's boot; every
    # later call reuses the stored answers (no network in the hot path).
    _boot = {"refreshed": False}

    def require_auth(fn):
        from functools import wraps
        @wraps(fn)
        def wrapper(*args, **kwargs):
            # Force-update gate applies even to already-logged-in sessions
            upd = voucher_license.update_gate(cfg)
            if upd.get("required"):
                return jsonify({"error": "update_required", "update": upd}), 426
            if not session.get("auth"):
                return jsonify({"error": "auth_required"}), 401
            if not app_license.is_paid(cfg) and not app_trial.active(cfg):
                body = app_license.status(cfg)
                body["error"] = "paid_required"
                body["trial"] = app_trial.state(cfg)
                return jsonify(body), 403
            return fn(*args, **kwargs)
        return wrapper

    def require_license(fn):
        """Paid-feature gate: the Voucher endpoints answer 403 with the
        device code + contacts until a valid unlock code was entered.
        v1.5.0: the ₦2,500 base unlock INCLUDES vouchers - one payment
        opens everything; a separately-sold voucher code still counts
        (codes sold before v1.5.0 keep working)."""
        from functools import wraps
        @wraps(fn)
        def wrapper(*args, **kwargs):
            if (app_license.is_paid(cfg) or voucher_license.is_unlocked(cfg)
                    or app_trial.active(cfg)):
                return fn(*args, **kwargs)
            return jsonify({
                "locked": True,
                "error": "voucher_locked",
                "device_code": voucher_license.device_code(),
                "contact_email": voucher_license.CONTACT_EMAIL,
                "contact_tiktok": voucher_license.CONTACT_TIKTOK,
            }), 403
        return wrapper

    # ---------------------------------------------------------------- auth
    @app.post("/api/login")
    def login():
        pw = (request.json or {}).get("password", "")
        remember = bool((request.json or {}).get("remember", True))
        if not pw:
            return jsonify({"error": "password required"}), 400

        def _open():
            return open_router(ip=cfg.get("router_ip"),
                               username=cfg.get("router_username") or "admin",
                               password=pw,
                               timeout=8,
                               kind=cfg.get("router_kind") or "")

        # Fast gateway check first: if no router is reachable on LAN at all,
        # fail fast with a clear Wi-Fi message instead of hanging Waitress
        # threads for 40+ seconds (which made Android report "engine not reachable").
        tcp_ok, _sup, _k, active_ip = _odu_probe(timeout=1.5, scan=True)
        if not tcp_ok:
            return jsonify({
                "error": f"Cannot reach router at {active_ip}, make sure you are connected to your ODU Wi-Fi.",
            }), 503

        probe = _open()
        try:
            probe.login(pw)
        except LoginLocked as exc:
            return jsonify({"error": f"router login locked ({exc.seconds_left}s left)"}), 429
        except Exception as exc:
            # A reachable gateway that won't log in may be the OTHER
            # platform: clear stored kind, re-fingerprint quickly (no full subnet rescan), retry once.
            old_kind = cfg.get("router_kind") or ""
            cfg.set("router_kind", "")
            _odu_probe(timeout=1.5, scan=False)
            if not (cfg.get("router_kind") or ""):
                cfg.set("router_kind", old_kind)   # nothing better found
            retry = _open()
            if getattr(retry, "kind", "") != getattr(probe, "kind", ""):
                try:
                    retry.login(pw)
                except Exception as exc2:
                    return jsonify({"error": str(exc2)}), 401
                probe = retry
            else:
                msg = str(exc)
                if "Non-JSON response" in msg or "did not provide a login token" in msg:
                    return jsonify({
                        "error": "This router model isn't supported yet. Tap 'Send Router Info' below so we can add support.",
                        "raw_error": msg[:160],
                        "unsupported_router": True,
                    }), 401
                return jsonify({"error": msg}), 401
        # success: store, start poller
        cfg.password = pw
        cfg.set("setup_done", True)
        if getattr(probe, "kind", "") and probe.kind != (cfg.get("router_kind") or ""):
            cfg.set("router_kind", probe.kind)   # remember ZLT vs ZTE
        poller.update_router_creds(password=pw, router=probe)
        poller.start()
        session["auth"] = True
        session.permanent = remember          # persistent cookie => no re-login
        # The router has just been probed for what it can actually enforce
        # (OduRouter._probe_features). /api/meta only sees the poller's own
        # router and that login is still running in its thread, so the probe
        # result travels with the login response instead.
        return jsonify({
            "ok": True,
            "features": getattr(probe, "features", None),
            "router_kind": cfg.get("router_kind") or "",
        })

    @app.post("/api/logout")
    @require_auth
    def logout_ui():
        session.pop("auth", None)
        return jsonify({"ok": True})

    @app.post("/api/router/diagnose")
    def router_diagnose():
        """Scan the connected router's PUBLIC web UI (HTML + JS bundles, zero
        passwords) to extract API endpoints and auth snippets for adding support
        for new router models like MTN PT10."""
        import re as _re
        import urllib.parse as _up
        import requests as _req

        ip = str((request.get_json(silent=True) or {}).get("ip")
                 or cfg.get("router_ip") or "192.168.0.1").strip()
        if not _re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", ip):
            return jsonify({"ok": False, "error": "invalid router IP"}), 400
        base = f"http://{ip}"
        sess = _req.Session()
        sess.headers.update({"User-Agent": "ODU-Tracker-Diag/1.0", "Connection": "close"})

        info = {
            "ip": ip,
            "version": __import__("odu_tracker").__version__,
            "status": None,
            "server": "",
            "title": "",
            "final_url": "",
            "scripts": [],
            "xml_calls": [],
            "endpoints": [],
            "auth_snippets": [],
            "root_preview": "",
            "error": "",
        }
        try:
            r = sess.get(base + "/", timeout=6, allow_redirects=True)
            info["status"] = r.status_code
            info["server"] = r.headers.get("Server") or ""
            info["final_url"] = r.url
            html = r.text or ""
            m_title = _re.search(r"<title[^>]*>(.*?)</title>", html, _re.I | _re.S)
            if m_title:
                info["title"] = _re.sub(r"\s+", " ", m_title.group(1)).strip()[:80]

            # Collect HTML pages to inspect: root + any meta/JS redirect + common entry pages
            pages = [(r.url, html)]
            seen_urls = {r.url}
            for pat in (
                r'<meta[^>]+http-equiv=["\']?refresh["\']?[^>]+url=([^"\'\s>]+)',
                r'(?:window\.)?location(?:\.href)?\s*=\s*["\']([^"\']+\.html?[^"\']*)["\']',
                r'<iframe[^>]+src=["\']([^"\']+)["\']',
            ):
                for target in _re.findall(pat, html, _re.I):
                    u = _up.urljoin(r.url, target.strip())
                    if u not in seen_urls and ip in u:
                        seen_urls.add(u)
                        try:
                            pr = sess.get(u, timeout=4)
                            if pr.ok and pr.text and pr.text != html:
                                pages.append((pr.url, pr.text))
                        except Exception:
                            pass
            for cand in ("/index.html", "/login.html", "/main.html", "/home.html"):
                u = base + cand
                if u in seen_urls:
                    continue
                try:
                    pr = sess.get(u, timeout=3)
                    if pr.ok and pr.text and pr.text != html and "<html" in pr.text.lower():
                        seen_urls.add(u)
                        pages.append((pr.url, pr.text))
                except Exception:
                    pass

            # Extract script & modulepreload URLs across all discovered HTML pages
            skip_kw = ("vendor", "jquery", "bootstrap", "echarts", "chart", "lodash", "moment", "polyfill", "vue", "react", "angular", "element-ui")
            all_scripts = []
            for purl, phtml in pages:
                for s in _re.findall(r'<script[^>]+src\s*=\s*["\']?([^"\'\s>]+)', phtml, _re.I):
                    u = _up.urljoin(purl, s)
                    if ip in u and u not in all_scripts:
                        all_scripts.append(u)
                for s in _re.findall(r'<link[^>]+href\s*=\s*["\']?([^"\'\s>]+\.js[^"\'\s>]*)', phtml, _re.I):
                    u = _up.urljoin(purl, s)
                    if ip in u and u not in all_scripts:
                        all_scripts.append(u)

            picked = [u for u in all_scripts if not any(k in u.lower() for k in skip_kw)]
            if not picked:
                picked = all_scripts[:6]
            info["scripts"] = [p.replace(base, "") for p in picked[:10]]

            # Scan HTML + JS bundles for XML/JSON API endpoints, dataapi.xml calls, and login/auth snippets
            xml_re = _re.compile(r'["\'`]([^"\'`\s<>]*?(?:dataapi\.xml|_pull_leaf|_push_leaf)[^"\'`\s<>]{0,140})["\'`]', _re.I)
            ep_re = _re.compile(
                r'["\'`](/?(?:api|goform|cgi-bin|ubus|boaform|reqproc|action|webapi|jrd|service|login|auth|dataapi)[/A-Za-z0-9_.\-?=&]{1,90})["\'`]',
                _re.I,
            )
            auth_re = _re.compile(
                r'(?:dataapi\.xml|_pull_leaf|login|passwd|password|sha256|md5|encrypt|token)[^;\n]{0,140}(?:post|get|fetch|axios|ajax|xml|cgi|goform|api|login|cmd)',
                _re.I,
            )
            found_xml = set()
            found_eps = set()
            snippets = []

            def _scan_text(txt):
                for m in xml_re.findall(txt):
                    found_xml.add(m[:140])
                for m in ep_re.findall(txt):
                    low = m.lower()
                    if not any(low.endswith(ext) for ext in (".js", ".css", ".png", ".svg", ".ico", ".woff", ".woff2", ".jpg", ".gif")):
                        found_eps.add(m[:100])
                if len(snippets) < 5:
                    for m in auth_re.finditer(txt):
                        start = max(0, m.start() - 50)
                        end = min(len(txt), m.end() + 140)
                        sn = _re.sub(r"\s+", " ", txt[start:end]).strip()
                        if sn and sn not in snippets:
                            snippets.append(sn[:240])
                            if len(snippets) >= 5:
                                break

            for _, phtml in pages:
                _scan_text(phtml)
            for js_url in picked[:8]:
                try:
                    jr = sess.get(js_url, timeout=6)
                    if jr.ok and jr.text:
                        _scan_text(jr.text[:1_800_000])
                except Exception:
                    continue

            info["xml_calls"] = sorted(found_xml)[:25]
            info["endpoints"] = sorted(found_eps)[:30]
            info["auth_snippets"] = snippets
            # Include safe form structure (action + field names only, zero values/passwords)
            try:
                from odu_tracker.router_pt10 import parse_login_page as _parse_pt10_form
                _f, _pk, _ = _parse_pt10_form(html)
                if _f:
                    info["form_meta"] = {
                        "id": _f.get("id") or "",
                        "action": _f.get("action") or "",
                        "fields": [i.get("name") or i.get("id") for i in _f.get("inputs", []) if i.get("name") or i.get("id")],
                        "has_pubkey": bool(_pk),
                    }
            except Exception:
                pass
            if not info["xml_calls"] and not info["endpoints"]:
                info["root_preview"] = _re.sub(r"\s+", " ", html).strip()[:700]
        except Exception as exc:
            info["error"] = str(exc)[:180]

        # Always attach live driver diagnostics even if GET / timed out or failed
        router_obj = getattr(poller, "router", None)
        if getattr(router_obj, "diag_summary", None):
            try:
                info["driver_diag"] = router_obj.diag_summary()
            except Exception:
                pass
        # On-demand safe PT10 menu & Throughput/Devices hex-ID inspection
        if getattr(router_obj, "deep_menu_diag", None) and getattr(router_obj, "logged_in", False):
            try:
                info["pt10_deep"] = router_obj.deep_menu_diag()
            except Exception as exc:
                info["pt10_deep_err"] = str(exc)[:120]

        lines = [
            f"ODU Tracker Router Diagnostic (v{info['version']})",
            f"IP: {info['ip']} | HTTP: {info['status']} | Server: {info['server'] or 'n/a'}",
            f"Title: {info['title'] or 'n/a'}",
        ]
        if info["error"]:
            lines.append(f"Error: {info['error']}")
        if info["scripts"]:
            lines.append("Scripts: " + ", ".join(info["scripts"][:8]))
        if info.get("form_meta"):
            fm = info["form_meta"]
            lines.append(
                f"Login form: id={fm['id']} action={fm['action']!r} "
                f"pubkey={fm['has_pubkey']} fields={','.join(fm['fields'][:10])}"
            )
        if info.get("driver_diag"):
            dd = info["driver_diag"]
            # Keep Driver diag compact; full menu/ID tables print below under PT10 deep
            slim_dd = {k: v for k, v in dd.items() if k not in ("visible_menu_map", "found_lists", "traffic_cands", "info_cands")}
            lines.append("Driver diag: " + str(slim_dd)[:700])
        if info.get("pt10_deep"):
            pd = info["pt10_deep"]
            if pd.get("visible_menu_map"):
                lines.append("PT10 visible menus: " + str(pd["visible_menu_map"])[:1200])
            if pd.get("safe_asp_read"):
                lines.append("PT10 safe pages: " + ", ".join(pd["safe_asp_read"][:10]))
            if pd.get("dev_lists") or pd.get("traffic_lists") or pd.get("bound_leaves"):
                lines.append(
                    f"PT10 bound: dev={pd.get('dev_lists')} traffic={pd.get('traffic_lists')} leaves={pd.get('bound_leaves')}"
                )
            if pd.get("found_lists"):
                lines.append("PT10 lists: " + str(pd["found_lists"])[:700])
            if pd.get("traffic_cands"):
                lines.append("PT10 traffic cands: " + str(pd["traffic_cands"])[:550])
            if pd.get("info_cands"):
                lines.append("PT10 info cands: " + str(pd["info_cands"])[:400])
        if info.get("pt10_deep_err"):
            lines.append("PT10 deep err: " + info["pt10_deep_err"])
        # Skip boilerplate login/XML snippets when PT10 signal is already confirmed live
        has_pt10_live = bool((info.get("driver_diag") or {}).get("pt10_signal"))
        if not has_pt10_live:
            if info["xml_calls"]:
                lines.append("XML/DataAPI calls:\n- " + "\n- ".join(info["xml_calls"][:20]))
            if info["endpoints"]:
                lines.append("Endpoints:\n- " + "\n- ".join(info["endpoints"][:20]))
            if info["auth_snippets"]:
                lines.append("Auth snippets:\n" + "\n---\n".join(info["auth_snippets"][:4]))
            if info["root_preview"]:
                lines.append("Root HTML:\n" + info["root_preview"])
        report = "\n".join(lines)
        wa_url = "https://wa.me/2348118994701?text=" + _up.quote(report[:3500])
        return jsonify({
            "ok": not bool(info["error"]),
            "info": info,
            "report": report,
            "whatsapp_url": wa_url,
        })

    @app.post("/api/open-external")
    def open_external_url():
        """Open an allowlisted external URL in the phone's native app (WhatsApp /
        browser) via Android Intent so Android WebView does not trap or fail on
        wa.me / download links."""
        url = str((request.get_json(silent=True) or {}).get("url") or "").strip()
        allowed = (
            "https://wa.me/",
            "https://odu-tracker-site.vercel.app/",
            "https://github.com/Ademileke12/odu-tracker/",
        )
        if not any(url.startswith(p) for p in allowed):
            return jsonify({"ok": False, "opened": False, "error": "url not allowed"}), 400
        if on_android():
            try:
                from jnius import autoclass
                Intent = autoclass("android.content.Intent")
                Uri = autoclass("android.net.Uri")
                Activity = autoclass("org.kivy.android.PythonActivity").mActivity
                intent = Intent(Intent.ACTION_VIEW, Uri.parse(url))
                intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                Activity.startActivity(intent)
                return jsonify({"ok": True, "opened": True})
            except Exception as exc:
                return jsonify({"ok": False, "opened": False, "error": str(exc)[:120]})
        return jsonify({"ok": True, "opened": False})

    # ------------------------------------------------ ODU presence probe
    def _feat(name) -> bool:
        """Current router's capability flag (poller.router.features).
        Missing flags default True so test doubles keep old behavior."""
        return bool(getattr(getattr(poller, "router", None), "features",
                            {}).get(name, True))

    def _no_feat(name):
        return jsonify({
            "ok": False,
            "error": f"not available on this router ({name} needs the ODU's "
                     "MAC gate - FibreX and Airtel ODU routers are "
                     "monitor-only)",
        }), 501

    def _odu_probe(ip=None, timeout=2.5, scan=True):
        """(tcp_ok, supported, kind, ip) - is the router at the configured
        address up, and does it speak ZLT (ODU) or ZTE LuQUID (FibreX class)?

        `supported` is True for either known platform: the UI's
        "no ODU found" screen must not fire on a working FibreX gateway.
        When the configured address is dead (or answers nothing the app
        recognizes), the likely gateway addresses - this machine's own
        subnet plus the usual vendor defaults - are scanned, and a newly
        found gateway is ADOPTED (router_ip / router_kind updated), so a
        FibreX box at 192.168.1.1 is picked up on a machine that shipped
        expecting the ODU's 192.168.0.1. The scan only runs when the
        configured address did not already identify, so a working setup
        never moves.
        """
        ip = ip or cfg.get("router_ip")
        import socket as _s
        try:
            s = _s.create_connection((ip, 80), timeout=timeout)
            s.close()
        except OSError:
            if scan:
                try:
                    fip, fkind = probe_gateways(timeout=1.0, configured=ip)
                except Exception:
                    fip, fkind = "", ""
                if fkind in ("zlt", "zte", "pt10"):
                    if fip and fip != ip:
                        cfg.set("router_ip", fip)
                    if fkind != (cfg.get("router_kind") or ""):
                        cfg.set("router_kind", fkind)
                    return True, True, fkind, fip
            return False, False, "", ip
        known = cfg.get("router_kind") or ""
        try:
            tcp_ok, kind = probe_kind(ip, timeout=timeout, known=known)
        except Exception:
            tcp_ok, kind = True, ""
        if kind in ("zlt", "zte", "pt10"):
            if kind != known:
                cfg.set("router_kind", kind)   # corrected by a fresh probe
            return tcp_ok, True, kind, ip
        if scan:
            # reachable but unidentified - rescan (also corrects a stale
            # stored kind on this same address)
            try:
                fip, fkind = probe_gateways(timeout=1.0, configured=ip)
            except Exception:
                fip, fkind = "", ""
            if fkind in ("zlt", "zte", "pt10"):
                if fip and fip != ip:
                    cfg.set("router_ip", fip)
                if fkind != (cfg.get("router_kind") or ""):
                    cfg.set("router_kind", fkind)
                return True, True, fkind, fip
        return tcp_ok, False, kind, ip

    @app.get("/api/check")
    def check_conn():
        tcp_ok, odu, kind, ip = _odu_probe()
        return jsonify({"reachable": tcp_ok, "odu": odu, "kind": kind,
                        "ip": ip, "configured_ip": cfg.get("router_ip")})

    @app.post("/api/updatecheck")
    def update_check():
        """The UPDATE REQUIRED screen's 'check again' button: force a
        fresh fetch of the remote policy and report the gate state.
        Public on purpose - it runs before login/paywall."""
        try:
            voucher_license.refresh_switch(cfg)
        except Exception:
            pass                       # offline: last known policy stays
        app_trial.refresh(cfg)          # never raises; unconfigured = no-op
        return jsonify({"ok": True,
                        "update": voucher_license.update_gate(cfg),
                        "trial": app_trial.state(cfg)})

    @app.get("/api/meta")
    def meta():
        """Used by the UI before auth: does a password exist?
           Boot with or without."""
        if not _boot["refreshed"]:
            # boot-fresh gates: pull the remote min_version policy and pin
            # the 24h trial BEFORE route() decides update/paywall/auth.
            # Only mark refreshed once the remote switch actually responds,
            # so a brief boot-time offline hiccup retries on the next poll.
            try:
                res = voucher_license.refresh_switch(cfg, timeout=6.0)
                if res is not None:
                    _boot["refreshed"] = True
            except Exception:
                pass
            app_trial.refresh(cfg, timeout=5.0)
        st = poller.status()
        lock = {"attempts_left": None, "lock_secs": None}
        reachable, is_odu, kind, _found_ip = _odu_probe(timeout=3)
        kind = kind or (cfg.get("router_kind") or "")
        if reachable and is_odu and kind == "zlt":
            try:
                probe = OduRouter(ip=cfg.get("router_ip"))
                resp = probe.build(232, "GET")   # unauthenticated handshake (safe)
                lock = {
                    "attempts_left": int(resp.get("buffer")) if resp.get("buffer") else None,
                    "lock_secs": int(resp.get("netx_login_time")) if resp.get("netx_login_time") else None,
                }
            except Exception:
                pass
        # Capability flags for the UI: vouchers/portal/blocking only exist on
        # ODU hardware with the MAC gate; a confirmed ZTE gateway is monitoring
        # only. Unknown kind ("" = fingerprint not run yet, or router offline)
        # keeps FULL features, matching _feat()'s missing-flag default: hiding
        # the enforcement UI from an ODU user who has not been fingerprinted
        # would be a regression, and the server-side _feat() gates still refuse
        # any command the connected router cannot actually perform.
        # A unit that HAS answered a login carries its own probe result, and
        # that wins: Airtel's firmware speaks the protocol but exposes no MAC
        # gate, so it reports monitor-only instead of offering buttons that
        # would do nothing.
        live = getattr(getattr(poller, "router", None), "features", None) or {}
        is_zlt = kind not in ("zte", "pt10")
        feats = {k: is_zlt and bool(live.get(k, True))
                 for k in ("zlt", "vouchers", "portal")}
        return jsonify({
            "setup_done": cfg.get("setup_done") and cfg.has_password,
            "authed": bool(session.get("auth")),
            "router_ip": cfg.get("router_ip"),
            "router_kind": kind,
            "features": feats,
            "poll_running": st["running"],
            "router_logged_in": st["logged_in"],
            "reachable": reachable,
            "odu": is_odu,
            "version": __import__("odu_tracker").__version__,
            "paid": app_license.is_paid(cfg),
            "price_label": app_license.PRICE_LABEL,
            # force-update gate from the remote policy (empty = never)
            "update": voucher_license.update_gate(cfg),
            # 24h trial state (active / ended / seconds left)
            "trial": app_trial.state(cfg),
            **lock,
        })

    # -------------------------------------------------------------- status
    @app.get("/api/status")
    @require_auth
    def status():
        st = poller.status()
        raw = store.q("SELECT body FROM raw_cache WHERE name='fast'", fetch="one")
        data = {}
        if raw:
            try:
                data = (json.loads(raw["body"]) or {})
            except json.JSONDecodeError:
                data = {}
        # This firmware returns FLAT payloads (no wrappers)
        sys_status = data.get("sys_status") or {}
        home = data.get("home_info") or {}
        runtime = data.get("runtime") or {}
        flow = data.get("flow") or data.get("flow_new") or {}
        battery = data.get("battery") or {}
        network = data.get("network") or {}
        usage_now = store.current_usage()
        day = store.day_start()
        rows = store.q("SELECT ts, used, unit FROM usage_samples WHERE ts>=? ORDER BY ts",
                       (day,))
        day_used = None
        if len(rows) >= 2:
            first, last = rows[0], rows[-1]
            if first["unit"] == last["unit"] and last["used"] >= first["used"]:
                day_used = round(last["used"] - first["used"], 2)
            else:
                # counter cleared mid-day (reboot/reset): total the monotonic
                # segments so Today keeps meaning something
                day_used = round(sum(
                    b["used"] - a["used"]
                    for a, b in zip(rows, rows[1:])
                    if a["unit"] == b["unit"] and b["used"] >= a["used"]), 2)

        # usage counted from the user's last manual reset (local baseline)
        base = store.setting_get("usage_baseline")
        since_reset = None
        if base:
            total_mb = None
            if flow.get("mon_download_flow"):
                try:
                    total_mb = float(flow.get("mon_download_flow"))
                except (TypeError, ValueError):
                    pass
            if total_mb is None and usage_now and usage_now.get("unit") == "GB":
                total_mb = usage_now["used"] * 1024.0
            if total_mb is not None:
                since_reset = {
                    "ts": base.get("ts"),
                    "gb": round(max(0.0, total_mb - float(base.get("total_mb") or 0)) / 1024.0, 2),
                }
        return jsonify({
            "now": time.time(),
            "poll": st,
            "sys": {
                "network_type_str": sys_status.get("network_type_str"),
                "signal_lvl": sys_status.get("signal_lvl"),
                "sim_status": sys_status.get("sim_status"),
                "network_operator": sys_status.get("network_operator"),
                "network_status": sys_status.get("network_status"),
                "board_type": sys_status.get("board_type") or runtime.get("board_type"),
                "idu_dev_type": sys_status.get("idu_dev_type"),
                "wired_link_list": sys_status.get("wired_link_list"),
            },
            "signal": {
                "rssi": home.get("RSSI") or home.get("rssi"),
                "rsrp": home.get("RSRP") or home.get("rsrp"),
                "rssi_5g": home.get("RSSI_5G") or home.get("rssi_5g"),
                "rsrp_5g": home.get("RSRP_5G") or home.get("rsrp_5g"),
            },
            "wan": {"wan_ip": home.get("wan_ip"), "uptime": home.get("uptime"),
                    "ssid24": home.get("ssid24"), "ssid58": home.get("ssid58"),
                    "lan_ip": home.get("lanIp"), "device_sn": home.get("device_sn"),
                    "fw": runtime.get("real_fwversion"), "cpuload": runtime.get("cpuload"),
                    "memory": runtime.get("memory")},
            "battery": battery,
            "network": network,
            "flow": {
                "total_mb": flow.get("mon_download_flow"),
                "down_mb": flow.get("dl_mon_flow"),
                "up_mb": flow.get("ul_mon_flow"),
                "limit_size": flow.get("limitSize"),
                "limit_unit": flow.get("flow_limit_unit"),
                "limit_switch": flow.get("limitSwitch"),
            },
            "usage": usage_now,
            "day_usage": day_used,
            "since_reset": since_reset,
            "budget": store.compute_budget_forecast(
                used_gb=(usage_now or {}).get("used"),
                day_used_gb=day_used,
                router_plan_gb=(usage_now or {}).get("total"),
            ),
            "rates": {"current": poller.current_rate,
                      "avg_hour": poller.avg_rate(3600),
                      "avg_10m": poller.avg_rate(600)},
        })

    # ------------------------------------------------------------ devices
    _GENERIC_HOSTS = frozenset({
        "", "unknown", "unknown device", "device", "(random)", "random",
        "localhost", "none", "n/a", "-", "--", "*", "android", "iphone",
    })

    def _dedupe_devices(rows, online_set, hidden_set, now_ts):
        """Collapse duplicate device entries (case-variant MACs, stale IPs,
        and randomized-MAC repeats of the same hostname)."""
        prepared = []
        seen_mac = {}
        for r in rows:
            mac = normalize_mac(r.get("mac") or "") or (r.get("mac") or "").upper()
            if not mac or mac in hidden_set:
                continue
            item = dict(r)
            item["mac"] = mac
            item["online"] = mac in online_set
            item["age_days"] = round((now_ts - (item.get("first_seen") or now_ts)) / 86400.0, 1)
            item["riskreasons"] = json.loads(item.get("riskreasons") or "[]")
            item["duplicate_macs"] = []
            item["nickname"] = (item.get("nickname") or "").strip()
            item["category"] = (item.get("category") or "").strip()
            item["display_name"] = item["nickname"] or item.get("last_hostname") or "unknown"
            # auto-clear expired timed pause in view
            su = item.get("softcut_until")
            if item.get("softcut") and su and int(su) <= now_ts:
                store.set_softcut(mac, False)
                item["softcut"] = 0
                item["softcut_until"] = None
            sched = store.parse_schedule(item.get("schedule"))
            item["schedule"] = sched
            item["schedule_active"] = store.is_schedule_active(sched, now_ts)
            prev = seen_mac.get(mac)
            if prev is None:
                seen_mac[mac] = item
                prepared.append(item)
            else:
                if (item["online"], item.get("last_seen") or 0) > (prev["online"], prev.get("last_seen") or 0):
                    seen_mac[mac] = item
                    prepared[prepared.index(prev)] = item

        # Prefer online & most recently seen when deduplicating repeats
        prepared.sort(key=lambda x: (1 if x["online"] else 0, x.get("last_seen") or 0), reverse=True)
        by_ip = {}
        by_host = {}
        deduped = []
        for item in prepared:
            ip = (item.get("last_ip") or "").strip()
            host = (item.get("last_hostname") or "").strip().lower()
            host_is_specific = bool(host and host not in _GENERIC_HOSTS and len(host) >= 3)

            primary = None
            if ip and ip in by_ip:
                primary = by_ip[ip]
            elif host_is_specific and host in by_host:
                primary = by_host[host]

            if primary is not None:
                # Merge duplicate into the primary (online / newest) record
                if item["mac"] != primary["mac"] and item["mac"] not in primary["duplicate_macs"]:
                    primary["duplicate_macs"].append(item["mac"])
                if item.get("trusted") and not primary.get("trusted"):
                    primary["trusted"] = 1
                if item.get("softcut") and not primary.get("softcut"):
                    primary["softcut"] = 1
                if (item.get("first_seen") or now_ts) < (primary.get("first_seen") or now_ts):
                    primary["first_seen"] = item["first_seen"]
                    primary["age_days"] = round((now_ts - primary["first_seen"]) / 86400.0, 1)
                continue

            if ip:
                by_ip[ip] = item
            if host_is_specific:
                by_host[host] = item
            deduped.append(item)

        # Final display sort: online first, then risk score, then last seen
        deduped.sort(key=lambda x: (1 if x["online"] else 0, float(x.get("riskscore") or 0), x.get("last_seen") or 0), reverse=True)
        return deduped

    @app.get("/api/devices")
    @require_auth
    def devices():
        now_ts = store.now()
        online = {normalize_mac(m) or m.upper() for m in
                  store.online_macs(window=int(cfg.get("poll_interval", 15)) * 4)}
        hidden = store.hidden_macs()
        hosts = store.q(
            "SELECT d.*, "
            "  (SELECT detail FROM events WHERE events.mac=d.mac AND kind='new_device' "
            "   ORDER BY ts ASC LIMIT 1) AS first_event "
            "FROM devices d ORDER BY d.riskscore DESC, d.last_seen DESC")
        out = _dedupe_devices(hosts, online, hidden, now_ts)
        return jsonify({"devices": out, "count": len(out), "hidden_count": len(hidden)})

    @app.delete("/api/devices/<mac>")
    @require_auth
    def delete_device(mac):
        m = normalize_mac(mac)
        if not m:
            return jsonify({"error": "bad mac"}), 400
        body = request.get_json(silent=True) or {}
        extra = body.get("extra_macs") or []
        removed = store.hide_device(m, extra_macs=extra)
        store.exec("INSERT INTO events(ts, mac, kind, level, detail) VALUES(?,?,?,?,?)",
                   (store.now(), m, "device_remove", "info",
                    f"removed from device list ({len(removed)} MAC(s))"))
        return jsonify({"ok": True, "removed": removed})

    @app.post("/api/devices/restore")
    @require_auth
    def restore_devices():
        n = store.clear_hidden_devices()
        return jsonify({"ok": True, "restored": n})

    @app.post("/api/devices/clear")
    @require_auth
    def clear_all_devices():
        n = store.hide_all_devices()
        store.exec("INSERT INTO events(ts, kind, level, detail) VALUES(?,?,?,?)",
                   (store.now(), "device_clear_all", "warning",
                    f"removed all devices ({n})"))
        return jsonify({"ok": True, "removed": n})

    @app.post("/api/devices/<mac>/trust")
    @require_auth
    def trust(mac, ):
        m = normalize_mac(mac)
        if not m:
            return jsonify({"error": "bad mac"}), 400
        flagged = bool((request.json or {}).get("trusted", True))
        store.set_trust(m, flagged)
        state = "on" if flagged else "off"
        store.exec("INSERT INTO events(ts, mac, kind, level, detail) VALUES(?,?,?,?,?)",
                   (store.now(), m, "trust_change", "info", "trusted=" + state))
        return jsonify({"ok": True})

    @app.post("/api/devices/<mac>/profile")
    @require_auth
    def device_profile(mac):
        m = normalize_mac(mac)
        if not m:
            return jsonify({"error": "bad mac"}), 400
        body = request.json or {}
        nick = str(body.get("nickname") or "").strip()[:48]
        cat = str(body.get("category") or "").strip().lower()[:20]
        store.set_device_profile(m, nickname=nick, category=cat)
        return jsonify({"ok": True, "mac": m, "nickname": nick, "category": cat})

    @app.post("/api/devices/<mac>/schedule")
    @require_auth
    def device_schedule(mac):
        m = normalize_mac(mac)
        if not m:
            return jsonify({"error": "bad mac"}), 400
        body = request.json or {}
        sched = store.parse_schedule({
            "enabled": bool(body.get("enabled")),
            "start": body.get("start") or "22:00",
            "end": body.get("end") or "06:00",
        })
        store.set_device_schedule(m, sched)
        voucher.invalidate_softcut_cache()
        store.exec("INSERT INTO events(ts, mac, kind, level, detail) VALUES(?,?,?,?,?)",
                   (store.now(), m, "schedule_change", "info",
                    f"schedule={'ON ' + sched['start'] + '-' + sched['end'] if sched['enabled'] else 'OFF'}"))
        return jsonify({"ok": True, "mac": m, "schedule": sched,
                        "schedule_active": store.is_schedule_active(sched)})

    @app.post("/api/devices/<mac>/softcut")
    @require_auth
    def softcut(mac):
        """Manually soft cut (DNS hijack) a device, optionally for a timed duration.
        
        Soft cut keeps the device on WiFi but redirects all DNS to the portal.
        """
        m = normalize_mac(mac)
        if not m:
            return jsonify({"error": "bad mac"}), 400
        body = request.json or {}
        want = bool(body.get("softcut", True))
        if not _feat("portal"):
            return _no_feat("soft cut (captive portal)")
        until_ts = None
        dur_label = ""
        if want and body.get("duration_min"):
            dval = body.get("duration_min")
            if str(dval).lower() == "morning":
                import datetime as _dt
                now_dt = _dt.datetime.now()
                target = now_dt.replace(hour=6, minute=0, second=0, microsecond=0)
                if target <= now_dt:
                    target += _dt.timedelta(days=1)
                until_ts = int(target.timestamp())
                dur_label = " until 06:00"
            else:
                try:
                    mins = max(1, min(10080, int(dval)))
                    until_ts = store.now() + mins * 60
                    dur_label = f" for {mins}m"
                except (TypeError, ValueError):
                    until_ts = None
        store.set_softcut(m, want, until_ts=until_ts)
        voucher.invalidate_softcut_cache()  # apply immediately to DNS proxy
        state = ("yes" + dur_label) if want else "no"
        store.exec("INSERT INTO events(ts, mac, kind, level, detail) VALUES(?,?,?,?,?)",
                   (store.now(), m, "softcut_change", "warning",
                    f"manual soft cut={state} (DNS hijack)"))
        store.add_alert(
            "warning" if want else "info",
            f"Device soft cut {'ON' + dur_label if want else 'OFF'}",
            f"{m} {'redirected to portal' + dur_label if want else 'restored to normal DNS'}"
        )
        return jsonify({"ok": True, "softcut": want, "softcut_until": until_ts, "mac": m})

    # ----------------------------------------------- data budget & signal
    @app.get("/api/budget")
    @require_auth
    def budget_get():
        usage_now = store.current_usage() or {}
        ds = store.day_start()
        drows = store.q("SELECT used, unit FROM usage_samples WHERE ts>=? ORDER BY ts", (ds,))
        day_gb = 0.0
        if len(drows) >= 2 and drows[-1]["unit"] == drows[0]["unit"]:
            day_gb = max(0.0, float(drows[-1]["used"] or 0) - float(drows[0]["used"] or 0))
        return jsonify(store.compute_budget_forecast(
            used_gb=usage_now.get("used"),
            day_used_gb=day_gb,
            router_plan_gb=usage_now.get("total"),
        ))

    @app.post("/api/budget")
    @require_auth
    def budget_set():
        body = request.json or {}
        try:
            store.set_budget_config(body)
        except (TypeError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400
        return budget_get()

    @app.get("/api/signal")
    @require_auth
    def signal_get():
        hours = max(1, min(168, int(request.args.get("hours", 24))))
        raw = store.q("SELECT body FROM raw_cache WHERE name='fast'", fetch="one")
        net, hi = {}, {}
        if raw:
            try:
                snap = json.loads(raw["body"]) or {}
                net = snap.get("network") or {}
                hi = snap.get("home_info") or {}
            except Exception:
                pass
        def _num(v):
            try:
                s = str(v).replace("dBm", "").replace("dB", "").strip()
                return float(s) if s not in ("", "--", "None", "N/A") else None
            except Exception:
                return None
        rsrp = _num(net.get("rsrp") or net.get("lte_rsrp") or net.get("nr_rsrp") or hi.get("rsrp"))
        rsrq = _num(net.get("rsrq") or net.get("lte_rsrq") or net.get("nr_rsrq") or hi.get("rsrq"))
        sinr = _num(net.get("sinr") or net.get("lte_sinr") or net.get("nr_sinr") or hi.get("sinr"))
        lvl = _num(net.get("signal_level") or net.get("signal") or hi.get("signal_level"))
        ntype = str(net.get("network_type_str") or net.get("network_type") or hi.get("network_type") or "")
        op = str(net.get("operator") or hi.get("operator") or "")
        if rsrp is not None and (poller._peak_rsrp is None or rsrp > poller._peak_rsrp):
            poller._peak_rsrp = rsrp
        if rsrp is None:
            quality, tip = "unknown", "Waiting for router RSRP telemetry — make sure your ODU is connected."
        elif rsrp >= -80:
            quality, tip = "excellent", "Excellent signal! Your ODU is in an ideal spot for peak 5G/4G speeds."
        elif rsrp >= -90:
            quality, tip = "good", "Good signal. Minor height or angle adjustments may squeeze out extra speed."
        elif rsrp >= -100:
            quality, tip = "fair", "Fair signal. Try moving the ODU closer to a window or higher up facing the nearest mast."
        else:
            quality, tip = "poor", "Weak signal. Relocate the ODU outdoors or by an unobstructed window and rotate slowly while watching Peak Hold."
        return jsonify({
            "current": {
                "rsrp": rsrp, "rsrq": rsrq, "sinr": sinr,
                "level": int(lvl) if lvl is not None else None,
                "net_type": ntype, "operator": op,
                "band": str(net.get("band") or ""),
                "pci": str(net.get("pci") or ""),
                "arfcn": str(net.get("nr_arfcn") or net.get("arfcn") or ""),
                "lte_rsrp": _num(net.get("lte_rsrp")),
                "lte_rsrq": _num(net.get("lte_rsrq")),
                "lte_sinr": _num(net.get("lte_sinr")),
                "lte_arfcn": str(net.get("lte_arfcn") or ""),
                "conn_status": str(hi.get("network_status") or ""),
                "quality": quality, "tip": tip,
            },
            "peak_rsrp": poller._peak_rsrp,
            "series": store.signal_history(hours=hours),
            "outages": store.recent_outages(limit=30),
            "uptime_24h": store.uptime_pct(hours=24),
        })

    @app.post("/api/signal/peak/reset")
    @require_auth
    def signal_peak_reset():
        poller._peak_rsrp = None
        return jsonify({"ok": True})

    # -------------------------------------------------------------- usage
    @app.get("/api/usage")
    @require_auth
    def usage():
        if request.args.get("month"):
            return jsonify(usage_month_to_date())
        if request.args.get("since") == "install":
            # everything the poller has ever sampled: the window opens at
            # the first sample, i.e. roughly when the app was installed
            row = store.q("SELECT MIN(ts) t FROM usage_samples", fetch="one")
            first = row["t"] if row else None
            start = min(first, store.now()) if first is not None else store.now()
            hours = max(1, int(round((store.now() - start) / 3600)))
        else:
            hours = int(request.args.get("hours", 24))
            start = store.now() - hours * 3600
        rows = store.q("SELECT ts, used, unit FROM usage_samples WHERE ts>=? ORDER BY ts",
                       (start,))
        # deltas
        series = []
        prev = None
        for r in rows:
            if prev is not None and r["unit"] == prev["unit"] and r["used"] >= prev["used"]:
                series.append({"ts": r["ts"], "delta": round(r["used"] - prev["used"], 3),
                               "cum": r["used"], "unit": r["unit"]})
            prev = r
        return jsonify({"hours": hours, "since": start, "series": series})

    def bucket_rule(start, end):
        """(granularity, seconds per bucket) for a window: hours under two
        days, weeks past six weeks, days in between. A 24 h report wants
        24 bars; a multi-year "since install" card still wants bars you
        can read."""
        span = max(0.0, end - start)
        if span <= 2 * 86400:
            return "hour", 3600
        if span > 45 * 86400:
            return "week", 7 * 86400
        return "day", 86400

    def bucket_start(ts, gran):
        """Local start instant of the bucket that holds ts."""
        import datetime as dt
        d = dt.datetime.fromtimestamp(ts)
        if gran == "hour":
            return d.replace(minute=0, second=0, microsecond=0)
        if gran == "week":
            d -= dt.timedelta(days=d.weekday())
        return d.replace(hour=0, minute=0, second=0, microsecond=0)

    def usage_buckets(start, end, auto=False):
        """GB buckets in [start, end), resilient to counter resets.

        One bucketing rule shared by the month chart and the report card,
        so the dashboard and the shareable image can never disagree about
        how much data a period used. Day buckets by default (the month
        chart labels days of the month); auto=True picks the granularity
        from the window so the report's rolling ranges bucket sensibly.
        """
        gran, step = bucket_rule(start, end) if auto else ("day", 86400)
        rows = store.q("SELECT ts, used, unit FROM usage_samples "
                       "WHERE ts>=? AND ts<? ORDER BY ts", (start, end))
        by = {}
        prev = None
        for r in rows:
            if prev is not None and r["unit"] == prev["unit"] and r["used"] >= prev["used"]:
                k = bucket_start(prev["ts"], gran).timestamp()
                by[k] = by.get(k, 0.0) + (r["used"] - prev["used"])
            prev = r
        series = [{"ts": k, "delta": round(v, 2), "unit": "GB"}
                  for k, v in sorted(by.items())]
        return {"series": series, "first": rows[0]["ts"] if rows else None,
                "bucket": gran, "step": step}

    def usage_month_to_date():
        """Daily buckets for this calendar month, resilient to counter resets."""
        t = time.localtime()
        month_start = time.mktime((t.tm_year, t.tm_mon, 1, 0, 0, 0, 0, 0, -1))
        out = usage_buckets(month_start, time.time() + 1)
        out["month"] = True
        return out

    # ------------------------------------------------------- report card
    @app.get("/api/report")
    @require_auth
    def report():
        """Numbers behind the shareable report card.

        ?range= picks the window: a calendar month (the default, with
        ?month=YYYY-MM for a specific one) or a rolling 24 h / 7 d /
        3 weeks / since-install. Pure reads of tables the poller already
        fills, so the card costs no extra router traffic and collects
        nothing new. The image itself is drawn in the browser
        (static/report.js); this only answers "what were the numbers",
        which keeps rendering, fonts and theme choice on the client where
        they are free.
        """
        import calendar as _cal

        months = ("January", "February", "March", "April", "May", "June",
                  "July", "August", "September", "October", "November",
                  "December")
        t = time.localtime()
        y, m = t.tm_year, t.tm_mon
        parts = str(request.args.get("month") or "").split("-")
        if len(parts) == 2:                       # ?month=2026-11, junk ignored
            try:
                py, pm = int(parts[0]), int(parts[1])
                if 1970 <= py <= 2100 and 1 <= pm <= 12:
                    y, m = py, pm
            except ValueError:
                pass

        rng = str(request.args.get("range") or "month").strip().lower()
        if rng not in ("month", "24h", "7d", "21d", "install"):
            rng = "month"                         # junk reads as the default

        now = time.time()
        row0 = store.q("SELECT MIN(ts) t FROM usage_samples", fetch="one")
        install_ts = row0["t"] if row0 else None
        if rng == "month":
            start = time.mktime((y, m, 1, 0, 0, 0, 0, 0, -1))
            ny, nm = (y + 1, 1) if m == 12 else (y, m + 1)
            next_start = time.mktime((ny, nm, 1, 0, 0, 0, 0, 0, -1))
            end = min(next_start, now + 1)         # a finished month stops at its end
            days_in_month = _cal.monthrange(y, m)[1]
            if start > now:
                elapsed = 0                        # a future month is just empty
            elif next_start <= now:
                elapsed = days_in_month
            else:
                elapsed = t.tm_mday
            period = f"{y:04d}-{m:02d}"
            label = f"{months[m - 1]} {y}"
            short = f"{months[m - 1][:3].upper()} {y}"
        else:
            if rng == "install":
                start = install_ts if install_ts is not None else now
            else:
                start = now - {"24h": 24, "7d": 168, "21d": 504}[rng] * 3600
            start = min(start, now)                # keep the window sane
            end = now + 1
            days_in_month = None
            elapsed = max(1.0, round((end - start) / 86400, 1))
            period = rng
            label, short = {
                "24h": ("Last 24 hours", "24 HOURS"),
                "7d": ("Last 7 days", "7 DAYS"),
                "21d": ("Last 3 weeks", "3 WEEKS"),
                "install": ("Since install", "SINCE INSTALL"),
            }[rng]

        buck = usage_buckets(start, end, auto=(rng != "month"))
        series = buck["series"]
        used = round(sum(s["delta"] for s in series), 2)
        if rng == "month":
            bar_count = days_in_month
        else:
            ks = bucket_start(start, buck["bucket"]).timestamp()
            ke = bucket_start(end, buck["bucket"]).timestamp()
            bar_count = max(1, int(round((ke - ks) / buck["step"])) + 1)

        last = store.q("SELECT total, unit FROM usage_samples "
                       "ORDER BY ts DESC LIMIT 1", fetch="one")
        plan = None
        if last and last["total"] not in (None, ""):
            try:
                plan = float(last["total"])
            except (TypeError, ValueError):
                plan = None
        peak = max(series, key=lambda s: s["delta"]) if series else None

        def count(sql, args):
            row = store.q(sql, args, fetch="one")
            return int(row["n"] or 0) if row else 0

        seen = count("SELECT COUNT(DISTINCT mac) n FROM snapshots "
                     "WHERE ts>=? AND ts<?", (start, end))
        new_devs = count("SELECT COUNT(*) n FROM devices "
                         "WHERE first_seen>=? AND first_seen<?", (start, end))
        hits_total = count("SELECT COUNT(*) n FROM sites "
                           "WHERE ts>=? AND ts<?", (start, end))
        top_dev = store.q("SELECT s.mac AS mac, COUNT(*) AS n FROM sites s "
                          "WHERE s.ts>=? AND s.ts<? AND s.mac IS NOT NULL AND s.mac!='' "
                          "GROUP BY s.mac ORDER BY n DESC LIMIT 1",
                          (start, end), fetch="one")
        top_hostname = ""
        if top_dev:
            dev = store.q("SELECT last_hostname, vendor FROM devices WHERE mac=?",
                          (top_dev["mac"],), fetch="one")
            top_hostname = ((dev["last_hostname"] or "").strip() if dev else "")
        top_dom = store.q("SELECT domain, COUNT(*) AS n FROM sites "
                          "WHERE ts>=? AND ts<? AND domain IS NOT NULL AND domain!='' "
                          "GROUP BY domain ORDER BY n DESC LIMIT 1",
                          (start, end), fetch="one")
        issued = count("SELECT COUNT(*) n FROM vouchers "
                       "WHERE created_at>=? AND created_at<?", (start, end))
        claimed = count("SELECT COUNT(*) n FROM voucher_claims "
                        "WHERE claimed_at>=? AND claimed_at<?", (start, end))
        spd = store.q("SELECT AVG(down_mbps) AS d, AVG(up_mbps) AS u, "
                      "AVG(ping_ms) AS p, COUNT(*) AS n FROM speed_tests "
                      "WHERE ts>=? AND ts<? AND down_mbps IS NOT NULL",
                      (start, end), fetch="one")
        alerts_n = count("SELECT COUNT(*) n FROM alerts "
                         "WHERE ts>=? AND ts<?", (start, end))

        # the router's own month counter next to what the app tracked: a
        # fresh install sees a gap (the counter counts from before the app
        # existed), so the card carries both numbers instead of silently
        # picking one. The counter is monthly, so only the current month
        # can borrow it; a past month or a rolling window reports None.
        usage_now = store.current_usage()
        router_gb = None
        if (rng == "month" and (y, m) == (t.tm_year, t.tm_mon)
                and usage_now and usage_now.get("unit") == "GB"
                and usage_now.get("used") not in (None, "")):
            try:
                router_gb = round(float(usage_now["used"]), 2)
            except (TypeError, ValueError):
                router_gb = None
        before_gb = (round(max(0.0, router_gb - used), 2)
                     if router_gb is not None else None)

        hero_gb = router_gb if router_gb is not None else used
        pct = round(hero_gb / plan * 100.0, 1) if plan else None
        # straight-line projection from what the period has used so far; the
        # card shows it only as "on pace for", never as a promise
        forecast = (round(hero_gb / elapsed * days_in_month, 1)
                    if (rng == "month" and hero_gb and elapsed) else None)
        return jsonify({
            "period": period,
            "range": rng,
            "label": label,
            "short": short,
            "generated_at": int(now),
            "days_in_month": days_in_month,
            "elapsed_days": elapsed,
            "days_tracked": len(series),
            "first_tracked": buck["first"],
            "install_ts": install_ts,
            "bucket": buck["bucket"],
            "bar_count": bar_count,
            "window_start": int(start),
            "window_end": int(end),
            "usage": {"used_gb": used, "router_gb": router_gb,
                      "before_install_gb": before_gb,
                      "plan_gb": plan, "pct": pct,
                      "forecast_gb": forecast,
                      "peak": ({"ts": peak["ts"], "gb": peak["delta"]}
                               if peak else None),
                      "series": series},
            "devices": {"seen": seen, "new": new_devs},
            "top_device": ({"mac": top_dev["mac"],
                            "hostname": top_hostname,
                            "hits": int(top_dev["n"]),
                            "share": round(top_dev["n"] / hits_total, 3)
                            if hits_total else None}
                           if top_dev else None),
            "top_domain": ({"domain": top_dom["domain"],
                            "hits": int(top_dom["n"])} if top_dom else None),
            "vouchers": {"issued": issued, "claimed": claimed},
            "speed": ({"down": round(float(spd["d"] or 0), 1),
                       "up": round(float(spd["u"] or 0), 1),
                       "ping": round(float(spd["p"] or 0)),
                       "tests": int(spd["n"] or 0)}
                      if spd and spd["n"] else None),
            "alerts": alerts_n,
            "has_data": bool(series or seen or hits_total or issued
                             or (spd and spd["n"])),
        })

    # ------------------------------------------------------------- events
    @app.get("/api/events")
    @require_auth
    def events():
        kinds = request.args.get("kind")
        rows = store.recent_events(kind=kinds, limit=int(request.args.get("limit", 200)))
        return jsonify({"events": rows})

    @app.get("/api/alerts")
    @require_auth
    def alerts():
        return jsonify({"alerts": store.recent_alerts(200)})

    @app.post("/api/alerts/read")
    @require_auth
    def alerts_read():
        store.exec("UPDATE alerts SET read=1")
        return jsonify({"ok": True})

    # ------------------------------------------------------ sites + ranks
    @app.get("/api/sites")
    @require_auth
    def sites():
        hours = int(request.args.get("hours", 6))
        domain_rows = store.site_summary(hours=hours)
        client_rows = store.site_client_summary(hours=hours)
        # join client_ip -> device names/mac from DHCP inventory
        devs = {d["last_ip"]: d for d in
                store.q("SELECT mac, last_ip, last_hostname, nickname, vendor FROM devices")}
        for row in client_rows:
            d = devs.get(row["client_ip"])
            row["hostname"] = ((d["nickname"] or d["last_hostname"]) if d else "unknown device") or "unknown device"
            row["mac"] = d["mac"] if d else ""
        # per-device usage ranking (DNS activity; firmware keeps no per-IP bytes)
        ranking = sorted(client_rows, key=lambda r: (-r["hits"], r["hostname"]))
        raw = store.q("SELECT body FROM raw_cache WHERE name='url_filter'", fetch="one")
        url_rules = []
        if raw:
            try:
                u = json.loads(raw["body"]) or {}
                items = (u.get("data") or {}).get("datas") or []
                for it in items if isinstance(items, list) else []:
                    if isinstance(it, dict):
                        url_rules.append({"url": it.get("url") or it.get("domain") or "",
                                          "enabled": it.get("enable", it.get("enableRule"))})
            except json.JSONDecodeError:
                pass
        return jsonify({"domains": domain_rows, "clients": client_rows,
                        "ranking": ranking,
                        "hours": hours, "url_rules": url_rules})

    # ------------------------------------------------------ raw (advanced)
    @app.get("/api/raw")
    @require_auth
    def raw_dump():
        name = request.args.get("name", "fast")
        row = store.q("SELECT body FROM raw_cache WHERE name=?", (name,), fetch="one")
        return jsonify({"name": name, "body": row.get("body") if row else None})

    # ---------------------------------------------------------- change pw
    @app.post("/api/changepw")
    @require_auth
    def changepw():
        pw = (request.json or {}).get("password", "")
        if not pw:
            return jsonify({"error": "password required"}), 400
        probe = open_router(ip=cfg.get("router_ip"),
                            username=cfg.get("router_username") or "admin",
                            password=pw,
                            kind=cfg.get("router_kind") or "")
        try:
            probe.login(pw)
        except Exception as exc:
            return jsonify({"error": str(exc)}), 401
        poller.update_router_creds(password=pw)
        return jsonify({"ok": True})

    # ------------------------------------------------------- usage baseline
    @app.post("/api/usage/reset")
    @require_auth
    def usage_reset():
        """Reset data-usage counting from now.

        Tries the firmware's own statistics-clear (cmd 337 POST with
        statisticsReset=1, as the vendor UI does); falls back to a local
        baseline if the firmware refuses.
        """
        fw = {"attempted": False, "ok": False, "after_mb": None}
        try:
            resp = poller.router.cmd(337, "POST",
                                     {"statisticsReset": "1", "usedFlow": "0"})
            fw["attempted"] = True
            fw["ok"] = bool(resp.get("success"))
        except Exception as exc:
            fw["error"] = str(exc)
        if fw["attempted"] and fw["ok"]:
            try:
                check = poller.router.cmd(337, "GET")
                fw["after_mb"] = check.get("mon_download_flow")
            except Exception:
                pass
        if not (fw.get("ok") and (fw.get("after_mb") in (None, "0", "0.00") or
                                  _is_small(fw.get("after_mb")))):
            # local baseline fallback / in addition
            total_mb = _current_total_mb()
            ts = time.time()
            store.setting_set("usage_baseline", {"ts": ts, "total_mb": total_mb})
        else:
            store.setting_set("usage_baseline",
                              {"ts": time.time(), "total_mb": 0.0})
        # explicit new billing period: forgive consumed data on every
        # device (a router reboot must NOT do this - see voucher.py)
        voucher.reset_all_usage()
        store.add_alert("info", "Usage counter reset",
                        "Counting started from now "
                        + ("(router counters cleared)" if fw.get("ok") else "(local baseline)"))
        return jsonify({"ok": True, "firmware": fw})

    def _is_small(v):
        try:
            return float(v) < 1024   # less than ~1 GB residual
        except (TypeError, ValueError):
            return False

    def _current_total_mb():
        try:
            r = poller.router.cmd(337, "GET")
            return float(r.get("mon_download_flow") or 0)
        except Exception:
            return 0.0

    # ------------------------------------------------ router DNS for sites
    def _my_ip():
        import socket as _s
        try:
            s = _s.socket(_s.AF_INET, _s.SOCK_DGRAM)
            s.connect(("8.8.8.8", 53))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except OSError:
            return None

    def start_dns_stack():
        """Start DNS proxy (+ captive portal) with the current config.

        Hijack (captive portal) is controlled by portal_enforced: when off,
        every client is answered normally (pure logging mode); when on, only
        devices without an active voucher claim get the claim page (see
        voucher.deny_checker). The predicate reads cfg live, so toggling
        enforcement needs no proxy restart.
        """
        my_ip = _my_ip()
        base_deny = voucher.deny_checker(
            exempt_ips=(my_ip, cfg.get("router_ip")))
        enforced = lambda: bool(cfg.get("portal_enforced"))
        _portal.start_portal(cfg, poller)     # claim page UP BEFORE hijack starts

        def deny(ip):
            # Fail open: never hijack unless the claim page is actually
            # reachable - a blocked device pointed at a dead portal would
            # have NO way to recover (see voucher.deny_checker fail-open).
            if not enforced():
                return False
            st = _portal.status()
            if not st.get("running"):
                return False
            return base_deny(ip)

        proxy = _dp.start_proxy(cfg, deny=deny, portal_ip=my_ip)
        return proxy, my_ip

    @app.get("/api/dnscfg")
    @require_auth
    def dnscfg_get():
        my_ip = _my_ip()
        from odu_tracker.dns_proxy import _singleton
        raw = store.q("SELECT body FROM raw_cache WHERE name='fast'", fetch="one")
        dhcp = {}
        if raw:
            try:
                dhcp = (json.loads(raw["body"]).get("dhcp_data") or {})
            except (json.JSONDecodeError, AttributeError):
                dhcp = {}
        dp = _dp._singleton
        return jsonify({
            "enabled": bool(dp and dp.is_alive()),
            "port": cfg.get("dns_proxy_port"),
            "upstream": cfg.get("dns_upstream"),
            "myIp": my_ip,
            "bindError": (dp.error if dp and dp.error else None),
            "hijacked": (dp.hijacked if dp else 0),
            "enforced": bool(cfg.get("portal_enforced")),
            "android": on_android(),
            "portal": _portal.status(),
            "router_dns_main": dhcp.get("main_dns") or "",
            "router_dns_vice": dhcp.get("vice_dns") or "",
            "dns_pointed_at_app": (my_ip and dhcp.get("main_dns") == my_ip),
        })

    @app.post("/api/portal/enforce")
    @require_auth
    def portal_enforce():
        """Arm/disarm the captive portal (DNS hijack for unclaimed devices)."""
        enabled = bool((request.json or {}).get("enabled", True))
        if enabled and not _feat("portal"):
            return _no_feat("captive portal / voucher gate")
        if not enabled:
            cfg.set("portal_enforced", False)
            dns_align = _align_portal_dns(_my_ip(), enforced=False)
            store.add_alert("info", "Portal enforcement OFF",
                            "DNS answers normal again for all devices")
            return jsonify({"ok": True, "enabled": False, "dns": dns_align})
        if on_android():
            # Android refuses apps the CAP_NET_BIND_SERVICE capability, so
            # UDP :53 and TCP :80 can never bind here (auto-start is skipped
            # for the same reason - see the bottom of this module). Arming
            # anyway used to persist portal_enforced and push the router's
            # DHCP DNS to this phone, which serves nothing: every LAN device
            # then lost name resolution AND the claim page (observed as
            # "portal on, but <phone-ip> unreachable"). Enforcement belongs
            # on a PC/LAN host running the desktop app; this app is console.
            return jsonify({
                "ok": False, "enabled": False, "android": True,
                "error": ("captive portal can't run on this phone - Android "
                          "blocks apps from binding DNS :53 / HTTP :80. Run "
                          "ODU-Tracker desktop on a PC on this LAN; that host "
                          "enforces the voucher gate, this app is the console."),
            }), 501
        proxy, my_ip = start_dns_stack()   # brings up DNS + claim page
        st = _portal.status()
        if proxy.error or not st.get("running"):
            # NEVER hand the LAN's DNS to a resolver that failed to bind:
            # that black-holes every device with no portal to recover on.
            cfg.set("portal_enforced", False)
            err = proxy.error or st.get("error") or "DNS/portal failed to start"
            store.add_alert("danger", "Portal arm refused",
                            f"{str(err)[:180]} - router DNS left untouched")
            return jsonify({"ok": False, "enabled": False,
                            "error": err, "portal": st}), 503
        cfg.set("portal_enforced", True)
        # Close the public-resolver bypass immediately. The poller
        # self-heal does the same, but only on its next pass.
        dns_align = _align_portal_dns(my_ip, enforced=True)
        dns_ok = bool((dns_align or {}).get("ok"))
        if not dns_ok:
            store.add_alert("danger", "Portal arm: DNS push failed",
                            f"the router did not accept this machine as its "
                            f"DNS server ({json.dumps(dns_align)[:160]}) - "
                            f"devices keep their current DNS and the portal "
                            f"cannot hold anyone until this succeeds. "
                            f"Re-arm after checking the router admin page.")
        # Devices already on the LAN keep the DNS from their current lease
        # (usually a public resolver) until it renews - up to 24h. Kick each
        # unclaimed one so its reconnect runs DHCP with the portal DNS.
        def _arm_reconnect():
            poller._lift_soft_denies()      # clear stale denies first
            time.sleep(1)                   # let the lifts land
            poller._kick_stale_clients(dns_ok=dns_ok)
        threading.Thread(target=_arm_reconnect, daemon=True,
                         name="arm-kick").start()
        store.add_alert("warning", "Portal enforcement ON",
                        "unclaimed and exhausted devices now get the "
                        "voucher claim page (no public DNS fallback) - "
                        "already-connected devices are being reconnected so "
                        "they pick up the portal DNS - "
                        f"claim page: http://{my_ip}/")
        return jsonify({"ok": True, "enabled": True,
                        "dns_error": proxy.error, "myIp": my_ip,
                        "portal_url": f"http://{my_ip}/",
                        "dns": dns_align, "portal": _portal.status()})

    def _align_portal_dns(my_ip, enforced: bool):
        """While the portal is armed, DHCP must not advertise a public DNS.
        When it is disarmed, put 8.8.8.8 back as the fallback so the LAN
        still resolves if this PC is off - but only if we already own DNS.
        """
        router = getattr(poller, "router", None)
        if router is None or not getattr(router, "logged_in", False) or not my_ip:
            return {"ok": False, "skipped": "router not ready"}
        try:
            if enforced:
                # short lease while armed: anything the reconnect kick missed
                # (wired clients, a failed kick) still re-learns our DNS at
                # its next renewal instead of holding a 24h pre-arm lease
                return poller.push_dhcp_dns(
                    my_ip, my_ip,
                    expire=str(cfg.get("portal_lease_time") or "2h"))
            cur = router.cmd(3, "GET") or {}
            if str(cur.get("main_dns") or "") != my_ip:
                return {"ok": True, "unchanged": True, "skipped": "dns not ours"}
            if str(cur.get("vice_dns") or "") in ("", "8.8.8.8"):
                return {"ok": True, "unchanged": True}
            return poller.push_dhcp_dns(my_ip, "8.8.8.8", expire="24h")
        except Exception as exc:
            return {"ok": False, "error": str(exc)[:160]}

    @app.post("/api/dnscfg")
    @require_auth
    def dnscfg_set():
        enabled = bool((request.json or {}).get("enabled"))
        cfg.set("dns_proxy_enabled", enabled)
        if enabled:
            proxy, my_ip = start_dns_stack()
            return jsonify({"ok": True, "enabled": True,
                            "port": cfg.get("dns_proxy_port"),
                            "bindError": proxy.error, "myIp": my_ip,
                            "portal": _portal.status()})
        if _dp._singleton:
            _dp._singleton.stop()
        return jsonify({"ok": True, "enabled": False})

    @app.post("/api/dnscfg/router")
    @require_auth
    def dnscfg_router():
        """Point the router's DHCP DNS at this app (per-device site tracking)
        or restore the values the router had before we changed anything."""
        mode = (request.json or {}).get("mode", "app")
        if not _feat("portal"):
            return _no_feat("router DHCP DNS push")
        if mode == "app" and on_android():
            # Same lockout rule as /api/portal/enforce: the phone cannot bind
            # :53, so pointing the LAN's DHCP DNS here kills every device's
            # name resolution with no portal to recover on.
            return jsonify({
                "ok": False,
                "error": ("this phone can't serve DNS (Android blocks "
                          "binding :53) - point router DNS at the PC running "
                          "ODU-Tracker desktop instead"),
            }), 501
        cur = poller.router.cmd(3, "GET")
        import socket as _s
        try:
            s = _s.socket(_s.AF_INET, _s.SOCK_DGRAM)
            s.connect(("8.8.8.8", 53))
            my_ip = s.getsockname()[0]
            s.close()
        except OSError:
            return jsonify({"ok": False, "error": "cannot determine this PC's IP"}), 500
        if mode == "app":
            # Armed portal: both servers are this PC. A public secondary
            # (8.8.8.8) is exactly how a cut device kept its internet -
            # phones query every DNS the lease lists. Fallback stays for
            # logging-only mode, so the LAN still resolves if this PC is off.
            enforced = bool(cfg.get("portal_enforced"))
            new_vice_wanted = my_ip if enforced else "8.8.8.8"
            if (cur.get("main_dns") == my_ip
                    and (cur.get("vice_dns") or "") == new_vice_wanted):
                start_dns_stack()
                return jsonify({"ok": True, "mode": mode,
                                "message": f"router DNS already points at {my_ip}"
                                + ("" if enforced else " with 8.8.8.8 fallback")})
            # remember the pre-change values so "restore" is faithful
            if not store.setting_get("dns_original"):
                store.setting_set("dns_original", {
                    "main_dns": cur.get("main_dns") or "",
                    "vice_dns": cur.get("vice_dns") or "",
                })
            new_main, new_vice = my_ip, new_vice_wanted
            note = (f"router DHCP DNS now points at this app ({my_ip}) only"
                    if enforced else
                    f"router DHCP DNS now prefers this app ({my_ip}) "
                    f"with 8.8.8.8 fallback")
        else:
            orig = store.setting_get("dns_original") or {}
            new_main = orig.get("main_dns") or cfg.get("router_ip")
            new_vice = orig.get("vice_dns") or ""
            note = "router DHCP DNS restored to its previous settings"
        payload = {
            "lanIp": cur.get("lanIp", ""),
            "netMask": cur.get("netMask", ""),
            "dhcpServer": cur.get("dhcpServer", "1"),
            "main_dns": new_main,
            "vice_dns": new_vice,
            "ipBegin": cur.get("ipBegin", ""),
            "ipEnd": cur.get("ipEnd", ""),
            "expireTime": cur.get("expireTime", "24h"),
        }
        resp = poller.router.cmd(3, "POST", payload)
        if mode == "app":
            start_dns_stack()
        ok = bool(resp.get("success", bool(resp.get("message") is None)))
        store.add_alert("info" if ok else "warning", "Router DNS updated"
                        if ok else "Router DNS change failed", note)
        return jsonify({"ok": ok, "mode": mode, "router_resp": resp,
                        "message": note})

    # ------------------------------------------------------- speed tests
    @app.post("/api/speedtest/run")
    @require_auth
    def speedtest_run():
        body = request.json or {}
        size_mb = max(1, min(50, int(body.get("size_mb", 6))))
        up_mb = max(0, min(10, int(body.get("up_mb", 1))))
        return jsonify(runner.start(size_mb=size_mb, up_mb=up_mb))

    @app.get("/api/speedtest")
    @require_auth
    def speedtest_status():
        st = runner.status()
        hist = store.speed_history(limit=int(request.args.get("limit", 15)))
        return jsonify({**st, **hist})

    @app.get("/api/rates")
    @require_auth
    def rates():
        minutes = max(5, min(120, int(request.args.get("minutes", 30))))
        return jsonify({"series": poller.rate_series(window_s=minutes * 60)})

    # ----------------------------------------------------------- vouchers
    # Paid feature: every /api/voucher* route sits behind require_license.
    @app.get("/api/license")
    @require_auth
    def license_status():
        """Paywall state: locked?, device code, contacts (for both UIs).
        v1.5.0: paying the base unlock also opens the Vouchers tab, so
        report unlocked (kind=included) as soon as the base licence is
        active - no second code, no add-on purchase."""
        st = voucher_license.status(cfg)
        if app_license.is_paid(cfg) and st.get("locked"):
            st = dict(st, locked=False, kind="included")
        return jsonify(st)

    @app.post("/api/license/unlock")
    @require_auth
    def license_unlock():
        code = str((request.json or {}).get("code") or "")
        ok, err = voucher_license.unlock(cfg, code)
        if not ok:
            return jsonify({"error": err}), 400
        store.exec("INSERT INTO events(ts, kind, level, detail) "
                   "VALUES(?,?,?,?)",
                   (store.now(), "voucher_license", "info",
                    "voucher feature unlocked (paid code)"))
        return jsonify(voucher_license.status(cfg))

    # ------------------------------------------------------- base licence
    # v1.5.0 - the ₦2,500 one-time unlock for everything except vouchers.
    # These three routes are PUBLIC on purpose: the paywall is the app's
    # first screen, shown before the router-password login. Every other
    # data route sits behind require_auth, which checks the same licence.
    def _app_license_event(detail: str, level: str = "info") -> None:
        try:
            store.exec("INSERT INTO events(ts, kind, level, detail) "
                       "VALUES(?,?,?,?)",
                       (store.now(), "app_license", level, detail))
        except Exception:
            pass

    @app.get("/api/applicense")
    def app_license_status():
        out = app_license.status(cfg)
        out["paystack"] = paystack.configured(cfg)
        out["trial"] = app_trial.state(cfg)
        return jsonify(out)

    @app.post("/api/applicense/verify")
    def app_license_verify():
        """Paystack said 'success' in the popup - confirm it server-side
        (status/amount/currency) before writing any licence."""
        ref = str((request.json or {}).get("reference") or "")
        ok, info, err = paystack.verify(cfg, ref)
        if not ok:
            # The buyer's money may already be gone at this point, so a
            # failure is the one event worth keeping: without it a
            # "cannot reach Paystack" report is untraceable after the
            # customer closes the app. The UI shows them a calm message
            # and drops the technical reason here instead.
            _app_license_event(f"paystack verify FAILED "
                               f"({ref or 'no reference'}): {err}",
                               level="warning")
            return jsonify({"error": err,
                            "paid": app_license.is_paid(cfg)}), 400
        st = app_license.activate_from_payment(
            cfg, reference=ref, email=str(info.get("email") or ""))
        _app_license_event("base licence activated via Paystack "
                           f"({ref}, ₦{int(info.get('amount') or 0) // 100})")
        return jsonify(st)

    @app.post("/api/applicense/activate")
    def app_license_activate():
        """Reinstall path: paste the device code you saved."""
        code = str((request.json or {}).get("code") or "")
        ok, err = app_license.activate(cfg, code)
        if not ok:
            return jsonify({"error": err}), 400
        _app_license_event("base licence re-activated with a saved device code")
        return jsonify(app_license.status(cfg))

    @app.get("/api/vouchers")
    @require_auth
    @require_license
    def vouchers_list():
        my_ip = _my_ip()
        out = {
            "vouchers": voucher.list_vouchers(),
            "pool": voucher.pool_status(getattr(poller, "router", None)),
            "revenue": voucher.revenue_summary(),
            "portal_url": f"http://{my_ip}/" if my_ip else "",
        }
        if request.args.get("gate") and getattr(poller, "router", None):
            if _feat("vouchers"):
                out["gate"] = voucher.gate_status(poller.router)
                out["wps"] = voucher.wps_status(poller.router)
            else:
                out["unsupported"] = ("MAC gate/WPS need the ODU's cmd 278 - "
                                      "this router is monitor-only")
        return jsonify(out)

    @app.post("/api/vouchers")
    @require_auth
    @require_license
    def vouchers_create():
        body = request.json or {}
        try:
            count = max(1, min(50, int(body.get("count", 1))))
            quota_gb = float(body.get("quota_gb", 20))
            price_ngn = max(0, int(body.get("price_ngn", 0) or 0))
            v_days = max(0, min(3650, int(body.get("validity_days", 0) or 0)))
            if quota_gb <= 0:
                raise ValueError
        except (TypeError, ValueError):
            return jsonify({"error": "bad count/quota_gb"}), 400
        quota_mb = int(round(quota_gb * 1024))
        codes = voucher.generate(count, quota_mb, str(body.get("note") or ""),
                                 price_ngn=price_ngn, validity_days=v_days)
        store.exec("INSERT INTO events(ts, kind, level, detail) VALUES(?,?,?,?)",
                   (store.now(), "voucher_generate", "info",
                    f"{len(codes)} x {quota_gb:g}GB" + (f" (₦{price_ngn})" if price_ngn else "")))
        return jsonify({"codes": codes, "quota_mb": quota_mb,
                        "price_ngn": price_ngn, "validity_days": v_days})

    @app.post("/api/vouchers/<code>/revoke")
    @require_auth
    @require_license
    def vouchers_revoke(code):
        ok = voucher.revoke(code)
        if ok:
            store.exec("INSERT INTO events(ts, kind, level, detail) "
                       "VALUES(?,?,?,?)",
                       (store.now(), "voucher_revoke", "warning",
                        f"code={code}"))
            # revoked claim no longer counts -> device may lose access
            voucher.invalidate_deny_cache()
            voucher.invalidate_usage_cache()
        return jsonify({"ok": ok})

    @app.delete("/api/vouchers/<code>")
    @require_auth
    @require_license
    def vouchers_delete(code):
        ok = voucher.delete_voucher(code, router=getattr(poller, "router", None))
        if ok:
            store.exec("INSERT INTO events(ts, kind, level, detail) "
                       "VALUES(?,?,?,?)",
                       (store.now(), "voucher_delete", "warning",
                        f"deleted code={code}"))
        return jsonify({"ok": ok})

    @app.post("/api/vouchers/clear")
    @require_auth
    @require_license
    def vouchers_clear_all():
        res = voucher.clear_all(router=getattr(poller, "router", None))
        store.exec("INSERT INTO events(ts, kind, level, detail) "
                   "VALUES(?,?,?,?)",
                   (store.now(), "voucher_clear_all", "warning",
                    f"cleared {res['vouchers_deleted']} code(s), "
                    f"{res['claims_deleted']} claim(s)"))
        return jsonify(res)

    @app.delete("/api/voucher/devices/<mac>")
    @require_auth
    @require_license
    def voucher_device_delete(mac):
        try:
            res = voucher.delete_device(mac, router=getattr(poller, "router", None))
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        store.exec("INSERT INTO events(ts, mac, kind, level, detail) "
                   "VALUES(?,?,?,?,?)",
                   (store.now(), res["mac"], "voucher_device_delete", "warning",
                    f"removed voucher device ({res['claims_deleted']} claim(s))"))
        return jsonify(res)

    @app.post("/api/voucher/devices/clear")
    @require_auth
    @require_license
    def voucher_devices_clear():
        res = voucher.clear_devices(router=getattr(poller, "router", None))
        store.exec("INSERT INTO events(ts, kind, level, detail) "
                   "VALUES(?,?,?,?)",
                   (store.now(), "voucher_devices_clear", "warning",
                    f"cleared all voucher devices ({res['claims_deleted']} claim(s))"))
        return jsonify(res)

    @app.get("/api/voucher/validity")
    @require_auth
    @require_license
    def voucher_validity():
        return jsonify({"validity_days": voucher.validity_days()})

    @app.get("/api/voucher/usage")
    @require_auth
    @require_license
    def voucher_usage():
        """Per-device estimated usage vs quota (time-share split - see
        voucher.attribute_usage). Shows who is close to / past their data."""
        out = []
        for mac in voucher.active_claim_macs():
            quota = voucher.device_quota_mb(mac)
            used = voucher.device_used_mb(mac)
            out.append({
                "mac": mac,
                "quota_mb": quota,
                "used_mb": round(used, 1),
                "remaining_mb": round(max(0.0, quota - used), 1),
                "exhausted": mac in voucher.exhausted_macs(),
            })
        out.sort(key=lambda r: -(r["used_mb"] / r["quota_mb"] if r["quota_mb"] else 0))
        return jsonify({"devices": out, "validity_days": voucher.validity_days()})

    @app.post("/api/voucher/validity")
    @require_auth
    @require_license
    def voucher_validity_set():
        """How long a redeemed voucher keeps data + device access (0 = never)."""
        body = request.json or {}
        try:
            days = int(body.get("validity_days", voucher.VALIDITY_DEFAULT_DAYS))
        except (TypeError, ValueError):
            return jsonify({"error": "bad validity_days"}), 400
        days = max(0, min(3650, days))
        applied = voucher.set_validity_days(days)
        store.exec("INSERT INTO events(ts, kind, level, detail) VALUES(?,?,?,?)",
                   (store.now(), "voucher_validity", "info",
                    f"{applied} days" if applied else "never expires"))
        # a shorter window may expire claims right now -> cap can drop
        voucher.invalidate_deny_cache()
        voucher.invalidate_usage_cache()      # quotas changed, re-check exhaustion
        return jsonify({"validity_days": applied,
                        "pool": voucher.pool_status(
                            getattr(poller, "router", None))})

    @app.post("/api/voucher/claim")
    @require_auth
    @require_license
    def voucher_claim():
        body = request.json or {}
        code = str(body.get("code") or "").strip()
        mac = body.get("mac") or None
        ip = request.remote_addr or ""
        if not mac:
            mac = voucher.mac_for_ip(poller.router, ip)
        try:
            res = voucher.claim(code, mac=mac, ip=ip,
                                router=getattr(poller, "router", None))
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        voucher.invalidate_deny_cache()       # next DNS query passes now
        voucher.invalidate_usage_cache()      # clear exhausted cache (quota grew)
        # a claimed device must not stay gated out (grace-deny cleanup)
        gate = {}
        if getattr(poller, "router", None):
            try:
                gate = voucher.gate_allow(poller.router, res["mac"])
            except Exception as exc:
                gate = {"ok": False, "error": str(exc)}
        return jsonify({"ok": True, "claim": res, "gate": gate,
                        "pool": voucher.pool_status(poller.router)})

    @app.post("/api/voucher/pool")
    @require_auth
    @require_license
    def voucher_pool_toggle():
        """Arm/disarm the SIM data cap on the router (cmd 337)."""
        body = request.json or {}
        enable = bool(body.get("enable", True))
        if not getattr(poller, "router", None):
            return jsonify({"error": "router not logged in"}), 503
        if not _feat("vouchers"):
            return _no_feat("SIM data cap (cmd 337)")
        res = voucher.pool_set(poller.router, enable)
        store.exec("INSERT INTO events(ts, kind, level, detail) VALUES(?,?,?,?)",
                   (store.now(), "voucher_pool", "warning" if enable else "info",
                    f"cap {'ON' if enable else 'OFF'} "
                    f"limitSize={res.get('limitSize', '?')} "
                    f"({res.get('message', '')})"))
        return jsonify(res), 200 if res.get("ok") else 502

    @app.post("/api/voucher/wps")
    @require_auth
    @require_license
    def voucher_wps_off():
        """Turn WPS off on both bands (cmd 132) - required for the cmd 278
        gate to be enforced by the firmware."""
        if not getattr(poller, "router", None):
            return jsonify({"error": "router not logged in"}), 503
        if not _feat("vouchers"):
            return _no_feat("WPS control (cmd 132)")
        res = voucher.wps_off(poller.router)
        store.exec("INSERT INTO events(ts, kind, level, detail) VALUES(?,?,?,?)",
                   (store.now(), "voucher_wps", "warning",
                    "WPS off: " + json.dumps(res)))
        return jsonify(res), 200 if all(r.get("ok") for r in res.values()) else 502

    # ---------------------------------------- PC in-app auto-updater
    _upd = {
        "state": "idle",        # idle | downloading | launching | done | error
        "progress": 0,
        "downloaded_mb": 0.0,
        "total_mb": 0.0,
        "message": "",
        "error": "",
        "asset": "",
        "latest": "",
    }
    _upd_lock = threading.Lock()
    _RELEASE_API = "https://api.github.com/repos/Ademileke12/odu-tracker/releases/latest"
    _RELEASE_DL_BASE = "https://github.com/Ademileke12/odu-tracker/releases/latest/download/"

    def _ver_tuple(v: str):
        parts = []
        for p in str(v or "0").lstrip("vV").split("."):
            num = "".join(c for c in p if c.isdigit())
            parts.append(int(num) if num else 0)
        while len(parts) < 3:
            parts.append(0)
        return tuple(parts[:3])

    def _platform_asset():
        if on_android():
            return "ODU-Tracker.apk", False
        if sys.platform == "win32":
            return "ODU-Tracker-Setup.exe", True
        if sys.platform == "darwin":
            return "ODU-Tracker-arm64.dmg", True
        return "odu-tracker-amd64.deb", True

    @app.get("/api/update/latest")
    def pc_update_check():
        from odu_tracker.https_client import fetch_json
        cur = __import__("odu_tracker").__version__
        asset_name, can_in_app = _platform_asset()
        dl_url = _RELEASE_DL_BASE + asset_name
        latest = cur
        size_bytes = 0
        notes = ""
        err = ""
        try:
            data = fetch_json(
                _RELEASE_API,
                headers={"Accept": "application/vnd.github+json",
                         "User-Agent": f"ODU-Tracker/{cur}"},
                timeout=8.0,
                retries=0,
            ) or {}
            latest = str(data.get("tag_name") or cur).lstrip("vV")
            notes = str(data.get("body") or "")[:400]
            for a in data.get("assets") or []:
                if a.get("name") == asset_name:
                    dl_url = a.get("browser_download_url") or dl_url
                    size_bytes = int(a.get("size") or 0)
                    break
        except Exception as exc:
            err = str(exc)[:140]
        avail = _ver_tuple(latest) > _ver_tuple(cur)
        return jsonify({
            "current_version": cur,
            "latest_version": latest,
            "update_available": avail,
            "asset_name": asset_name,
            "download_url": dl_url,
            "size_mb": round(size_bytes / (1024 * 1024), 1) if size_bytes else None,
            "release_notes": notes,
            "platform": "android" if on_android() else sys.platform,
            "can_install_in_app": can_in_app,
            "error": err,
        })

    @app.get("/api/update/status")
    def update_status():
        with _upd_lock:
            return jsonify(dict(_upd))

    @app.post("/api/update/install")
    def update_install():
        asset_name, can_in_app = _platform_asset()
        if not can_in_app:
            return jsonify({"ok": False, "error": "In-app install is for PC (Windows/macOS/Linux); download the APK on Android."}), 400
        with _upd_lock:
            if _upd["state"] in ("downloading", "launching"):
                return jsonify({"ok": True, **dict(_upd)})
            _upd.update(state="downloading", progress=0, downloaded_mb=0.0,
                        total_mb=0.0, message=f"Downloading {asset_name}…",
                        error="", asset=asset_name)

        def _worker():
            import subprocess, tempfile, requests as _req
            url = _RELEASE_DL_BASE + asset_name
            dest = os.path.join(tempfile.gettempdir(), asset_name)
            try:
                with _req.get(url, stream=True, timeout=30, allow_redirects=True,
                              headers={"User-Agent": "ODU-Tracker-Updater"}) as r:
                    if not r.ok:
                        raise RuntimeError(f"Download failed (HTTP {r.status_code})")
                    total = int(r.headers.get("content-length") or 0)
                    got = 0
                    with open(dest, "wb") as fh:
                        for chunk in r.iter_content(chunk_size=131072):
                            if not chunk:
                                continue
                            fh.write(chunk)
                            got += len(chunk)
                            pct = min(99, int(round(100 * got / total))) if total else 0
                            with _upd_lock:
                                _upd["progress"] = pct
                                _upd["downloaded_mb"] = round(got / (1024 * 1024), 1)
                                _upd["total_mb"] = round(total / (1024 * 1024), 1) if total else 0.0
                with _upd_lock:
                    _upd.update(state="launching", progress=100,
                                message=f"Launching {asset_name} installer…")
                if sys.platform == "win32":
                    # NSIS one-click installer supports /S silent upgrade + relaunch
                    subprocess.Popen([dest, "/S"], close_fds=True)
                    msg = "Installer launched! ODU Tracker will update and restart automatically."
                elif sys.platform == "darwin":
                    subprocess.Popen(["open", dest], close_fds=True)
                    msg = "DMG opened — drag ODU Tracker into Applications to finish."
                else:
                    import shutil
                    if shutil.which("pkexec") and shutil.which("dpkg"):
                        with _upd_lock:
                            _upd["message"] = "Enter your Linux password in the system prompt to install…"
                        cmd = (["pkexec", "apt-get", "install", "-y", dest]
                               if shutil.which("apt-get")
                               else ["pkexec", "dpkg", "-i", dest])
                        res = subprocess.run(cmd, capture_output=True, text=True)
                        if res.returncode != 0:
                            err_txt = (res.stderr or res.stdout or "").strip()[:160]
                            raise RuntimeError(err_txt or f"Installer exited with code {res.returncode}")
                        if shutil.which("odu-tracker"):
                            subprocess.Popen(["odu-tracker"], start_new_session=True, close_fds=True)
                        msg = "Updated! ODU Tracker has been installed — restart the app if it didn't relaunch."
                    else:
                        subprocess.Popen(["xdg-open", dest], close_fds=True)
                        msg = f"Downloaded to {dest} — run `sudo dpkg -i {dest}` to finish installing."
                with _upd_lock:
                    _upd.update(state="done", progress=100, message=msg)
            except Exception as exc:
                with _upd_lock:
                    _upd.update(state="error", error=str(exc)[:180],
                                message="Update failed — you can still use the manual download button.")

        threading.Thread(target=_worker, daemon=True, name="pc-updater").start()
        with _upd_lock:
            return jsonify({"ok": True, **dict(_upd)})

    # ------------------------------------ auto-start the DNS/portal stack
    # Restarting the app must not silently leave the LAN un-monitored (or,
    # with enforcement armed, un-enforced): restore whatever was running.
    # Never on Android - binding UDP :53 / TCP :80 needs root there, and
    # enforcement belongs on the machine wired into the ODU, not the phone.
    if not on_android() and (cfg.get("dns_proxy_enabled") or cfg.get("portal_enforced")):
        cfg.set("dns_proxy_enabled", True, persist=False)  # portal needs DNS
        try:
            proxy, _boot_ip = start_dns_stack()
            if getattr(proxy, "error", None) or not _portal.status().get("running"):
                # e.g. :53 already taken by systemd-resolved - say it loudly;
                # a silently-dead stack while portal_enforced stays true is
                # exactly how enforcement "looks on" while nobody is held.
                store.add_alert(
                    "danger", "DNS/portal failed to start on boot",
                    str(getattr(proxy, "error", None)
                        or _portal.status().get("error"))[:200])
        except Exception as exc:
            store.add_alert("warning", "DNS stack auto-start failed",
                            str(exc)[:200])

    return app
