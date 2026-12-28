"""MTN Broadband 5G Router PT10 (GoAhead-http / Asiatelco XML DataAPI) client.

Protocol discovered from live PT10UAT11.0-MTN firmware diagnostics:
  - Server: GoAhead-http, Title: "MTN Broadband 5G Router PT10"
  - Scripts: /pub/js/subpage.js, /pub/js/config.js, /pub/js/jsencrypt.js
  - Login:
      GET  http://<ip>/ (following redirects to the login page)
      Page holds <form id="details" action="..."> and <input id="pubkey" value="...">
      JS runs JSEncrypt.setPublicKey($("#pubkey").val()); encrypt(input_password)
      -> writes RSA-PKCS1-v1.5 base64 ciphertext into <input name="password">,
         disables input_password, and POSTs form #details.
  - Data API (READ-ONLY):
      POST/GET dataapi.xml
      dataType: "xml"
      data: cmd=_pull_leaf_val_&node=<path>&token=<gettk()>
            cmd=_pull_leafs_all_&list=<path1,path2,...>&token=<gettk()>

Everything here is strictly READ-ONLY (never calls push_leaf_val / push_leafs_val).
Uses pure-Python stdlib RSA-PKCS1-v1.5 encryption so it runs identically on
Windows, Linux, macOS, and Android APK without native cryptography wheels.
"""
import base64
import html as html_mod
import os
import re
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET
from html.parser import HTMLParser

import requests

from .router import RouterError


PT10_ROOT_MARKERS = (
    "MTN Broadband 5G Router PT10",
    "Router PT10",
    "jsencrypt.js",
    "PasswordEncrypt()",
    "/pub/js/subpage.js",
    "dataapi.xml",
    "_pull_leaf_val_",
    "_pull_leafs_all_",
)

_MAC_RE = re.compile(r"\b([0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5})\b")
_IPV4_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})\b")
_ERR_STRING_RE = re.compile(r"""var\s+errString\s*=\s*["']([^"']*)["']""", re.I)
_PT10_LEAF_HEX_RE = re.compile(r"\b(EE[0-9A-F]{12})\b")
_PT10_LIST_HEX_RE = re.compile(r"\b(FF[0-9A-F]{6})\b")

# Confirmed live MTN PT10 (PT10UAT11.0-MTN) DataAPI hex IDs
# Verified against live router capture (GET /dataapi.xml?cmd=...&token=<cookie>).
PT10_SINGLE_IDS = {
    "EE6B4AE804D5CB": "mode",          # e.g. "5G-NSA"
    "EE7B3C08220D65": "lte_rsrp",      # e.g. "-76"
    "EE8A982EA23DF2": "lte_rsrq",      # e.g. "-10"
    "EECBF82A9E9375": "lte_sinr",      # e.g. "4"
    "EE0BEAB861CAC0": "lte_arfcn",     # e.g. "6250"
    "EE28ECCE84C60A": "conn_status",   # e.g. "connected"
    "EEABC89A41C713": "sig_raw",       # e.g. "1-2-2"
}

PT10_CARRIER_LIST_ID = "FF6DD1B9"
PT10_CARRIER_TAGS = {
    "FFC02CBB": "arfcn",               # e.g. "634080" (n78) / "1650" (B3)
    "FF4D5186": "freq_mhz",            # e.g. "3511.200"
    "FF93FCCD": "bw_mhz",              # e.g. "100"
    "FF76ED5E": "pci",                 # e.g. "981"
    "FFB16BE0": "rsrp",                # e.g. "-86"
    "FF1B4EF7": "rsrq",                # e.g. "-3"
    "FFA2B0CE": "sinr",                # e.g. "20"
    "FFABA119": "sinr_alt",            # e.g. "18"
}

# Known common GoAhead / Asiatelco / TR-069 leaf seeds as fallback if JS crawl
# discovers only partial pages. Discovered router nodes always run FIRST.
_SEED_STATUS_NODES = (
    "InternetGatewayDevice.DeviceInfo.ModelName",
    "InternetGatewayDevice.DeviceInfo.SoftwareVersion",
    "InternetGatewayDevice.DeviceInfo.UpTime",
    "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANIPConnection.1.ExternalIPAddress",
    "InternetGatewayDevice.WANDevice.1.WANCommonInterfaceConfig.TotalBytesReceived",
    "InternetGatewayDevice.WANDevice.1.WANCommonInterfaceConfig.TotalBytesSent",
    "sys_uptime", "model_name", "sw_version", "fw_version",
    "wan_ip", "wan_ipaddr", "net_type", "network_type", "sysmode", "workmode",
    "rsrp", "rsrq", "sinr", "rssi", "nr_rsrp", "nr_sinr", "lte_rsrp", "lte_sinr",
    "signal_level", "pci", "cell_id", "band", "plmn", "operator_name",
)
_SEED_USAGE_NODES = (
    "rx_bytes", "tx_bytes", "total_bytes", "mon_rx_bytes", "mon_tx_bytes",
    "month_rx_bytes", "month_tx_bytes", "wan_rx_bytes", "wan_tx_bytes",
    "rx_rate", "tx_rate", "dl_rate", "ul_rate",
    "InternetGatewayDevice.WANDevice.1.WANCommonInterfaceConfig.TotalBytesReceived",
    "InternetGatewayDevice.WANDevice.1.WANCommonInterfaceConfig.TotalBytesSent",
)
_SEED_DEVICE_NODES = (
    "InternetGatewayDevice.LANDevice.1.Hosts.Host",
    "lan_host_list", "dhcp_client_list", "wlan_sta_list", "sta_list",
    "client_list", "attached_devices", "device_list",
)


# ------------------------------------------------ Pure-Python RSA PKCS#1 v1.5
def _der_read_tlv(data: bytes, offset: int):
    """Parse one ASN.1 DER TLV -> (tag, value_bytes, next_offset)."""
    if offset >= len(data):
        raise ValueError("unexpected end of DER data")
    tag = data[offset]
    offset += 1
    first_len = data[offset]
    offset += 1
    if first_len < 0x80:
        length = first_len
    else:
        nbytes = first_len & 0x7F
        if nbytes == 0 or offset + nbytes > len(data):
            raise ValueError("invalid DER length")
        length = int.from_bytes(data[offset:offset + nbytes], "big")
        offset += nbytes
    end = offset + length
    if end > len(data):
        raise ValueError("DER length exceeds buffer")
    return tag, data[offset:end], end


def _parse_rsa_public_key(pem_or_b64: str):
    """Extract (modulus n, public exponent e) from a PEM or raw-base64 RSA public key.

    Supports both X.509 SubjectPublicKeyInfo (BEGIN PUBLIC KEY) and PKCS#1
    RSAPublicKey (BEGIN RSA PUBLIC KEY), matching JSEncrypt.setPublicKey().
    """
    cleaned = re.sub(r"-----[^-]+-----", "", pem_or_b64 or "")
    cleaned = re.sub(r"\s+", "", cleaned)
    if not cleaned:
        raise ValueError("empty RSA public key")
    der = base64.b64decode(cleaned)

    tag, seq, _ = _der_read_tlv(der, 0)
    if tag != 0x30:
        raise ValueError("RSA key DER is not a SEQUENCE")

    t1, v1, off = _der_read_tlv(seq, 0)
    if t1 == 0x02:
        # Direct PKCS#1 RSAPublicKey: SEQUENCE { INTEGER n, INTEGER e }
        t2, v2, _ = _der_read_tlv(seq, off)
        if t2 != 0x02:
            raise ValueError("missing RSA exponent")
        return int.from_bytes(v1, "big"), int.from_bytes(v2, "big")

    if t1 == 0x30:
        # X.509 SubjectPublicKeyInfo: SEQUENCE { AlgorithmIdentifier, BIT STRING }
        t2, bitstr, _ = _der_read_tlv(seq, off)
        if t2 != 0x03 or not bitstr:
            raise ValueError("missing SubjectPublicKeyInfo BIT STRING")
        inner = bitstr[1:]  # skip unused-bits leading byte (0x00)
        it, iseq, _ = _der_read_tlv(inner, 0)
        if it != 0x30:
            raise ValueError("inner RSA key is not a SEQUENCE")
        nt, nv, noff = _der_read_tlv(iseq, 0)
        et, ev, _ = _der_read_tlv(iseq, noff)
        if nt != 0x02 or et != 0x02:
            raise ValueError("inner RSA key missing n/e integers")
        return int.from_bytes(nv, "big"), int.from_bytes(ev, "big")

    raise ValueError(f"unsupported RSA public key DER tag: 0x{t1:02x}")


def rsa_pkcs1v15_encrypt(pem_or_b64: str, plaintext: str) -> str:
    """Encrypt UTF-8 plaintext with RSAES-PKCS1-v1_5 and return Base64 string.

    Bit-for-bit compatible with JSEncrypt.encrypt() in /pub/js/jsencrypt.js.
    """
    n, e = _parse_rsa_public_key(pem_or_b64)
    k = (n.bit_length() + 7) // 8
    msg = plaintext.encode("utf-8")
    if len(msg) > k - 11:
        raise ValueError("password too long for router RSA key")
    ps_len = k - len(msg) - 3
    ps = bytearray()
    while len(ps) < ps_len:
        chunk = os.urandom(ps_len - len(ps) + 16)
        for b in chunk:
            if b != 0:
                ps.append(b)
                if len(ps) == ps_len:
                    break
    em = b"\x00\x02" + bytes(ps) + b"\x00" + msg
    m_int = int.from_bytes(em, "big")
    c_int = pow(m_int, e, n)
    return base64.b64encode(c_int.to_bytes(k, "big")).decode("ascii")


# ----------------------------------------------------------- HTML form parser
class _FormParser(HTMLParser):
    """Extract <form> tags and all <input>/<textarea> controls from login HTML."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []          # list of {id, action, method, inputs: [...]}
        self._cur_form = None
        self.all_inputs = []     # global fallback for #pubkey outside form
        self._ta = None          # active textarea dict

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        t = tag.lower()
        if t == "form":
            self._cur_form = {
                "id": a.get("id", ""),
                "name": a.get("name", ""),
                "action": a.get("action", ""),
                "method": (a.get("method") or "post").lower(),
                "inputs": [],
            }
            self.forms.append(self._cur_form)
        elif t == "input":
            item = {
                "id": a.get("id", ""),
                "name": a.get("name", ""),
                "type": (a.get("type") or "text").lower(),
                "value": a.get("value", ""),
                "disabled": "disabled" in a,
            }
            self.all_inputs.append(item)
            if self._cur_form is not None:
                self._cur_form["inputs"].append(item)
        elif t == "textarea":
            item = {
                "id": a.get("id", ""),
                "name": a.get("name", ""),
                "type": "textarea",
                "value": "",
                "disabled": "disabled" in a,
            }
            self._ta = item
            self.all_inputs.append(item)
            if self._cur_form is not None:
                self._cur_form["inputs"].append(item)

    def handle_data(self, data):
        if self._ta is not None:
            self._ta["value"] += data

    def handle_endtag(self, tag):
        t = tag.lower()
        if t == "form":
            self._cur_form = None
        elif t == "textarea":
            self._ta = None


def parse_login_page(html: str):
    """Return (form_dict_or_None, pubkey_str, err_string)."""
    p = _FormParser()
    try:
        p.feed(html or "")
    except Exception:
        pass
    form = None
    for f in p.forms:
        if f["id"].lower() == "details" or f["name"].lower() == "details":
            form = f
            break
    if form is None:
        for f in p.forms:
            names = {i["id"].lower() for i in f["inputs"]} | {i["name"].lower() for i in f["inputs"]}
            if names & {"input_password", "password", "pubkey", "username"}:
                form = f
                break
    if form is None and p.forms:
        form = p.forms[0]

    pubkey = ""
    for inp in p.all_inputs:
        if inp["id"].lower() == "pubkey" or inp["name"].lower() == "pubkey":
            if inp["value"].strip():
                pubkey = inp["value"].strip()
                break
    if not pubkey:
        m = re.search(
            r"-----BEGIN (?:RSA )?PUBLIC KEY-----[\s\S]+?-----END (?:RSA )?PUBLIC KEY-----",
            html or "",
        )
        if m:
            pubkey = m.group(0).strip()

    err = ""
    em = _ERR_STRING_RE.search(html or "")
    if em:
        err = em.group(1).strip()
    return form, pubkey, err


# ----------------------------------------------------------- XML data parsing
def _norm_mac(v: str) -> str:
    m = _MAC_RE.search(str(v or ""))
    if not m:
        return ""
    mac = m.group(1).upper().replace("-", ":")
    if mac in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
        return ""
    return mac


def _parse_xml_leaves(xml_text: str):
    """Parse GoAhead dataapi.xml response into (leaves_dict, row_dicts).

    Handles all common XML shapes returned by Asiatelco / GoAhead dataapi.xml:
      1) <root><node name="foo">val</node>...</root>
      2) <root><leaf path="a.b.c" value="123"/></root>
      3) <root><rsrp>-74</rsrp><sinr>18</sinr>...</root>
      4) Nested indexed lists (<Host><MACAddress>..</MACAddress><IPAddress>..</IPAddress></Host>)
      5) Regex fallback if GoAhead emits unescaped '&' or non-strict XML.
    """
    leaves = {}
    rows = []
    if not xml_text or "<" not in xml_text:
        return leaves, rows

    # Sanitize bare ampersands common in embedded router XML
    safe_xml = re.sub(r"&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)", "&amp;", xml_text.strip())
    root = None
    try:
        root = ET.fromstring(safe_xml)
    except ET.ParseError:
        try:
            root = ET.fromstring(f"<r>{safe_xml}</r>")
        except ET.ParseError:
            root = None

    if root is not None:
        def _walk(elem, prefix=""):
            tag = elem.tag.split("}")[-1] if "}" in elem.tag else elem.tag
            attrs = {k.lower(): (v or "").strip() for k, v in elem.attrib.items()}
            text = (elem.text or "").strip()

            # Attribute-encoded key/value (<node name="x" val="y"/> or <leaf node="x">y</leaf>)
            key_attr = attrs.get("name") or attrs.get("node") or attrs.get("path") or attrs.get("id") or attrs.get("key")
            val_attr = attrs.get("value") if "value" in attrs else (attrs.get("val") if "val" in attrs else None)
            if key_attr:
                val = val_attr if val_attr is not None else text
                if val != "":
                    leaves[key_attr] = val

            children = list(elem)
            if not children:
                if text != "" and tag.lower() not in ("r", "root", "response", "result", "status", "ok"):
                    full = f"{prefix}.{tag}" if prefix else tag
                    leaves.setdefault(tag, text)
                    leaves[full] = text
                return

            # Check if this container holds a single device/client record (flat child leaves)
            flat_rec = {}
            for ch in children:
                if len(list(ch)) == 0:
                    ct = ch.tag.split("}")[-1]
                    ca = {k.lower(): (v or "").strip() for k, v in ch.attrib.items()}
                    ck = ca.get("name") or ca.get("node") or ca.get("id") or ct
                    cv = ca.get("value") or ca.get("val") or (ch.text or "").strip()
                    if ck and cv != "":
                        flat_rec[ck] = cv
            if flat_rec and any(_norm_mac(v) for v in flat_rec.values()):
                rows.append(flat_rec)

            next_prefix = f"{prefix}.{tag}" if (prefix and tag.lower() not in ("r", "root", "response", "data")) else (
                "" if tag.lower() in ("r", "root", "response", "data") else tag
            )
            for ch in children:
                _walk(ch, next_prefix)

        _walk(root)

    # Regex fallback for any remaining simple <tag>value</tag> pairs
    if not leaves:
        for m in re.finditer(r"<([A-Za-z0-9_.\-:]+)(?:\s+[^>]*)?>([^<]{1,200})</\1>", xml_text):
            k = m.group(1)
            v = html_mod.unescape(m.group(2)).strip()
            if v:
                leaves.setdefault(k, v)
    return leaves, rows


def _to_float(v):
    if v is None:
        return None
    s = re.sub(r"[^0-9.\-]", "", str(v))
    if s in ("", "-", ".", "-."):
        return None
    try:
        return float(s)
    except ValueError:
        return None


def _parse_bytes_to_mb(key: str, raw_val) -> float | None:
    """Convert raw router traffic counter into MB (handles bytes, KB, MB, GB)."""
    s = str(raw_val or "").strip()
    if not s:
        return None
    num = _to_float(s)
    if num is None or num < 0:
        return None
    low_v = s.lower()
    low_k = (key or "").lower()
    if "gb" in low_v:
        return num * 1024.0
    if "mb" in low_v:
        return num
    if "kb" in low_v:
        return num / 1024.0
    if "byte" in low_k or "octet" in low_k or num > 1024 * 1024:
        return num / (1024.0 * 1024.0)
    if "kb" in low_k:
        return num / 1024.0
    if "gb" in low_k:
        return num * 1024.0
    return num


# ------------------------------------------------------------------ Client
class PT10Router:
    """Read-only client for MTN Broadband 5G Router PT10 (GoAhead-http)."""

    kind = "pt10"
    features = {"zlt": False, "vouchers": False, "portal": False}

    def __init__(self, ip="192.168.0.1", username="admin", password="", timeout=8):
        self.ip = ip
        self.username = username or "admin"
        self.password = password
        self.base = f"http://{ip}"
        self.timeout = timeout
        self.logged_in = False
        self._login_ts = 0.0
        self._lock = threading.RLock()
        self._sess = requests.Session()
        self._sess.trust_env = False  # direct LAN, ignore proxy env vars
        self._sess.headers.update({
            "User-Agent": "Mozilla/5.0 (compatible; ODU-Tracker/2.1)",
            # GoAhead-http is single-threaded with a tiny socket pool; closing
            # each connection immediately prevents stalling Chrome or diagnose.
            "Connection": "close",
        })
        self._home_url = self.base + "/"
        self._home_html = ""
        self._api_url = self.base + "/dataapi.xml"
        self._api_method = "GET"
        self._token = ""
        self._discovered = False
        self._nodes = {
            "status": [],
            "usage": [],
            "devices": [],
            "leaf_nodes": [],
            "list_nodes": [],
            "extra_hex_leaves": [],
            "extra_hex_lists": [],
            "device_hex_lists": [],
            "all": [],
        }
        self._hex_hints = {}
        self._discovered_dev_lists = []
        self._usage_peak_mb = 0.0
        self._diag_info = {}

    # ------------------------------------------------------------ transport
    def _get(self, path, referer=None, timeout=None):
        url = path if path.startswith("http") else urllib.parse.urljoin(self.base + "/", path)
        hdrs = {}
        if referer:
            hdrs["Referer"] = referer
        return self._sess.get(url, headers=hdrs, timeout=timeout or self.timeout, allow_redirects=True)

    def _follow_client_redirect(self, resp):
        """Follow simple meta-refresh or location.href redirects on GoAhead login pages."""
        html = resp.text or ""
        for pat in (
            r'<meta[^>]+http-equiv=["\']?refresh["\']?[^>]+url=([^"\'\s>]+)',
            r'(?:window\.)?location(?:\.href)?\s*=\s*["\']([^"\']+\.html?[^"\']*)["\']',
        ):
            m = re.search(pat, html, re.I)
            if m:
                target = urllib.parse.urljoin(resp.url, m.group(1).strip())
                if self.ip in target and target != resp.url:
                    try:
                        r2 = self._get(target, referer=resp.url)
                        if r2.ok and r2.text:
                            return r2
                    except Exception:
                        pass
        return resp

    @staticmethod
    def _looks_logged_out(html: str) -> bool:
        low = (html or "").lower()
        return (
            'id="input_password"' in low
            or "id='input_password'" in low
            or "passwordencrypt(" in low
            or ('id="pubkey"' in low and 'id="details"' in low)
        )

    def _extract_token(self, *texts) -> str:
        """Find the DataAPI token (gettk() value) from cookies or HTML/JS."""
        # 1) HTML hidden inputs / JS vars on the logged-in page
        for txt in texts:
            if not txt:
                continue
            for pat in (
                r'id=["\'](?:token|csrf_token|tk|session_token)["\'][^>]*value=["\']([^"\']+)["\']',
                r'value=["\']([^"\']+)["\'][^>]*id=["\'](?:token|csrf_token|tk)["\']',
                r'(?:var|let|const)\s+(?:token|g_token|csrf_token|tk)\s*=\s*["\']([^"\']+)["\']',
                r'function\s+gettk\s*\([^)]*\)\s*\{[^}]*return\s+["\']([^"\']+)["\']',
                r'<meta[^>]+name=["\'](?:token|csrf-token)["\'][^>]+content=["\']([^"\']+)["\']',
            ):
                m = re.search(pat, txt, re.I)
                if m and m.group(1).strip():
                    return m.group(1).strip()
        # 2) Cookies set by GoAhead after login
        for name in ("token", "tk", "CSRFToken", "csrf_token", "SESSIONID", "sessionid", "sid"):
            v = self._sess.cookies.get(name)
            if v:
                return v
        for ck in self._sess.cookies:
            if ck.value:
                return ck.value
        return ""

    # ----------------------------------------------------------------- auth
    def login(self, password=None):
        """Authenticate against PT10 GoAhead login form using RSA-PKCS1-v1.5."""
        if password is not None:
            self.password = password
        with self._lock:
            self._sess.cookies.clear()
            try:
                r = self._get("/")
                r = self._follow_client_redirect(r)
            except Exception as exc:
                raise RouterError(f"PT10 router unreachable at {self.ip}: {exc}") from exc

            login_url = r.url
            html = r.text or ""

            # If root wasn't the login page itself, probe common GoAhead login paths
            if not self._looks_logged_out(html):
                for cand in ("/pub/login.htm", "/login.htm", "/login.html", "/pub/login.html", "/index.html"):
                    try:
                        r2 = self._get(cand, referer=login_url, timeout=4)
                        if r2.ok and self._looks_logged_out(r2.text or ""):
                            r = r2
                            login_url = r.url
                            html = r.text or ""
                            break
                    except Exception:
                        pass

            form, pubkey, _err = parse_login_page(html)
            if not form:
                # Could already be an open/no-auth session or unknown page
                if "dataapi.xml" in html or "subpage.js" in html:
                    self._home_url = login_url
                    self._home_html = html
                    self._token = self._extract_token(html)
                    self._login_ts = time.time()
                    self.logged_in = True
                    self.discover()
                    return
                raise RouterError("PT10 login form (#details) not found on router page")

            action_raw = form.get("action") or login_url
            action_url = urllib.parse.urljoin(login_url, action_raw)

            # Build exact POST payload mirroring submit() in PT10 login page
            payload = {}
            has_user_field = False
            has_pass_field = False
            for inp in form.get("inputs", []):
                name = inp.get("name") or ""
                iid = (inp.get("id") or "").lower()
                if not name or inp.get("disabled"):
                    continue
                if iid == "input_password" or name.lower() == "input_password":
                    # PT10 JS disables input_password right before submitting
                    continue
                if name.lower() in ("username", "user", "login_user"):
                    payload[name] = self.username or inp.get("value") or "admin"
                    has_user_field = True
                elif name.lower() in ("password", "passwd", "pwd"):
                    has_pass_field = True
                    payload[name] = ""
                elif name.lower() == "pubkey":
                    # Hidden pubkey input usually has no name, skip if unnamed; keep if named
                    payload[name] = inp.get("value", "")
                else:
                    payload[name] = inp.get("value", "")

            if not has_user_field:
                payload["username"] = self.username or "admin"

            enc_pw = self.password or ""
            if pubkey:
                try:
                    enc_pw = rsa_pkcs1v15_encrypt(pubkey, self.password or "")
                except Exception as exc:
                    raise RouterError(f"PT10 RSA password encryption failed: {exc}") from exc

            if has_pass_field:
                for k in list(payload):
                    if k.lower() in ("password", "passwd", "pwd"):
                        payload[k] = enc_pw
            else:
                payload["password"] = enc_pw

            try:
                resp = self._sess.post(
                    action_url,
                    data=payload,
                    headers={
                        "Referer": login_url,
                        "Origin": self.base,
                        "Content-Type": "application/x-www-form-urlencoded",
                    },
                    timeout=self.timeout,
                    allow_redirects=True,
                )
                resp = self._follow_client_redirect(resp)
            except Exception as exc:
                raise RouterError(f"PT10 login request failed: {exc}") from exc

            body = resp.text or ""
            _f2, _pk2, err_msg = parse_login_page(body)
            if err_msg:
                raise RouterError(f"PT10 login rejected: {err_msg}")
            if self._looks_logged_out(body):
                raise RouterError("Wrong router password (rejected by PT10 router)")

            self._home_url = resp.url
            self._home_html = body
            self._sess.headers["Referer"] = self.base + "/index.htm"
            self._token = self._extract_token(body)
            self._login_ts = time.time()
            self.logged_in = True
            self._diag_info["login_action"] = action_url.replace(self.base, "")
            self._diag_info["home_url"] = self._home_url.replace(self.base, "")
            self._diag_info["has_pubkey"] = bool(pubkey)
            self._diag_info["cookies"] = sorted(self._sess.cookies.keys())
            # NOTE: do NOT run self.discover() synchronously here!
            # Crawling subpages takes several seconds and can trigger Android's
            # 20s /api/login fetch timeout. snapshot_all() runs discover() on
            # the background poller thread immediately after login returns.

    def logout(self):
        with self._lock:
            self.logged_in = False
            self._token = ""
            self._sess.cookies.clear()

    def _ensure(self):
        # Proactively refresh GoAhead session every ~3 minutes
        if not self.logged_in or (time.time() - self._login_ts > 180):
            self.login()

    # ------------------------------------------------------------ discovery
    def discover(self):
        """Lightweight, strictly passive inspection of static menu*.js files ONLY.

        IMPORTANT: Never crawl unknown .asp pages or fire dozens of requests at
        GoAhead-http — GoAhead is single-threaded and .asp endpoints can invoke
        blocking/logout/reboot C handlers on the router. We only read up to 8
        static menu JS files (read-only) and record any .asp filenames they
        reference in diagnostics without fetching them.
        """
        self._discovered = True
        menu_seeds = (
            "/menu.js", "/pmenu.js",
            "/menu_network.js", "/menu_mobile.js",
            "/menu_wifi.js", "/menu_home.js",
            "/menu_status.js", "/menu_settings.js",
        )
        fetched_urls = []
        menu_refs = []
        for path in menu_seeds:
            try:
                r = self._get(path, referer=self.base + "/index.htm", timeout=1.5)
                if not r.ok or not r.text or self._looks_logged_out(r.text):
                    continue
                rel = r.url.replace(self.base, "")
                fetched_urls.append(rel)
                for m in re.findall(r'["\']([A-Za-z0-9_./\-]+\.(?:asp|html?))["\']', r.text, re.I):
                    clean = m.strip()
                    if clean and clean not in menu_refs:
                        menu_refs.append(clean)
            except Exception:
                continue
        self._diag_info["api_url"] = self._api_url.replace(self.base, "")
        self._diag_info["menu_js_ok"] = fetched_urls
        self._diag_info["menu_asp_refs"] = menu_refs[:30]

    # ------------------------------------------------------------ DataAPI XML
    def _live_token(self) -> str:
        """PT10 rotates its 'token' cookie frequently — ALWAYS read it fresh."""
        for name in ("token", "tk", "CSRFToken", "csrf_token"):
            v = self._sess.cookies.get(name)
            if v:
                self._token = v
                return v
        return self._token or self._extract_token(self._home_html)

    def _call_dataapi(self, cmd: str, param_kv: str) -> str:
        """Execute one lightweight GET dataapi.xml request using the freshest token cookie."""
        tok = self._live_token()
        payload = f"cmd={cmd}&{param_kv}"
        if tok:
            payload += f"&token={urllib.parse.quote(tok, safe='')}"
        headers = {
            "Referer": self.base + "/index.htm",
            "X-Requested-With": "XMLHttpRequest",
            "Accept": "application/xml, text/xml, */*; q=0.01",
            "Connection": "close",
        }
        try:
            r = self._sess.get(
                f"{self._api_url}?{payload}",
                headers=headers,
                timeout=min(float(self.timeout), 5.0),
            )
            if r.ok and r.text and not self._looks_logged_out(r.text) and "<" in r.text:
                self._diag_info.pop("last_error", None)
                return r.text
            self._diag_info["last_error"] = f"HTTP {r.status_code}: {re.sub(r'\\s+', ' ', r.text or '')[:120]}"
        except Exception as exc:
            self._diag_info["last_error"] = str(exc)[:140]
        return ""

    def _pull_pt10_known(self):
        """Query the confirmed live MTN PT10 hex IDs (signal, 5G/LTE carriers, mode).

        Returns (mapped_leaves, carrier_rows, first_xml).
        """
        mapped = {}
        carriers = []
        first_xml = ""

        # 1) Confirmed single leaves: cmd=_pull_leaf_val_&node=ID1;ID2;...;
        node_param = "".join(k + ";" for k in PT10_SINGLE_IDS)
        xml_single = self._call_dataapi("_pull_leaf_val_", f"node={node_param}")
        if xml_single:
            first_xml = xml_single
            safe = re.sub(r"&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)", "&amp;", xml_single.strip())
            try:
                root = ET.fromstring(safe)
                for el in root.iter():
                    tag = el.tag.split("}")[-1] if "}" in el.tag else el.tag
                    if tag in PT10_SINGLE_IDS:
                        val = (el.text or "").strip()
                        if val and val not in ("--", "N/A"):
                            mapped[PT10_SINGLE_IDS[tag]] = val
            except ET.ParseError:
                lv, _ = _parse_xml_leaves(xml_single)
                for hid, name in PT10_SINGLE_IDS.items():
                    if hid in lv:
                        mapped[name] = lv[hid]

        # 2) Confirmed 5G/LTE carrier list: cmd=_pull_leafs_all_&list=FF6DD1B9
        xml_list = self._call_dataapi("_pull_leafs_all_", f"list={PT10_CARRIER_LIST_ID}")
        if xml_list:
            if not first_xml:
                first_xml = xml_list
            safe = re.sub(r"&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)", "&amp;", xml_list.strip())
            try:
                root = ET.fromstring(safe)
                for item in root.iter("list"):
                    rec = {"_id": item.get("id") or ""}
                    for el in item:
                        tag = el.tag.split("}")[-1] if "}" in el.tag else el.tag
                        val = (el.text or "").strip()
                        if tag in PT10_CARRIER_TAGS and val and val not in ("--", "N/A"):
                            rec[PT10_CARRIER_TAGS[tag]] = val
                    if len(rec) > 1:
                        carriers.append(rec)
            except ET.ParseError:
                pass

        # Map primary 5G NR carrier + LTE anchor carrier into canonical leaf names
        nr_c = None
        lte_c = None
        for c in carriers:
            freq = _to_float(c.get("freq_mhz"))
            arfcn = _to_float(c.get("arfcn"))
            is_nr = (freq is not None and freq >= 2500.0) or (arfcn is not None and arfcn >= 600000)
            if is_nr and nr_c is None:
                nr_c = c
            elif not is_nr and lte_c is None:
                lte_c = c
        if nr_c is None and carriers and "5g" in str(mapped.get("mode") or "").lower():
            nr_c = carriers[0]

        if nr_c:
            if nr_c.get("rsrp"):
                mapped["nr_rsrp"] = nr_c["rsrp"]
            if nr_c.get("rsrq"):
                mapped["nr_rsrq"] = nr_c["rsrq"]
            if nr_c.get("sinr") or nr_c.get("sinr_alt"):
                mapped["nr_sinr"] = nr_c.get("sinr") or nr_c.get("sinr_alt")
            if nr_c.get("pci"):
                mapped["pci"] = nr_c["pci"]
            if nr_c.get("arfcn"):
                mapped["nr_arfcn"] = nr_c["arfcn"]
            freq = _to_float(nr_c.get("freq_mhz"))
            bw = nr_c.get("bw_mhz")
            if freq is not None:
                if 3300 <= freq <= 3800:
                    bname = "n78"
                elif 2496 <= freq <= 2690:
                    bname = "n41"
                elif 3800 < freq <= 4200:
                    bname = "n77"
                elif 700 <= freq <= 805:
                    bname = "n28"
                else:
                    bname = f"{freq:.0f}MHz"
                mapped["band"] = f"{bname} ({bw}MHz)" if bw else bname
        if lte_c:
            mapped.setdefault("lte_rsrp", lte_c.get("rsrp", ""))
            mapped.setdefault("lte_rsrq", lte_c.get("rsrq", ""))
            mapped.setdefault("pci", lte_c.get("pci", ""))

        if mapped.get("mode"):
            mapped["network_type_str"] = mapped["mode"]

        return mapped, carriers, first_xml

    def _pull_extra_hex(self):
        """Pull any extra discovered PT10 hex device lists and hinted EE... leaves."""
        leaves = {}
        rows = []
        # 1) Pull auto-detected device lists (FF... lists whose rows contain MACs)
        for fid in (self._nodes.get("device_hex_lists") or []):
            xml = self._call_dataapi("_pull_leafs_all_", f"list={fid}")
            if xml:
                lv, rw = _parse_xml_leaves(xml)
                leaves.update(lv)
                rows.extend(rw)

        # 2) Pull extra discovered EE... leaves in batches of 15 via semicolon-delimited node=
        extra_ids = [hid for hid in (self._nodes.get("extra_hex_leaves") or []) if hid not in PT10_SINGLE_IDS]
        # Prefer leaves whose .asp context hint suggests usage/WAN/firmware/uptime
        hint_kw = ("byte", "flow", "flux", "traffic", "usage", "rx", "tx", "dl", "ul",
                   "wan", "ip", "up", "time", "fw", "ver", "soft", "model", "oper", "spn", "sim", "stat")
        prio_ids = [h for h in extra_ids if any(k in (self._hex_hints.get(h) or "").lower() for k in hint_kw)]
        pull_ids = (prio_ids or extra_ids)[:30]
        for i in range(0, len(pull_ids), 15):
            batch = pull_ids[i:i + 15]
            node_param = "".join(h + ";" for h in batch)
            xml = self._call_dataapi("_pull_leaf_val_", f"node={node_param}")
            if not xml:
                continue
            lv, rw = _parse_xml_leaves(xml)
            rows.extend(rw)
            for k, v in lv.items():
                # Attach contextual hint name alongside raw hex ID so _extract_metrics can recognize it
                hint = self._hex_hints.get(k) or ""
                if hint:
                    leaves[f"{hint}_{k}"] = v
                leaves[k] = v
        return leaves, rows

    def _pull_nodes(self, leaf_nodes, list_nodes, fallback_nodes=None):
        """Fetch discovered list_ids (_pull_leafs_all_) and node_ids (_pull_leaf_val_)."""
        all_leaves = {}
        all_rows = []
        first_xml = ""

        # 1) Pull each discovered list_id individually via _pull_leafs_all_
        for lid in (list_nodes or []):
            xml = self._call_dataapi("_pull_leafs_all_", f"list={urllib.parse.quote(lid, safe=',.+')}")
            if xml:
                if not first_xml:
                    first_xml = xml
                lv, rw = _parse_xml_leaves(xml)
                all_leaves.update(lv)
                all_rows.extend(rw)

        # 2) Pull each discovered leaf node via _pull_leaf_val_ (and try batched _pull_leafs_all_ if many)
        clean_leaves = [n for n in (leaf_nodes or []) if n]
        if len(clean_leaves) > 12:
            # Try batched first for speed; if a batch returns nothing, fall back individually
            for i in range(0, len(clean_leaves), 16):
                batch = clean_leaves[i:i + 16]
                joined = ",".join(batch)
                xml = self._call_dataapi("_pull_leafs_all_", f"list={urllib.parse.quote(joined, safe=',.')}")
                lv, rw = _parse_xml_leaves(xml) if xml else ({}, [])
                if lv or rw:
                    if not first_xml and xml:
                        first_xml = xml
                    all_leaves.update(lv)
                    all_rows.extend(rw)
                else:
                    for n in batch[:12]:
                        x1 = self._call_dataapi("_pull_leaf_val_", f"node={urllib.parse.quote(n, safe='.')}")
                        if x1:
                            if not first_xml:
                                first_xml = x1
                            lv1, rw1 = _parse_xml_leaves(x1)
                            all_leaves.update(lv1)
                            all_rows.extend(rw1)
        else:
            for n in clean_leaves:
                x1 = self._call_dataapi("_pull_leaf_val_", f"node={urllib.parse.quote(n, safe='.')}")
                if x1:
                    if not first_xml:
                        first_xml = x1
                    lv1, rw1 = _parse_xml_leaves(x1)
                    all_leaves.update(lv1)
                    all_rows.extend(rw1)

        # 3) If neither discovered list/leaf calls returned anything, try fallback seeds
        if not all_leaves and not all_rows and fallback_nodes:
            clean = [n for n in fallback_nodes if n]
            for i in range(0, len(clean), 20):
                batch = clean[i:i + 20]
                joined = ",".join(batch)
                xml = self._call_dataapi("_pull_leafs_all_", f"list={urllib.parse.quote(joined, safe=',.')}")
                if xml:
                    if not first_xml:
                        first_xml = xml
                    lv, rw = _parse_xml_leaves(xml)
                    all_leaves.update(lv)
                    all_rows.extend(rw)

        return all_leaves, all_rows, first_xml

    # ------------------------------------------------------------ snapshots
    def _extract_devices(self, leaves: dict, rows: list):
        """Extract normalized client list [{mac, ip, hostname, iface}] from XML."""
        merged = {}

        def _ingest(rec: dict):
            mac = ""
            ip = ""
            host = ""
            fallback_host = ""
            iface = "Wi-Fi"
            for k, v in rec.items():
                lk = k.lower()
                sv = str(v or "").strip()
                if not sv:
                    continue
                if not mac and ("mac" in lk or _norm_mac(sv)):
                    m = _norm_mac(sv)
                    if m:
                        mac = m
                        continue
                # Match IPv4 both by key name and by exact value (supports opaque hex tags FF...)
                if not ip and ("ip" in lk or "addr" in lk or _IPV4_RE.fullmatch(sv)):
                    im = _IPV4_RE.search(sv)
                    if im and not im.group(1).startswith("0.") and im.group(1) != self.ip:
                        ip = im.group(1)
                        continue
                if any(ik in lk for ik in ("iface", "interface", "type", "conn", "port", "band")):
                    if any(w in sv.lower() for w in ("lan", "eth", "wire")):
                        iface = "LAN"
                    elif any(w in sv.lower() for w in ("wifi", "wlan", "2.4", "5g", "wireless")):
                        iface = "Wi-Fi"
                if not host and any(hk in lk for hk in ("host", "name", "dev", "alias")):
                    if not _norm_mac(sv) and not _IPV4_RE.fullmatch(sv):
                        host = sv[:64]
                elif not fallback_host and not _norm_mac(sv) and not _IPV4_RE.fullmatch(sv):
                    # Opaque hex-tag fallback for device hostname (skip pure numbers / booleans / iface labels)
                    low_sv = sv.lower()
                    if (
                        2 <= len(sv) <= 48
                        and not sv.isdigit()
                        and low_sv not in ("true", "false", "n/a", "--", "wifi", "wlan", "lan", "eth", "online", "offline", "active", "connected", "static", "dhcp")
                        and any(ch.isalpha() for ch in sv)
                    ):
                        fallback_host = sv[:64]
            if mac:
                final_host = host or fallback_host
                cur = merged.get(mac)
                if not cur:
                    merged[mac] = {"mac": mac, "ip": ip, "hostname": final_host, "iface": iface}
                else:
                    if ip and not cur.get("ip"):
                        cur["ip"] = ip
                    if final_host and not cur.get("hostname"):
                        cur["hostname"] = final_host

        for r in rows:
            _ingest(r)

        # Group indexed TR-069 / flat leaves like Host.1.MACAddress / mac_1
        indexed = {}
        for k, v in leaves.items():
            m = re.search(r"(?:^|[._])(\d+)[._]([A-Za-z0-9_]+)$", k)
            if m:
                indexed.setdefault(m.group(1), {})[m.group(2)] = v
            else:
                m2 = re.search(r"^([A-Za-z_]+)[._]?(\d+)$", k)
                if m2:
                    indexed.setdefault(m2.group(2), {})[m2.group(1)] = v
        for rec in indexed.values():
            _ingest(rec)

        # Also catch semicolon/pipe packed client strings (e.g. "name,ip,mac;...")
        for _k, v in leaves.items():
            sv = str(v or "")
            if len(sv) > 16 and _MAC_RE.search(sv):
                for entry in re.split(r"[;\n|]+", sv):
                    mac = _norm_mac(entry)
                    if not mac:
                        continue
                    im = _IPV4_RE.search(entry)
                    ip = im.group(1) if im and im.group(1) != self.ip else ""
                    parts = [p.strip() for p in re.split(r"[,\t]+", entry) if p.strip()]
                    host = ""
                    for p in parts:
                        if not _norm_mac(p) and not _IPV4_RE.fullmatch(p) and len(p) <= 48:
                            host = p
                            break
                    _ingest({"mac": mac, "ip": ip, "hostname": host})

        return list(merged.values())

    def _extract_metrics(self, leaves: dict):
        """Map discovered PT10 XML leaves onto OduRouter's snapshot schema."""
        net = {}
        hi = {"model": "MTN PT10 5G ODU", "lanIp": self.ip}
        dl_mb = None
        ul_mb = None
        total_mb = None

        for k, v in leaves.items():
            lk = k.lower()
            sv = str(v or "").strip()
            if not sv or sv in ("--", "N/A", "null", "None"):
                continue

            # Signal metrics (5G NR takes priority over LTE if both exist)
            if "rsrp" in lk:
                if "nr" in lk or "5g" in lk:
                    net["rsrp"] = sv
                    hi["RSRP_5G"] = sv
                    hi["RSRP"] = sv
                else:
                    net.setdefault("rsrp", sv)
                    hi.setdefault("RSRP", sv)
            elif "rsrq" in lk:
                if "nr" in lk or "5g" in lk or "rsrq" not in net:
                    net["rsrq"] = sv
            elif "sinr" in lk or "snr" in lk:
                if "nr" in lk or "5g" in lk or "sinr" not in net:
                    net["sinr"] = sv
            elif "rssi" in lk:
                if "nr" in lk or "5g" in lk:
                    net["rssi"] = sv
                    hi["RSSI_5G"] = sv
                    hi["RSSI"] = sv
                else:
                    net.setdefault("rssi", sv)
                    hi.setdefault("RSSI", sv)
            elif "signal" in lk and ("level" in lk or "bar" in lk or "strength" in lk or "lvl" in lk):
                net.setdefault("signal_level", sv)
                hi.setdefault("signal_lvl", sv)
            elif any(nk in lk for nk in ("net_type", "network_type", "sysmode", "workmode", "rat", "access_tech", "net_mode", "network_mode")):
                net.setdefault("network_type_str", sv)
                hi.setdefault("network_type_str", sv)
                hi.setdefault("network_type", sv)
            elif "band" in lk and "width" not in lk:
                net.setdefault("band", sv)
            elif "pci" in lk:
                net.setdefault("pci", sv)
            elif "cell" in lk and "id" in lk:
                net.setdefault("cell_id", sv)

            # System / WAN info
            if any(wk in lk for wk in ("wan_ip", "externalip", "ipaddr_wan", "wanip", "ip_wan")):
                im = _IPV4_RE.search(sv)
                if im and im.group(1) != self.ip:
                    hi["wan_ip"] = im.group(1)
            elif any(mk in lk for mk in ("model", "product")):
                hi["model"] = sv[:64]
            elif any(fk in lk for fk in ("fw_ver", "firmware", "softwareversion", "sw_ver", "soft_ver", "real_fw")):
                hi["firmware"] = sv[:64]
            elif "uptime" in lk:
                hi["uptime"] = sv[:40]
            elif any(ok in lk for ok in ("operator", "spn", "plmn_name", "carrier")):
                hi["operator"] = sv[:40]
                hi["network_operator"] = sv[:40]

            # Data usage counters
            if any(uk in lk for uk in ("byte", "flow", "flux", "traffic", "usage", "octet")):
                if any(sk in lk for sk in ("rate", "speed", "sec", "bps", "limit", "quota")):
                    continue
                mb = _parse_bytes_to_mb(k, sv)
                if mb is None:
                    continue
                if any(dk in lk for dk in ("rx", "down", "dl", "recv", "in_")):
                    if dl_mb is None or mb > dl_mb:
                        dl_mb = mb
                elif any(uk2 in lk for uk2 in ("tx", "up", "ul", "sent", "out_")):
                    if ul_mb is None or mb > ul_mb:
                        ul_mb = mb
                elif any(tk in lk for tk in ("total", "all", "sum", "month", "mon_")):
                    if total_mb is None or mb > total_mb:
                        total_mb = mb

        # If we have 5G/LTE RSRP or band but router gave no explicit network_type_str, infer label
        if not hi.get("network_type_str"):
            if hi.get("RSRP_5G") or (net.get("band") and str(net["band"]).lower().startswith("n")):
                hi["network_type_str"] = "5G"
                net["network_type_str"] = "5G"
            elif hi.get("RSRP") or hi.get("RSSI"):
                hi["network_type_str"] = "4G/5G"
                net["network_type_str"] = "4G/5G"

        combined_mb = total_mb if total_mb is not None else ((dl_mb or 0.0) + (ul_mb or 0.0))
        if combined_mb < self._usage_peak_mb:
            combined_mb = self._usage_peak_mb
        else:
            self._usage_peak_mb = combined_mb

        flow_new = {
            "mon_download_flow": round(combined_mb, 2),
            "dl_mon_flow": round(dl_mb, 2) if dl_mb is not None else "",
            "ul_mon_flow": round(ul_mb, 2) if ul_mb is not None else "",
            "limitSize": "",
            "flow_limit_unit": "1",
        }
        return net, hi, flow_new

    def current_usage_mb(self):
        return self._usage_peak_mb

    def reset_usage(self):
        self._usage_peak_mb = 0.0

    def diag_summary(self):
        """Safe diagnostic info (node names & non-sensitive structure only, zero passwords/tokens/MACs)."""
        return dict(self._diag_info)

    def deep_menu_diag(self):
        """On-demand ONLY (triggered by Send Router Diagnostics, never by polling).

        Reads the router's static menu JS files + outer tab HTML shells (safe,
        read-only) to dump the exact menu -> page mapping and safely inspect
        ONLY explicitly allowlisted read-only Throughput / Connected Devices
        subpages so we capture the exact EE.../FF... hex IDs without ever
        touching dangerous .asp handlers (reboot/reset/logout/ping/upgrade).
        """
        with self._lock:
            self._ensure()
            out = {
                "menus": {},
                "safe_pages_read": [],
                "found_lists": {},
                "found_leaves": {},
            }
            static_menu_js = (
                "/menu.js", "/pmenu.js", "/menu_network.js",
                "/menu_mobile.js", "/menu_wifi.js", "/menu_settings.js",
            )
            tab_shells = ("/network.htm", "/wifi.htm", "/mobile.htm", "/settings.htm")

            # 1) Read str_menu.js to resolve menu string variables -> English labels
            str_labels = {}
            try:
                rs = self._get("/str_menu.js", referer=self.base + "/index.htm", timeout=2.0)
                if rs.ok and rs.text and not self._looks_logged_out(rs.text):
                    for m in re.finditer(r'(?:var\s+)?([A-Za-z0-9_$]+)\s*=\s*["\']([^"\']{1,60})["\']', rs.text):
                        str_labels[m.group(1)] = m.group(2).strip()
            except Exception:
                pass

            # 2) Read static menu*.js + outer tab HTML shells and capture compact snippets
            menu_texts = []
            for path in (*static_menu_js, *tab_shells):
                try:
                    r = self._get(path, referer=self.base + "/index.htm", timeout=2.0)
                    if not r.ok or not r.text or self._looks_logged_out(r.text):
                        continue
                    rel = r.url.replace(self.base, "")
                    menu_texts.append((rel, r.text))
                    if rel.endswith(".js"):
                        # Condense menu JS (strip comments & whitespace) so every menu->page entry fits in diagnostics
                        cleaned = re.sub(r"//[^\n]*", "", r.text)
                        cleaned = re.sub(r"/\*[\s\S]*?\*/", "", cleaned)
                        cleaned = re.sub(r"\s+", " ", cleaned).strip()
                        # Replace string var names with human labels where helpful (keep short)
                        out["menus"][rel] = cleaned[:360]
                except Exception:
                    continue

            # 3) Identify ONLY safe read-only subpages (Throughput / Traffic / Devices / Clients / DHCP / Status)
            _SAFE_KW = (
                "through", "traffic", "flow", "flux", "stat", "usage", "data",
                "client", "device", "dhcp", "host", "sta", "connect", "user",
                "status", "overview", "info", "lan", "wan", "wlan", "wifi",
            )
            _DENY_KW = (
                "reboot", "reset", "restore", "upgrade", "update", "logout",
                "ping", "trace", "diag", "sms", "ussd", "wps", "clear", "del",
                "backup", "pass", "pwd", "pin", "puk", "format", "factory",
                "firewall", "dmz", "upnp", "ddns", "vpn", "tr069", "cwmp",
                "action", "login", "debug", "shell", "cmd", "export", "import",
            )

            safe_candidates = []
            seen_cand = set()
            for rel, txt in menu_texts:
                for m in re.finditer(r'([A-Za-z0-9_./\-]+\.(?:asp|html?))', txt, re.I):
                    page = m.group(1).strip()
                    low_p = page.lower()
                    if any(dk in low_p for dk in _DENY_KW):
                        continue
                    # Inspect same line for human label (or resolve str_menu.js var on same line)
                    lstart = txt.rfind("\n", 0, m.start()) + 1
                    lend = txt.find("\n", m.end())
                    if lend == -1:
                        lend = len(txt)
                    line = txt[lstart:lend]
                    resolved_line = line
                    for ident in re.findall(r"\b([A-Za-z_][A-Za-z0-9_]{2,40})\b", line):
                        if ident in str_labels:
                            resolved_line += " " + str_labels[ident]
                    low_ctx = (low_p + " " + resolved_line).lower()
                    if any(dk in low_ctx for dk in _DENY_KW):
                        continue
                    if any(sk in low_ctx for sk in _SAFE_KW):
                        # Priority: throughput/traffic/client/device/dhcp first
                        prio = 0 if any(k in low_ctx for k in ("through", "traffic", "flow", "client", "device", "dhcp", "host", "sta")) else 1
                        url = urllib.parse.urljoin(self.base + "/", page)
                        if self.ip in url and url not in seen_cand and url.replace(self.base, "") not in tab_shells:
                            seen_cand.add(url)
                            safe_candidates.append((prio, url, resolved_line.strip()[:80]))

            safe_candidates.sort(key=lambda x: x[0])

            # 4) Safely fetch up to 6 allowlisted read-only subpages & extract EE.../FF... hex IDs
            found_ff = []
            found_ee = {}
            for _prio, url, hint_line in safe_candidates[:6]:
                try:
                    r = self._get(url, referer=self.base + "/index.htm", timeout=2.5)
                    if not r.ok or not r.text or self._looks_logged_out(r.text):
                        continue
                    rel = r.url.replace(self.base, "")
                    out["safe_pages_read"].append(rel)
                    txt = r.text
                    for fm in _PT10_LIST_HEX_RE.finditer(txt):
                        fid = fm.group(1)
                        if fid != PT10_CARRIER_LIST_ID and fid not in PT10_CARRIER_TAGS:
                            ctx_b = txt[max(0, fm.start() - 90):fm.start()]
                            if re.search(r'(?:pull_leafs|list\s*=|_pull_leafs_all_)', ctx_b, re.I):
                                if fid not in found_ff:
                                    found_ff.append(fid)
                    for em in _PT10_LEAF_HEX_RE.finditer(txt):
                        hid = em.group(1)
                        if hid not in PT10_SINGLE_IDS and hid not in found_ee:
                            lstart = txt.rfind("\n", 0, em.start()) + 1
                            lend = txt.find("\n", em.end())
                            if lend == -1:
                                lend = len(txt)
                            lctx = txt[max(lstart, em.start() - 70):min(lend, em.end() + 70)]
                            words = [w for w in re.findall(r"[A-Za-z][A-Za-z0-9_]{2,22}", lctx)
                                     if w.lower() not in ("var", "let", "const", "function", "return", "null", "true", "false",
                                                          "document", "getelementbyid", "innerhtml", "text", "val", "find",
                                                          "node", "list", "cmd", "data", "xml", "str", "span", "div", "input")
                                     and not w.startswith(("EE", "FF"))]
                            found_ee[hid] = "/".join(dict.fromkeys(words[:3])) or rel.rsplit("/", 1)[-1][:18]
                except Exception:
                    continue

            # 5) Safely inspect up to 6 discovered FF... lists via read-only _pull_leafs_all_
            def _redact_sample(v: str) -> str:
                sv = str(v or "").strip()
                if not sv:
                    return ""
                if _norm_mac(sv):
                    return "MAC_OK"
                if _IPV4_RE.fullmatch(sv):
                    return "IP_OK"
                if re.fullmatch(r"-?\d+(?:\.\d+)?", sv):
                    return sv[:16]
                return f"str({len(sv)})"

            for fid in found_ff[:6]:
                xml = self._call_dataapi("_pull_leafs_all_", f"list={fid}")
                if not xml:
                    continue
                lv, rw = _parse_xml_leaves(xml)
                has_mac = any(_norm_mac(v) for row in rw for v in row.values()) or any(_norm_mac(v) for v in lv.values())
                if has_mac and fid not in self._discovered_dev_lists:
                    self._discovered_dev_lists.append(fid)
                sample_row = {}
                if rw:
                    sample_row = {k: _redact_sample(v) for k, v in list(rw[0].items())[:8]}
                elif lv:
                    sample_row = {k: _redact_sample(v) for k, v in list(lv.items())[:8]}
                out["found_lists"][fid] = {"rows": len(rw), "mac": has_mac, "sample": sample_row}

            # 6) Safely pull up to 18 discovered EE... leaves in 1-2 GETs & show redacted value shapes
            ee_ids = list(found_ee.keys())[:18]
            for i in range(0, len(ee_ids), 10):
                batch = ee_ids[i:i + 10]
                node_param = "".join(h + ";" for h in batch)
                xml = self._call_dataapi("_pull_leaf_val_", f"node={node_param}")
                lv, _ = _parse_xml_leaves(xml) if xml else ({}, [])
                for hid in batch:
                    val = _redact_sample(lv.get(hid, "")) if hid in lv else ""
                    out["found_leaves"][hid] = f"{found_ee[hid]}={val}" if val else found_ee[hid]

            return out

    def snapshot_all(self):
        self._ensure()

        # 1) IMMEDIATELY query the confirmed live MTN PT10 hex IDs (2 fast GET requests,
        #    < 250ms total). Never block first telemetry behind any page crawling.
        known_leaves, carrier_rows, first_xml = self._pull_pt10_known()
        if not known_leaves and not carrier_rows:
            # Session or token cookie may have expired — re-login once and retry
            self.logged_in = False
            self._ensure()
            known_leaves, carrier_rows, first_xml = self._pull_pt10_known()

        # 2) Run passive static menu*.js inspection ONCE after first poll succeeds
        #    (never fetches .asp pages, never spams GoAhead).
        if not self._discovered:
            try:
                self.discover()
            except Exception:
                pass

        leaves = dict(known_leaves)
        rows = []

        # Pull any confirmed connected-device FF... list discovered during diagnostics
        for fid in self._discovered_dev_lists[:2]:
            xml_dev = self._call_dataapi("_pull_leafs_all_", f"list={fid}")
            if xml_dev:
                lv_d, rw_d = _parse_xml_leaves(xml_dev)
                rows.extend(rw_d)
                for k, v in lv_d.items():
                    leaves.setdefault(k, v)

        self._diag_info["pt10_signal"] = {
            k: known_leaves[k]
            for k in ("mode", "conn_status", "nr_rsrp", "nr_rsrq", "nr_sinr", "lte_rsrp", "lte_sinr", "band", "pci")
            if k in known_leaves
        }
        self._diag_info["live_keys_count"] = len(leaves)
        self._diag_info["last_leaf_keys"] = sorted(leaves.keys())[:30]
        if not leaves and not rows and first_xml:
            self._diag_info["sample_xml"] = re.sub(r"\s+", " ", first_xml).strip()[:400]
        else:
            self._diag_info.pop("sample_xml", None)

        devices = self._extract_devices(leaves, rows)
        net, hi, flow_new = self._extract_metrics(leaves)
        if known_leaves.get("conn_status"):
            hi["network_status"] = known_leaves["conn_status"]
        if known_leaves.get("lte_rsrp"):
            net.setdefault("lte_rsrp", known_leaves["lte_rsrp"])
        if known_leaves.get("lte_rsrq"):
            net.setdefault("lte_rsrq", known_leaves["lte_rsrq"])
        if known_leaves.get("lte_sinr"):
            net.setdefault("lte_sinr", known_leaves["lte_sinr"])
        runtime = {"real_fwversion": hi.get("firmware") or "PT10", "board_type": hi.get("model") or "MTN PT10 5G"}
        return {
            "all_device": {"data": {"clients": devices}} if devices else {},
            "home_info": hi,
            "flow_new": flow_new,
            "flow": flow_new,
            "sys_status": hi,
            "runtime": runtime,
            "network": net,
            "dhcp_data": {},
        }

    def slow_snapshot(self):
        self._ensure()
        return {k: {} for k in (
            "topology", "log", "module_log", "access",
            "url_filter", "ip_filter_mode", "mac_filter", "parent_control",
        )}

    # ---------------------------------------------------------- ZLT-only API
    def cmd(self, cmd, method="GET", extra=None, _retried=False):
        raise RouterError(
            "feature not available on MTN PT10 (read-only monitor mode)")

    def build(self, cmd, method="GET"):
        raise RouterError("feature not available on MTN PT10")
