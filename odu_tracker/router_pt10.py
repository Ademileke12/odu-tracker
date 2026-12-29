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
            if flat_rec and (
                any(_norm_mac(v) for v in flat_rec.values())
                or tag.lower() in ("list", "row", "item", "entry", "client", "host", "iface", "interface")
            ):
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
        self._discovered_traffic_lists = []
        self._traffic_byte_tags = {}  # fid -> (rx_tag, tx_tag) remembered from biggest byte columns
        self._bound_leaves = {}   # role -> EE... hex id (wan_rx, wan_tx, wan_total, wan_ip, fw, uptime)
        self._usage_peak_mb = 0.0
        self._usage_offset_mb = 0.0
        self._last_raw_mb = None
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
    def _parse_visible_menus(self):
        """Read ONLY static menu JS files (/pmenu.js, /str_menu.js, /menu*.js)
        to build the exact map of visible pages on this PT10 router.

        PT10 menuList uses 4-tuples WITHOUT '.asp':
            "<32-hex-hash>", 0, <level>, str_menu.<key>
        and /pmenu.js visibleMenuList lists the hashes actually enabled.
        """
        str_labels = {}
        try:
            rs = self._get("/str_menu.js", referer=self.base + "/index.htm", timeout=2.0)
            if rs.ok and rs.text and not self._looks_logged_out(rs.text):
                # Handles: str_menu.foo = "Bar", foo: "Bar", var foo = "Bar"
                for m in re.finditer(r'(?:str_menu\.|\b)([A-Za-z0-9_]+)\s*[:=]\s*["\']([^"\']{1,60})["\']', rs.text):
                    str_labels[m.group(1)] = m.group(2).strip()
        except Exception:
            pass

        visible_hashes = set()
        try:
            rp = self._get("/pmenu.js", referer=self.base + "/index.htm", timeout=2.0)
            if rp.ok and rp.text and not self._looks_logged_out(rp.text):
                for h in re.findall(r'["\']([0-9a-f]{32})["\']', rp.text, re.I):
                    visible_hashes.add(h.lower())
        except Exception:
            pass

        menu_files = (
            "/menu.js", "/menu_network.js", "/menu_mobile.js",
            "/menu_wifi.js", "/menu_settings.js", "/menu_home.js",
        )
        menu_js_ok = []
        all_entries = {}   # hash -> (key, label, source_js)
        for mf in menu_files:
            try:
                r = self._get(mf, referer=self.base + "/index.htm", timeout=2.0)
                if not r.ok or not r.text or self._looks_logged_out(r.text):
                    continue
                menu_js_ok.append(mf)
                # 4-tuple: "<32-hex>", <num>, <num>, str_menu.<key>
                for m in re.finditer(
                    r'["\']([0-9a-f]{32})["\']\s*,\s*\d+\s*,\s*\d+\s*,\s*(?:str_menu\.)?([A-Za-z0-9_]+)',
                    r.text, re.I,
                ):
                    h = m.group(1).lower()
                    key = m.group(2)
                    label = str_labels.get(key) or key
                    all_entries.setdefault(h, (key, label, mf))
            except Exception:
                continue

        # Also include well-known status/dev_info hashes even if omitted from visibleMenuList
        always_ok = {"be34cab80118d6e093fa23d93f71be94", "9f0f571fa1975504534152a41c79c455"}
        visible_entries = []
        for h, (key, label, mf) in all_entries.items():
            if not visible_hashes or h in visible_hashes or h in always_ok:
                visible_entries.append((h, key, label, mf))
        # Include any visible_hashes not yet named in menu*.js (rare)
        for h in sorted(visible_hashes):
            if h not in all_entries:
                visible_entries.append((h, h[:8], h[:8], "/pmenu.js"))

        self._diag_info["api_url"] = self._api_url.replace(self.base, "")
        self._diag_info["menu_js_ok"] = menu_js_ok
        self._diag_info["visible_menu_map"] = {
            key: f"{h[:8]} ({label})" if label != key else h[:8]
            for h, key, label, _ in visible_entries[:35]
        }
        return visible_entries, str_labels

    @staticmethod
    def _classify_menu_page(key: str, label: str) -> str:
        """Strictly classify a PT10 menu entry into a SAFE read-only telemetry
        bucket ('devices', 'traffic', 'info') or '' (skip / never fetch!)."""
        ctx = f"{key} {label}".lower()
        # Hard denylist: NEVER touch write/action/diagnostic/auth/config pages
        deny = (
            "reboot", "reset", "restore", "upgrade", "update", "logout",
            "ping", "trace", "diag", "sms", "ussd", "wps", "clear", "del",
            "backup", "pass", "pwd", "pin", "puk", "format", "factory",
            "wizard", "clone", "filter", "firewall", "dmz", "upnp", "ddns",
            "vpn", "tr069", "cwmp", "syslog", "time", "ntp", "route", "nat",
            "port", "alg", "dns", "apn", "band", "lock", "bridge", "parent",
            "bind", "static", "qos", "dos", "acl", "block", "trusted", "guest",
            "security", "schedule", "opermode", "connmode", "detect", "cfg",
            "config", "setting", "basic", "adv", "wpscfg", "macclone",
        )
        # Explicit safe telemetry exceptions that might otherwise look generic
        if key.lower() in ("ntwwan", "dev_info", "devinfo", "status"):
            return "info"
        if any(dk in ctx for dk in deny):
            return ""
        if any(k in ctx for k in ("client", "station", "sta", "dhcp", "host", "attach", "online", "connected", "user", "devlist", "dev_list", "lan_dev", "wlanstat", "wifistat", "terminal", "access_dev")):
            return "devices"
        if any(k in ctx for k in ("through", "traffic", "flow", "flux", "stat", "usage", "data", "byte", "packet", "count", "monitor", "meter", "volume", "speed", "rate")):
            return "traffic"
        if any(k in ctx for k in ("status", "dev_info", "devinfo", "sysinfo", "overview", "wan", "mobile", "cellular", "info")):
            return "info"
        return ""

    @staticmethod
    def _redact_sample(v: str) -> str:
        sv = str(v or "").strip()
        if not sv:
            return ""
        if _norm_mac(sv):
            return "MAC_OK"
        if _IPV4_RE.fullmatch(sv):
            return "IP_OK"
        if re.fullmatch(r"-?\d+(?:\.\d+)?(?:\s*(?:B|KB|MB|GB|TB|bps|Kbps|Mbps))?", sv, re.I):
            return sv[:20]
        return f"str({len(sv)})"

    def discover(self):
        """Safely inspect visible PT10 menus + up to 6 strictly read-only
        telemetry pages (Devices, Throughput/Traffic, Status/DevInfo/WAN) to
        auto-bind Connected Devices (FF... lists), WAN Traffic counters, and
        WAN IP / Firmware / Uptime — without ever touching risky .asp handlers.
        """
        self._discovered = True
        visible_entries, str_labels = self._parse_visible_menus()

        # Pick at most 6 strictly read-only telemetry pages: devices & traffic FIRST
        prio_order = {"devices": 0, "traffic": 1, "info": 2}
        candidates = []
        for h, key, label, _mf in visible_entries:
            if not re.fullmatch(r"[0-9a-f]{32}", h):
                continue
            bucket = self._classify_menu_page(key, label)
            if bucket:
                candidates.append((prio_order[bucket], bucket, h, key, label))
        candidates.sort(key=lambda x: x[0])

        safe_pages_read = []
        candidate_ff = {}   # fid -> bucket
        candidate_ee = {}   # hid -> (bucket, hint)

        for _p, bucket, h, key, label in candidates[:6]:
            try:
                r = self._get(f"/{h}.asp", referer=self.base + "/index.htm", timeout=2.5)
                if not r.ok or not r.text or self._looks_logged_out(r.text):
                    continue
                rel = f"/{h}.asp"
                safe_pages_read.append(f"{key}:{h[:8]}")
                txt = r.text
                # Extract FF... list IDs passed to pull_leafs / list=
                for fm in _PT10_LIST_HEX_RE.finditer(txt):
                    fid = fm.group(1)
                    if fid == PT10_CARRIER_LIST_ID or fid in PT10_CARRIER_TAGS:
                        continue
                    ctx_b = txt[max(0, fm.start() - 100):fm.start()]
                    if re.search(r'(?:pull_leafs|list\s*=|_pull_leafs_all_)', ctx_b, re.I):
                        candidate_ff.setdefault(fid, bucket)
                # Extract EE... leaf IDs + same-line / preceding-line label hint
                for em in _PT10_LEAF_HEX_RE.finditer(txt):
                    hid = em.group(1)
                    if hid in PT10_SINGLE_IDS or hid in candidate_ee:
                        continue
                    lstart = txt.rfind("\n", 0, em.start()) + 1
                    lend = txt.find("\n", em.end())
                    if lend == -1:
                        lend = len(txt)
                    lctx = txt[max(lstart, em.start() - 90):min(lend, em.end() + 90)]
                    # Resolve any str_* JS labels on the same line
                    extra_lbls = []
                    for ident in re.findall(r"\b([A-Za-z_][A-Za-z0-9_]{2,32})\b", lctx):
                        if ident in str_labels:
                            extra_lbls.append(str_labels[ident])
                    words = [w for w in re.findall(r"[A-Za-z][A-Za-z0-9_]{2,24}", lctx)
                             if w.lower() not in (
                                 "var", "let", "const", "function", "return", "null", "true", "false",
                                 "document", "getelementbyid", "innerhtml", "text", "val", "find",
                                 "node", "list", "cmd", "data", "xml", "str", "span", "div", "input",
                                 "pull", "leaf", "srv", "err", "cb", "html", "attr", "show", "hide",
                             ) and not w.startswith(("EE", "FF"))]
                    hint = "/".join(dict.fromkeys((extra_lbls + words)[:4])) or key
                    candidate_ee[hid] = (bucket, hint)
                time.sleep(0.05)
            except Exception:
                continue

        # Probe discovered FF... lists (max 8) via read-only _pull_leafs_all_
        dev_lists = []
        traffic_lists = []
        found_lists_diag = {}
        _WAN_ROW_KW = ("mtn", "internet", "wan", "wwan", "mobile", "lte", "5g", "nr", "rmnet", "ccmni", "cellular", "modem", "pdn", "ppp", "usb")
        _LAN_ROW_KW = ("lan", "br0", "wlan", "wifi", "lo", "local")

        for fid, bucket in list(candidate_ff.items())[:8]:
            xml = self._call_dataapi("_pull_leafs_all_", f"list={fid}")
            if not xml:
                continue
            lv, rw = _parse_xml_leaves(xml)
            has_mac = any(_norm_mac(v) for row in rw for v in row.values()) or any(_norm_mac(v) for v in lv.values())
            if has_mac and fid not in dev_lists:
                dev_lists.append(fid)
            # Check if this list is a WAN/LAN interface throughput table
            has_wan_iface = False
            for row in rw:
                vals_low = " ".join(str(v).lower() for v in row.values())
                has_big_num = any((_to_float(v) or 0) >= 1000 for v in row.values() if not _norm_mac(v) and not _IPV4_RE.fullmatch(str(v).strip()))
                if has_big_num and any(w in vals_low for w in _WAN_ROW_KW) and not all(w in vals_low for w in ("lan",)):
                    has_wan_iface = True
            if (has_wan_iface or (bucket == "traffic" and rw and not has_mac)) and fid not in traffic_lists:
                traffic_lists.append(fid)
            sample_rows = []
            for row in rw[:3]:
                sample_rows.append({k: self._redact_sample(v) for k, v in list(row.items())[:8]})
            if not sample_rows and lv:
                sample_rows.append({k: self._redact_sample(v) for k, v in list(lv.items())[:8]})
            found_lists_diag[fid] = {"b": bucket, "rows": len(rw), "mac": has_mac, "s": sample_rows}

        # Probe discovered EE... leaves (max 30, in batches of 10 via semicolon-delimited node=)
        bound = {}
        traffic_cands = {}
        info_cands = {}
        ee_items = list(candidate_ee.items())[:30]
        for i in range(0, len(ee_items), 10):
            batch = ee_items[i:i + 10]
            node_param = "".join(hid + ";" for hid, _ in batch)
            xml = self._call_dataapi("_pull_leaf_val_", f"node={node_param}")
            lv, _ = _parse_xml_leaves(xml) if xml else ({}, [])
            for hid, (bucket, hint) in batch:
                raw_v = str(lv.get(hid, "")).strip()
                if not raw_v or raw_v in ("--", "N/A"):
                    continue
                low_h = hint.lower()
                red = self._redact_sample(raw_v)
                if bucket == "traffic":
                    traffic_cands[hid] = f"{hint}={red}"
                else:
                    info_cands[hid] = f"{hint}={red}"

                # Auto-bind WAN IP, Firmware, Uptime
                if "wan_ip" not in bound and _IPV4_RE.fullmatch(raw_v):
                    if not raw_v.startswith(("192.168.", "127.", "0.", "255.", "10.0.0.1")):
                        bound["wan_ip"] = hid
                    elif "wan" in low_h and "ip" in low_h and raw_v != self.ip:
                        bound["wan_ip"] = hid
                if "fw" not in bound and (raw_v.upper().startswith("PT10") or any(k in low_h for k in ("fw", "firmware", "soft", "sw_ver"))):
                    if len(raw_v) >= 4 and any(ch.isdigit() for ch in raw_v):
                        bound["fw"] = hid
                if "uptime" not in bound and any(k in low_h for k in ("uptime", "run_time", "runtime", "up_time")):
                    bound["uptime"] = hid

                # Auto-bind WAN traffic byte counters (STRICTLY exclude LAN, uptime & packet counts!)
                if any(sk in low_h for sk in ("lan", "wlan", "wifi", "pkt", "packet", "err", "drop", "rate", "speed", "bps", "limit", "quota", "uptime", "up_time", "runtime", "update")):
                    continue
                mb = _parse_bytes_to_mb(hint, raw_v)
                if mb is not None and any(k in low_h for k in ("byte", "oct", "flow", "flux", "traffic", "usage", "rx", "tx", "recv", "sent", "download", "upload", "dl_", "ul_")):
                    if any(k in low_h for k in ("rx", "recv", "download", "dl_")):
                        bound.setdefault("wan_rx", hid)
                    elif any(k in low_h for k in ("tx", "sent", "upload", "ul_")):
                        bound.setdefault("wan_tx", hid)
                    elif any(k in low_h for k in ("total", "all", "sum", "month")):
                        bound.setdefault("wan_total", hid)

        self._discovered_dev_lists = dev_lists
        self._discovered_traffic_lists = traffic_lists
        self._bound_leaves = bound
        self._hex_hints = {hid: hint for hid, (_b, hint) in candidate_ee.items()}
        self._diag_info["safe_asp_read"] = safe_pages_read
        self._diag_info["dev_lists"] = dev_lists
        self._diag_info["traffic_lists"] = traffic_lists
        self._diag_info["bound_leaves"] = bound
        self._diag_info["found_lists"] = found_lists_diag
        self._diag_info["traffic_cands"] = traffic_cands
        self._diag_info["info_cands"] = dict(list(info_cands.items())[:15])

    def _extract_wan_traffic_from_rows(self, rows: list, fid: str = ""):
        """Extract WAN (MTN Internet) RX/TX MB from an interface statistics table,
        strictly excluding LAN / Wi-Fi rows and packet counts."""
        _WAN_KW = ("mtn", "internet", "wan", "wwan", "mobile", "lte", "5g", "nr", "rmnet", "ccmni", "cellular", "modem", "pdn", "ppp")
        _LAN_KW = ("lan", "br0", "wlan", "wifi", "lo", "eth0")

        def _val_to_mb(sv: str):
            raw_f = _to_float(sv)
            if raw_f is None or raw_f < 0:
                return None, None
            low_v = sv.lower()
            if "tb" in low_v:
                return raw_f * 1024.0 * 1024.0, raw_f * (1024.0 ** 4)
            if "gb" in low_v:
                return raw_f * 1024.0, raw_f * (1024.0 ** 3)
            if "mb" in low_v:
                return raw_f, raw_f * (1024.0 ** 2)
            if "kb" in low_v:
                return raw_f / 1024.0, raw_f * 1024.0
            # Untagged table numbers on embedded routers are raw bytes, never MB!
            return raw_f / (1024.0 * 1024.0), raw_f

        best_dl = None
        best_ul = None
        pinned = self._traffic_byte_tags.get(fid) if fid else None
        for row in rows:
            vals_str = " ".join(str(v).lower() for v in row.values())
            if any(lk in vals_str for lk in _LAN_KW) and not any(wk in vals_str for wk in ("mtn", "internet", "wwan", "mobile", "lte", "5g", "rmnet", "ccmni")):
                continue
            if not any(wk in vals_str for wk in _WAN_KW):
                continue

            if pinned and (pinned[0] in row or (len(pinned) > 1 and pinned[1] in row)):
                mb0, _ = _val_to_mb(str(row.get(pinned[0], "")))
                mb1, _ = _val_to_mb(str(row.get(pinned[1], ""))) if len(pinned) > 1 else (None, None)
                if mb0 is not None:
                    best_dl = max(best_dl or 0.0, mb0)
                if mb1 is not None:
                    best_ul = max(best_ul or 0.0, mb1)
                continue

            nums = []
            for k, v in row.items():
                sv = str(v or "").strip()
                if not sv or _norm_mac(sv) or _IPV4_RE.fullmatch(sv):
                    continue
                lk = k.lower()
                if any(pk in lk for pk in ("pkt", "packet", "err", "drop", "id")):
                    continue
                mb, raw_b = _val_to_mb(sv)
                if mb is not None and raw_b is not None:
                    nums.append((raw_b, mb, k, lk))
            if not nums:
                continue
            rx_tagged = [(m, k) for _b, m, k, lk in nums if any(w in lk for w in ("rx", "recv", "download", "dl_"))]
            tx_tagged = [(m, k) for _b, m, k, lk in nums if any(w in lk for w in ("tx", "sent", "upload", "ul_"))]
            if rx_tagged or tx_tagged:
                if rx_tagged:
                    best_dl = max(best_dl or 0.0, max(m for m, _ in rx_tagged))
                if tx_tagged:
                    best_ul = max(best_ul or 0.0, max(m for m, _ in tx_tagged))
            else:
                nums.sort(key=lambda x: x[0], reverse=True)
                # Pick top 2 byte-scale columns (bytes are >> packets) and pin their tags!
                byte_cols = [(m, k) for b, m, k, _lk in nums[:2] if b >= 102400 or m >= 0.1]
                if len(byte_cols) >= 2:
                    best_dl = max(best_dl or 0.0, byte_cols[0][0])
                    best_ul = max(best_ul or 0.0, byte_cols[1][0])
                    if fid:
                        self._traffic_byte_tags[fid] = (byte_cols[0][1], byte_cols[1][1])
                elif len(byte_cols) == 1:
                    best_dl = max(best_dl or 0.0, byte_cols[0][0])
                    if fid:
                        self._traffic_byte_tags[fid] = (byte_cols[0][1],)
        return best_dl, best_ul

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
        """On-demand diagnostic view of discovered visible PT10 menus, safe pages,
        connected-device lists, and traffic counter hex IDs."""
        with self._lock:
            self._ensure()
            if not self._discovered or not self._diag_info.get("visible_menu_map"):
                self.discover()
            return {
                "visible_menu_map": self._diag_info.get("visible_menu_map") or {},
                "safe_asp_read": self._diag_info.get("safe_asp_read") or [],
                "dev_lists": self._diag_info.get("dev_lists") or [],
                "traffic_lists": self._diag_info.get("traffic_lists") or [],
                "bound_leaves": self._diag_info.get("bound_leaves") or {},
                "found_lists": self._diag_info.get("found_lists") or {},
                "traffic_cands": self._diag_info.get("traffic_cands") or {},
                "info_cands": self._diag_info.get("info_cands") or {},
            }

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

        # Pull any confirmed connected-device FF... list discovered from visible menus
        for fid in self._discovered_dev_lists[:2]:
            xml_dev = self._call_dataapi("_pull_leafs_all_", f"list={fid}")
            if xml_dev:
                lv_d, rw_d = _parse_xml_leaves(xml_dev)
                rows.extend(rw_d)
                for k, v in lv_d.items():
                    leaves.setdefault(k, v)

        # Pull any confirmed WAN traffic FF... table (strictly WAN/MTN Internet rows, never LAN)
        table_dl_mb = None
        table_ul_mb = None
        for fid in self._discovered_traffic_lists[:2]:
            xml_tr = self._call_dataapi("_pull_leafs_all_", f"list={fid}")
            if xml_tr:
                _lv_t, rw_t = _parse_xml_leaves(xml_tr)
                dl_m, ul_m = self._extract_wan_traffic_from_rows(rw_t, fid=fid)
                if dl_m is not None:
                    table_dl_mb = max(table_dl_mb or 0.0, dl_m)
                if ul_m is not None:
                    table_ul_mb = max(table_ul_mb or 0.0, ul_m)

        # Pull any confirmed EE... leaves (WAN RX/TX, WAN IP, Firmware, Uptime) in 1 GET
        if self._bound_leaves:
            ids_unique = list(dict.fromkeys(self._bound_leaves.values()))
            node_param = "".join(h + ";" for h in ids_unique)
            xml_b = self._call_dataapi("_pull_leaf_val_", f"node={node_param}")
            if xml_b:
                lv_b, _ = _parse_xml_leaves(xml_b)
                role_map = {
                    "wan_rx": "wan_rx_bytes",
                    "wan_tx": "wan_tx_bytes",
                    "wan_total": "wan_total_bytes",
                    "wan_ip": "wan_ip",
                    "fw": "fw_ver",
                    "uptime": "uptime",
                }
                for role, hid in self._bound_leaves.items():
                    if hid in lv_b and role in role_map:
                        leaves[role_map[role]] = lv_b[hid]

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
        # Apply table-derived WAN traffic when present (with reboot-safe offset tracking)
        if table_dl_mb is not None or table_ul_mb is not None:
            raw_comb = (table_dl_mb or 0.0) + (table_ul_mb or 0.0)
            if self._last_raw_mb is not None and raw_comb + 1.0 < self._last_raw_mb:
                self._usage_offset_mb += self._last_raw_mb
            self._last_raw_mb = raw_comb
            total_mb = max(self._usage_peak_mb, self._usage_offset_mb + raw_comb)
            if total_mb >= float(flow_new.get("mon_download_flow") or 0):
                self._usage_peak_mb = total_mb
                flow_new["mon_download_flow"] = round(total_mb, 2)
                if table_dl_mb is not None:
                    flow_new["dl_mon_flow"] = round(table_dl_mb, 2)
                if table_ul_mb is not None:
                    flow_new["ul_mon_flow"] = round(table_ul_mb, 2)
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
