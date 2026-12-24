"""Client for the MTN ODU (ZLT X28 / ZLT T300 class) web API.

Reverse-engineered from the device's bundled Vue SPA:
  endpoint : POST http://<ip>/cgi-bin/http.cgi
  body     : JSON  {"cmd": <int>, "method": "GET"|"POST", "sessionId": <str>,
                    "token": <str> (only for method=POST)}
Login handshake (exactly as the web UI does):
  1. cmd 232 GET            -> pre-login "token" (also reports lock state)
  2. cmd 100 POST           -> {username:"admin", passwd: sha256(token+password),
                               isAutoUpgrade:"1", isCheckPasswd:"1"}
                               response carries the session token ("sessionId")
  3. cmd 233 GET (resetLoginTime) -> refreshed "token" for subsequent POSTs
All POST requests include the latest "token"; each POST response is followed by
a token-refresh call (that is what the SPA's axios interceptor does).

Airtel's ODU speaks the same handshake over the same endpoint but addresses
each command by a fixed UUID instead of the numeric id - see UUID_CMDS. The
login negotiates the two (numeric first, so the MTN platform is untouched)
and everything else - Referer-only headers, one-shot write tokens, skipping
stray bytes before the JSON - follows from that. See _login_as / _post.
"""
import hashlib
import json
import secrets
import threading
import time
import uuid

import requests

# --- command ids -------------------------------------------------------------
CMD_WWANUP_HTTPD = 104
CMD_GET_BASIC = 80           # unauthenticated device info
CMD_LOGIN = 100
CMD_LOGOUT = 101
CMD_SYS_STATUS = 113
CMD_DHCP_FILTER_DATA = 3
CMD_DEVICE_TIME = 11
CMD_GET_SMS_SETTING = 16
CMD_SYSTEM_LOG = 17
CMD_PORT_FILTER = 21
CMD_MAC_FILTER_DATA = 23
CMD_GET_IP_BAND = 24
CMD_URL_FILTER = 26
CMD_PORT_FORWARD = 27
CMD_IP_FILTER_MODE = 28
CMD_URL_FILTER_MODE = 29
CMD_IPPORT_DATA = 32
CMD_BASIC_INFO = 80
CMD_ARP_BIND = 83
CMD_RESET_DEVICE = 112
CMD_RESERVED_IP = 115
CMD_GET_IPINFO = 133
CMD_PIN_STATUS = 134
CMD_STATIC_ROUTE = 164
CMD_GET_RUNTIME = 207
CMD_DHCP_INFO = 208
CMD_GET_NETWORK = 218
CMD_ALL_DEVICE = 223
CMD_WIFI_NUM_A = 224
CMD_WIFI_NUM_B = 225
CMD_GET_ACCESS = 230             # alias in app.js (230/231 switch)
CMD_GET_ACCESS_CTRL = 345        # LAN/WAN access control lists
CMD_LOGIN_LOCK = 232
CMD_RESET_LOGIN_TIME = 233
CMD_TELNET = 234
CMD_MODULE_LOG = 236
CMD_ADB = 237
CMD_EXPORT_LOG = 241
CMD_SIM_SWITCH = 246
CMD_ESIM_DATA = 247
CMD_APN_LIST = 248
CMD_TIME_RESTART = 263
CMD_DDOS = 275
CMD_TOPOLOGY = 315
CMD_LOG_INFO = 322
CMD_ABNORM_REBOOT = 328
CMD_UPNP = 333
CMD_FLOW = 337               # monthly flow + limits
CMD_FLOW_NEW = 355           # newer variant (sys_used_flow / usr_total_flow)
CMD_PARENT_RIGHT = 385
CMD_PARENT_SET = 391
CMD_PARENT_CTRL = 397
CMD_HOME_INFO = 402
CMD_WIFI_ADV = 410
CMD_POWER = 411
CMD_PROFILE_LIST = 542
CMD_SYS_MODE = 548
CMD_BATTERY = 1005

# --- UUID dialect (Airtel's ODU firmware) -----------------------------------
# The same /cgi-bin/http.cgi handshake, but this firmware addresses every
# endpoint by a fixed UUID instead of the numeric id above. Each value is an
# endpoint address read off the device's own web app - an address, not a
# credential; the tokens themselves are minted per login and per write and
# never appear here. The numeric id of the same call is echoed in the reply.
UUID_CMDS = {
    "login_token": "3830c61a-620d-47da-ae47-33d8401401c4",   # ggignore
    "login":       "d2aa9843-494b-4947-9621-a46ec652ecd9",
    "logout":      "677d89ca-2e5c-4481-81e3-cb6965ae77da",
    "write_token": "f3b70f2f-8721-48c4-87ec-22d8c92dd3c9",   # ggignore
    "prelogin":    "835e31b3-a45a-4504-80df-586bf8a509aa",
    "config":      "55f29f9b-20cd-4d72-ab20-63ba0b4d2a7a",
    "loop":        "2ee26212-96cc-45d3-8f0d-808e4cde884a",
    "status":      "f3e328b1-c743-4aaf-be88-fdb5e32d7e51",
    "netinfo":     "89af35c9-b448-4fc7-a477-828a3e9467f8",
    "device_info": "ece6b6d4-61c7-4dad-af23-c8249c75c58c",
    "stations":    "5332f5ee-5be9-4843-b85f-1b251aa5f4ff",
    "lan":         "97fc0d9d-ae10-48ae-91fd-79adcce320cf",
    "traffic":     "24959b3c-291a-47ff-83e6-bcce57de99a3",
}

# Which of our numeric ids each UUID endpoint answers. Only the ids this app
# actually asks for are listed; an unmapped id is sent as-is and the reply
# (or the silence) is what the post-login capability probe grades.
#   stations -> dhcp_list_info, the client list our device radar reads
#   loop     -> network_state / signal_lvl / network_operator (sys status)
#   netinfo  -> RSRP, SINR, CELL_ID, PCI, band, wan counters (signal + home)
#   lan      -> lanIp / main_dns / vice_dns / lease (the DHCP DNS push)
#   traffic  -> limitSize / flow_limit_unit (the plan quota meter)
UUID_BY_CMD = {
    CMD_WWANUP_HTTPD:     "prelogin",
    CMD_LOGIN:            "login",
    CMD_LOGOUT:           "logout",
    CMD_LOGIN_LOCK:       "login_token",
    CMD_ALL_DEVICE:       "stations",
    CMD_SYS_STATUS:       "loop",
    CMD_GET_NETWORK:      "netinfo",
    CMD_HOME_INFO:        "netinfo",
    CMD_GET_BASIC:        "config",
    CMD_DHCP_INFO:        "lan",
    CMD_DHCP_FILTER_DATA: "lan",
    CMD_FLOW:             "traffic",
    CMD_FLOW_NEW:         "traffic",
}

# Everything the UUID firmware uses for "your session is gone". All three
# mean the same thing and all three cost a re-login, exactly like NO_AUTH -
# the write flavour is "Invalid CSRF Token", since a write's token was minted
# against the session that just went away.
REAUTH_MESSAGES = ("NO_AUTH", "LOGIN_TIMEOUT", "Invalid CSRF Token")


class RouterError(Exception):
    pass


class NotAuthorized(RouterError):
    pass


class LoginLocked(RouterError):
    def __init__(self, seconds_left=None):
        self.seconds_left = seconds_left or 0
        msg = f"Router login locked for {seconds_left}s" if seconds_left else "Router login locked"
        super().__init__(msg)


class _DialectMismatch(RouterError):
    """This dialect got no login token: the router is not addressing cmds
    this way. Raised only BEFORE a password is sent, so a wrong password can
    never burn a second login attempt on a router that counts them."""


def _md5(text: str) -> str:
    return hashlib.md5(text.encode()).hexdigest()


def _ota_session_id() -> str:
    # The SPA builds sessionId = md5(random)+md5(random)
    return _md5(str(uuid.uuid4())) + _md5(str(uuid.uuid4()))


class OduRouter:
    """Thread-safe client for one router. Re-logins automatically on NO_AUTH."""

    kind = "zlt"
    # capability flags: everything this protocol can enforce. The poller and
    # web app gate ZLT-only features (vouchers, captive portal, blocking)
    # on these, so a ZTE/FibreX driver degrades honestly instead of 500ing.
    features = {"zlt": True, "vouchers": True, "portal": True}

    def __init__(self, ip="192.168.0.1", username="admin", password="", timeout=10):
        self.ip = ip
        self.username = username
        self.password = password
        self.base = f"http://{ip}/cgi-bin/http.cgi"
        self.timeout = timeout
        self.session_id = ""
        self.token = ""
        self.user_level = ""
        # dialect negotiation: "" = not confirmed yet (try numeric, then
        # UUID); "num" = MTN ODU, "uuid" = Airtel's firmware. Confirmed by
        # whichever handshake actually produced a login token.
        self.dialect = ""
        self._lock = threading.RLock()
        self._http = requests.Session()
        self._http.headers.update({
            "Content-Type": "application/json",
            # Referer and nothing else. An Origin header - harmless on the
            # MTN unit, and the obvious thing to send alongside it - makes
            # the UUID firmware treat the request as cross-site: it answers
            # NO_AUTH and throws the session away.
            "Referer": f"http://{ip}/index.html",
        })
        self.logged_in = False

    # ------------------------------------------------------------- transport
    def _addr(self, cmd):
        """The address this dialect wants for a numeric cmd id."""
        if self.dialect == "uuid" and not isinstance(cmd, str):
            return UUID_CMDS.get(UUID_BY_CMD.get(cmd), cmd)
        return cmd

    def _post(self, payload: dict):
        with self._lock:
            payload["cmd"] = self._addr(payload.get("cmd"))
            if payload.get("method") == "POST":
                if self.dialect == "uuid":
                    # writes carry a CSRF token and it really is one-shot:
                    # the firmware rotates it the moment a write uses it, so
                    # it is minted here, immediately before each POST, and
                    # never cached - reusing a spent token costs the whole
                    # session, not just the call. The login posts the token
                    # it was challenged with instead.
                    if payload.get("cmd") != UUID_CMDS["login"]:
                        payload["token"] = self._write_token()
                        # minting it may have re-logged in, and this
                        # firmware hands the session id back on login -
                        # carry the live one, not the stale one
                        if self.session_id:
                            payload["sessionId"] = self.session_id
                elif self.token:
                    payload["token"] = self.token
            body = json.dumps(payload, ensure_ascii=False)
            resp = self._http.post(self.base, data=body, timeout=self.timeout)
            resp.raise_for_status()
            # Some builds prefix the JSON with stray bytes; the stock web app
            # skips to the first brace rather than trusting the whole body,
            # so do the same.
            raw = resp.text
            start = raw.find("{")
            if start >= 0:
                try:
                    data = json.loads(raw[start:])
                except ValueError:
                    data = None
            else:
                data = None
            if not isinstance(data, dict):
                raise RouterError(f"Non-JSON response: {raw[:120]!r}")
            # SPA behavior: after every POST (except cmd 233) refresh the token.
            # The UUID firmware has no reset-login-time endpoint - its writes
            # take a fresh one-shot token instead - so it is left alone.
            if (
                payload.get("method") == "POST"
                and self.dialect != "uuid"
                and payload.get("cmd") not in (CMD_RESET_LOGIN_TIME, CMD_LOGIN)
                and data.get("sessionId") is not None
            ):
                self._maybe_refresh_token(data.get("sessionId") or self.session_id)
            return data

    def _write_token(self, _retried=False):
        """Mint the one-shot CSRF token every UUID-dialect write needs."""
        try:
            data = self._post({"cmd": UUID_CMDS["write_token"], "method": "GET",
                               "sessionId": self.session_id or ""})
        except RouterError:
            data = {}
        token = (data or {}).get("token") or ""
        if not token and str((data or {}).get("message") or "") in REAUTH_MESSAGES:
            if not _retried:      # lapsed session: log back in and mint again
                self.login()
                return self._write_token(_retried=True)
            raise NotAuthorized("Router session lost while minting a write token")
        if not token:
            raise RouterError("Router did not issue a token for this change")
        return token

    def _maybe_refresh_token(self, sid: str):
        try:
            r = self._http.post(
                self.base,
                data=json.dumps({"cmd": CMD_RESET_LOGIN_TIME, "method": "GET", "sessionId": sid}),
                timeout=self.timeout,
            )
            d = r.json()
            tok = d.get("token")
            if tok:
                self.token = tok
        except Exception:
            pass

    # --------------------------------------------------------------- auth
    def login(self, password: str = None) -> dict:
        """Full login handshake; returns the final login dict.

        The firmware family splits into two dialects that share this
        handshake but address their endpoints differently: the MTN ODU by
        numeric cmd, Airtel's ODU by UUID. An unconfirmed router is tried
        numeric first (today's platform, byte-for-byte unchanged) and falls
        back to UUID only when the handshake yields no token - never on a
        password refusal, which must not spend a second attempt on a router
        that counts them.
        """
        password = password if password is not None else self.password
        with self._lock:
            previous = self.dialect
            order = (previous,) if previous else ("num", "uuid")
            mismatch = None
            for dialect in order:
                self.dialect = dialect
                try:
                    return self._login_as(password, dialect)
                except _DialectMismatch as exc:
                    mismatch = exc
                    self.dialect = previous   # nothing confirmed yet
            raise mismatch or RouterError("Router did not provide a login token")

    def _login_as(self, password: str, dialect: str) -> dict:
        self.session_id = ""
        self.token = ""
        # 1) wake httpd + fetch pre-login token
        self._silent(self.build(CMD_WWANUP_HTTPD, "GET"))
        try:
            lock = self.build(CMD_LOGIN_LOCK, "GET")
        except (RouterError, requests.HTTPError) as exc:
            # an endpoint that refuses or answers garbage is a dialect
            # signal, not a login failure - a connection error still
            # propagates as the reachability problem it is
            raise _DialectMismatch(str(exc)) from exc
        token = lock.get("token") or ""
        if not token:
            # nothing a login could be built from: this router does not
            # address its commands this way (or is not answering yet).
            raise _DialectMismatch(
                f"no login token in the {'UUID' if dialect == 'uuid' else 'numeric'} dialect")
        netx = lock.get("netx_login_time")
        if lock.get("login_locked") == "1" or (netx and int(netx) > 0 and lock.get("login_locked")):
            pass  # keep soft: SPA warns only
        # 2) login POST (session id is client-generated)
        sid = _ota_session_id()
        passwd_hash = hashlib.sha256((token + password).encode()).hexdigest()
        payload = {
            "sessionId": sid,
            "username": self.username,
            "passwd": passwd_hash,
            "isAutoUpgrade": "1",
            "isCheckPasswd": "1",
            "method": "POST",
            "cmd": CMD_LOGIN,
        }
        if dialect == "uuid":
            # this firmware wants the token it just handed out echoed back
            payload["token"] = token
        data = self._post(payload)
        if data.get("login_fail") == "fail":
            times = data.get("login_times")
            raise RouterError(f"Wrong password (attempts left: {times})")
        if data.get("login_fail2") == "fail" or data.get("login_locked"):
            raise LoginLocked(data.get("login_time"))
        if str(data.get("message") or "") == "alreadyLogin" and not data.get("sessionId"):
            # this firmware keeps ONE session per account: its own web page
            # (or another copy of this app) currently holds it
            raise RouterError("someone else is signed in to the router - "
                              "close its own web page, or wait for that "
                              "session to expire")
        new_sid = data.get("sessionId") or sid
        self.session_id = new_sid
        self.user_level = str(data.get("user_level") or "")
        self.logged_in = True
        if dialect == "uuid":
            # no reset-login-time endpoint here: the write token is minted
            # per POST instead (see _post). Grade what this unit can enforce
            # while the session is fresh, so the dashboard never offers a
            # button the firmware has no command for.
            self._probe_features()
            return data
        # keep token: refresh once like dashboard does
        self._maybe_refresh_token(new_sid)
        return data

    # ------------------------------------------------- capability probing
    # Enforcement (voucher codes, the MAC gate, the captive portal) is only
    # as real as the commands behind it. The MTN unit answers every one of
    # these, so it is never probed - only the UUID dialect is, and a command
    # that comes back without its payload switches the matching feature off
    # instead of letting the UI promise a block the router will not honour.
    PROBE_CMDS = (3, 23, 223, 278, 337)
    PROBE_KEYS = {
        3:   ("lanIp", "main_dns", "ipBegin"),
        23:  ("maclist", "macfilter", "datas"),
        223: ("dhcp_list_info", "datas", "data_list", "list", "clients",
              "sta_list", "associated_dev_list"),
        278: ("datas", "maclist", "macfilter"),
        337: ("limitSize", "mon_download_flow", "sys_used_flow",
              "flow_limit_unit", "dl_mon_flow"),
    }
    # vouchers need the whole chain: read the gate (23), write it (278),
    # see the clients it applies to (223) and meter the quota that triggers
    # it (337). The portal additionally needs the DHCP DNS push (3) to
    # redirect, plus 278 to bring stale leases back onto it.
    PROBE_VOUCHERS = (3, 23, 223, 278, 337)
    PROBE_PORTAL = (3, 278, 337)

    def _probe_features(self) -> dict:
        if getattr(self, "_probing", False):
            return dict(self.features)
        self._probing = True
        try:
            answers = {}
            for n in self.PROBE_CMDS:
                try:
                    resp = self.build(n, "GET")
                except Exception:
                    resp = {}
                want = set(self.PROBE_KEYS.get(n, ()))
                found = isinstance(resp, dict) and bool(want & set(resp))
                data = resp.get("data") if isinstance(resp, dict) else None
                if not found and isinstance(data, dict):
                    found = bool(want & set(data))
                answers[n] = found
            self.features = {
                "zlt": True,
                "vouchers": all(answers[n] for n in self.PROBE_VOUCHERS),
                "portal": all(answers[n] for n in self.PROBE_PORTAL),
            }
            return dict(self.features)
        finally:
            self._probing = False

    def build(self, cmd: int, method: str) -> dict:
        """Build + send a command; the raw dict is returned."""
        if method == "POST":
            data = {"cmd": cmd, "method": "POST", "sessionId": self.session_id}
            if self.token:
                data["token"] = self.token
            return self._post(data)
        data = {"cmd": cmd, "method": "GET", "sessionId": self.session_id}
        return self._post(data)

    def cmd(self, cmd: int, method="GET", extra=None, _retried=False):
        """Send a command; auto re-login when authorization lapses."""
        payload = {"cmd": cmd, "method": method, "sessionId": self.session_id or ""}
        if extra:
            payload.update(extra)
        data = self._post(payload)
        if str(data.get("message") or "") in REAUTH_MESSAGES:
            try:
                self.login()
            except Exception as exc:  # surface a clean error to callers
                raise NotAuthorized(f"Re-login failed: {exc}") from exc
            if _retried:
                return data
            # the retry rebuilds its payload from the original id, so it
            # re-negotiates the address and mints a fresh write token rather
            # than carrying over the one this attempt just spent
            return self.cmd(cmd, method, extra, _retried=True)
        return data

    def logout(self):
        try:
            if self.logged_in:
                self.build(CMD_LOGOUT, "POST")
        finally:
            self.logged_in = False
            self.session_id = ""

    # --------------------------------------------------------- convenience
    def _silent(self, *args, **kwargs):
        try:
            return self.build(*args, **kwargs)
        except Exception:
            return {}

    # -- raw fetchers used by the poller (all tolerant of failures) ---------
    def snapshot_all(self):      # one merged pass of everything we care about
        wanted = {
            "home_info": CMD_HOME_INFO,
            "all_device": CMD_ALL_DEVICE,
            "dhcp_info": CMD_DHCP_INFO,
            "dhcp_data": CMD_DHCP_FILTER_DATA,
            "sys_status": CMD_SYS_STATUS,
            "network": CMD_GET_NETWORK,
            "battery": CMD_BATTERY,
            "flow": CMD_FLOW,
            "flow_new": CMD_FLOW_NEW,
            "runtime": CMD_GET_RUNTIME,
        }
        out = {}
        for name, c in wanted.items():
            try:
                out[name] = self.cmd(c, "GET")
            except Exception as exc:
                out[name] = {"success": False, "error": str(exc)}
        return out

    def slow_snapshot(self):      # heavier data, polled less often
        wanted = {
            "topology": CMD_TOPOLOGY,
            "log": CMD_SYSTEM_LOG,
            "module_log": CMD_MODULE_LOG,
            "access": CMD_GET_ACCESS_CTRL,
            "url_filter": CMD_URL_FILTER,
            "ip_filter_mode": CMD_IP_FILTER_MODE,
            "mac_filter": CMD_MAC_FILTER_DATA,
            "parent_control": CMD_PARENT_CTRL,
        }
        out = {}
        for name, c in wanted.items():
            try:
                out[name] = self.cmd(c, "GET")
            except Exception as exc:
                out[name] = {"success": False, "error": str(exc)}
        return out


# ----------------------------------------------------------------- factory
ZTE_ROOT_MARKERS = (
    "_sessionTOKEN", "logintoken_lua.lua", "Frm_Username",
    "login_sec.gch", "ZTE web server",
)
PT10_ROOT_MARKERS = (
    "MTN Broadband 5G Router PT10",
    "Router PT10",
    "PasswordEncrypt()",
    "/pub/js/subpage.js",
    "js/jsencrypt.js",
    "dataapi.xml",
)
SUPPORTED_KINDS = ("zlt", "zte", "pt10")
ZLT_KEYS = {"sessionid", "buffer", "token", "boot_time",
            "netx_login_time", "success"}


def probe_kind(ip, timeout=2.0, known=""):
    """(port80_open, kind) with kind in {'zlt', 'zte', 'pt10', ''}.

    `known` (the stored router_kind after the first successful login)
    short-circuits the fingerprint to a bare TCP check.
    """
    import socket
    try:
        s = socket.create_connection((ip, 80), timeout=timeout)
        s.close()
    except OSError:
        return False, (known or "")
    if known in SUPPORTED_KINDS:
        return True, known
    try:  # ZLT handshake first (today's default platform)
        resp = OduRouter(ip=ip, timeout=timeout).build(232, "GET")
        keys = set(resp) if isinstance(resp, dict) else set()
        if keys & ZLT_KEYS:
            return True, "zlt"
    except Exception:
        pass
    try:  # Airtel's ODU answers only the UUID handshake - same protocol
        # family, different addressing - and its login-token endpoint is the
        # one call it will make before any session exists.
        r = OduRouter(ip=ip, timeout=timeout)
        r.dialect = "uuid"
        resp = r.build(CMD_LOGIN_LOCK, "GET")
        if isinstance(resp, dict) and resp.get("token"):
            return True, "zlt"
    except Exception:
        pass
    try:  # ZTE LuQUID or MTN PT10 (GoAhead-http): root page fingerprints itself
        resp = requests.get(f"http://{ip}/", timeout=timeout, allow_redirects=True)
        page = resp.text or ""
        srv = (resp.headers.get("Server") or "").lower()
        if any(m in page for m in ZTE_ROOT_MARKERS):
            return True, "zte"
        if any(m in page for m in PT10_ROOT_MARKERS) or (
            "goahead" in srv and ("pubkey" in page.lower() or "pt10" in page.lower())
        ):
            return True, "pt10"
    except Exception:
        pass
    return True, ""


def open_router(ip="192.168.0.1", username="admin", password="", timeout=10,
                kind=""):
    """Build the right driver for the router at ip.

    kind='' fingerprints the router; an unreachable or unrecognized router
    still gets an OduRouter, so login() reports the reachability error
    exactly as before (preserves today's behavior everywhere).
    """
    if kind not in SUPPORTED_KINDS:
        _tcp, kind = probe_kind(ip, timeout=min(float(timeout), 2.0))
    if kind == "zte":
        from .router_zte import ZteRouter
        return ZteRouter(ip=ip, username=username, password=password,
                         timeout=timeout)
    if kind == "pt10":
        from .router_pt10 import PT10Router
        return PT10Router(ip=ip, username=username, password=password,
                          timeout=timeout)
    return OduRouter(ip=ip, username=username, password=password,
                     timeout=timeout)


# ------------------------------------------------------------ discovery
# A machine that shipped expecting the ODU at 192.168.0.1 can be plugged
# into a FibreX (ZTE) gateway instead - which answers at 192.168.1.1. The
# configured address must stay tried FIRST so a working setup never moves.
GATEWAY_CANDIDATES = (
    "192.168.1.1",      # ZTE / FibreX default; a single-box Airtel ODU
                        # reports this address on its own status page too
    "192.168.0.1",      # the ODU
    "192.168.254.1",    # Airtel ODU with a separate indoor unit
    "192.168.8.1",      # Huawei-class CPE
    "192.168.100.1",    # ZTE GPON
    "192.168.2.1",
    "192.168.10.1",
    "192.168.18.1",
    "192.168.178.1",
    "10.0.0.138",
    "192.168.0.254",
)


def _subnet_candidates():
    """Gateway guesses derived from this machine's own LAN address."""
    import socket
    out = []
    ips = []
    try:
        ips = list(socket.gethostbyname_ex(socket.gethostname())[2])
    except OSError:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))       # no packet leaves: routes only
            ips.append(s.getsockname()[0])
        finally:
            s.close()
    except OSError:
        pass
    for ip in ips:
        if ip.startswith("127.") or not ip:
            continue
        base = ip.rsplit(".", 1)[0]
        for tail in (".1", ".254"):
            if base + tail not in out:
                out.append(base + tail)
    return out


def probe_gateways(timeout=1.0, configured=""):
    """Scan the likely gateway addresses for a ZLT (ODU) or ZTE (FibreX)
    web UI. -> (ip, kind): kind "zlt"/"zte" when a known platform answered,
    ("", "") when nothing did. An HTTP server that answers but doesn't
    fingerprint as either is skipped (not the router, don't adopt it).

    The configured address is fingerprinted with known="" on purpose:
    this is also how a WRONG stored platform (machine moved between an
    ODU and a FibreX) gets corrected - probe_kind() alone would trust the
    stale kind and never re-check.
    """
    cands = []
    for c in [configured, *_subnet_candidates(), *GATEWAY_CANDIDATES]:
        if c and c not in cands:
            cands.append(c)
    for ip in cands:
        try:
            import socket
            s = socket.create_connection((ip, 80), timeout=timeout)
            s.close()
        except OSError:
            continue
        try:
            _, kind = probe_kind(ip, timeout=max(timeout, 2.0), known="")
        except Exception:
            kind = ""
        if kind in SUPPORTED_KINDS:
            return ip, kind
    return "", ""
