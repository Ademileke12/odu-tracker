"""Synthetic end-to-end tests - no router contact required.

Mocks the router layer and validates: device ingestion, risk scoring,
usage series, web API with auth, DNS proxy parsing.
"""
import hashlib
import json
import os
import sys
import tempfile
import time
import unittest.mock as mock

import requests

# MUST run with an isolated data dir so a mocked login never touches
# the user's real stored password.
os.environ["XDG_DATA_HOME"] = tempfile.mkdtemp(prefix="odu-test-data-")

sys.path.insert(0, ".")

from odu_tracker import store  # noqa: E402
from odu_tracker.config import Config  # noqa: E402
from odu_tracker.poller import Poller, extract_devices, parse_usage  # noqa: E402
from odu_tracker.router import UUID_CMDS  # noqa: E402
from odu_tracker.security import normalize_mac, risk_score, vendor_for  # noqa: E402

init = store.init()

# the 24h trial ships armed against the LIVE endpoint - tests must never
# reach production (or open trial gates that break the paywall asserts)
from odu_tracker import config as _config  # noqa: E402
_config.DEFAULTS["trial_api_url"] = ""
# payment verification likewise ships pointed at the live site endpoint -
# the paywall tests drive the direct path with a fake secret, so disarm
_config.DEFAULTS["paystack_verify_url"] = ""
_config.DEFAULTS["license_switch_url"] = ""

# start each test run from a clean slate
store.exec("DELETE FROM devices")
store.exec("DELETE FROM events")
store.exec("DELETE FROM alerts")
store.exec("DELETE FROM usage_samples")
store.exec("DELETE FROM sites")


def test_extract_devices():
    resp = {"data": {"dhcp_list_info": [
        {"mac": "AA:BB:CC:11:22:33", "ip": "192.168.0.101", "interface": "wlan1",
         "hostname": "Ade-phone"},
        {"mac": "aabbcc112234", "ip": "192.168.0.102", "interface": "eth",
         "hostname": "Desktop"},
    ]}}
    devs = extract_devices(resp)
    assert len(devs) == 2, devs
    assert devs[0]["mac"] == "AA:BB:CC:11:22:33"
    assert devs[1]["mac"] == "AA:BB:CC:11:22:34"
    print("extract_devices      ok")


def test_parse_usage():
    # real live shape: cmd 337 flat - monthly counters in MB
    u = parse_usage({"success": True, "cmd": 337,
                     "mon_download_flow": "103333.04", "dl_mon_flow": "93989.35",
                     "ul_mon_flow": "9343.69", "limitSize": "100", "flow_limit_unit": "1",
                     "limitSwitch": "0"})
    assert u and abs(u["used"] - 100.91) < 0.05 and u["total"] == 100.0, u
    u2 = parse_usage({"success": False, "cmd": 355, "error": "Non-JSON response"})
    assert u2 is None
    print("parse_usage          ok", u["used"], "GB of", u["total"], "GB")


def test_risk():
    score, level, reasons = risk_score(
        {"mac": "AA:BB:CC:11:22:33", "hostname": "kali.org", "iface": "wlan1"},
        {"is_new": True, "blocked_before": True},
    )
    assert level == "high", (score, level, reasons)
    sc2, lv2, _ = risk_score(
        {"mac": "50:C2:75:00:00:01", "hostname": "Ade-phone", "iface": "wlan1"},
        {"is_new": False, "trusted": True},
    )
    assert lv2 in ("low", "unknown"), (sc2, lv2)
    print("risk_score           ok", "(high:", score, "| low:", sc2, ")")


def test_zte_driver():
    """FibreX / ZTE LuQUID driver: page parsing, snapshot contract, gates.

    Fixtures are shaped from the real F6600P DOM contract (template_ divs,
    MACAddress:/IPAddress: spans, <span class="form-action"> endpoints,
    ajax_response_xml_root XML) - no router contact.
    """
    from odu_tracker.router import (OduRouter, RouterError, open_router,
                                    probe_kind)
    from odu_tracker.router_zte import (ZteRouter, _devices_from_scan,
                                        _devices_from_xml, _field_of,
                                        _parse_page, parse_luquid)

    # ---- field classification: indexed span ids AND bare XML ParaNames
    assert _field_of("MACAddress:3") == ("mac", "3")
    assert _field_of("MACAddress") == ("mac", "")
    assert _field_of("InBytes") == ("bytes", "")
    assert _field_of("HostName_7")[0] == "host"
    assert _field_of("IPAddress")[0] == "ip"
    assert _field_of("Rssi_5G") == (None, None)

    # ---- page -> devices (the dashboard's template-block rendering)
    lan_page = """
    <html><head><title>LAN</title></head><body>
    <div id="lan_info">
      <span class="form-action">/common_page/lan_info_lua.lua</span>
      <div id="template_lan_info_0">
        <span id="MACAddress:0">AA:BB:CC:11:22:33</span>
        <span id="IPAddress:0">192.168.1.50</span>
        <span id="HostName:0">Ade-phone</span>
        <span id="InBytes:0">123456/65432</span>
      </div>
      <div id="template_lan_info_1">
        <span id="MACAddress:1">40:ec:99:aa:bb:01</span>
        <span id="IPAddress:1">192.168.1.51</span>
        <span id="HostName:1">Desktop</span>
        <span id="InBytes:1">1000/2000</span>
      </div>
      <div id="template_lan_info_2">
        <span id="MACAddress:2">not-a-mac</span>
        <span id="IPAddress:2">192.168.1.52</span>
      </div>
    </div></body></html>
    """
    devs = _devices_from_scan(_parse_page(lan_page), "lan")
    assert len(devs) == 2, devs          # the malformed row is dropped
    assert devs[0]["mac"] == "AA:BB:CC:11:22:33"
    assert devs[0]["ip"] == "192.168.1.50"
    assert devs[0]["hostname"] == "Ade-phone"
    assert devs[0]["iface"] == "lan"
    assert devs[0]["rx"] == 123456.0 and devs[0]["tx"] == 65432.0

    # ---- table fallback (some firmwares render DHCP leases as a table)
    tbl_page = """
    <div id="DHCPHostInfo"><table>
    <tr><th>IP</th><th>MAC</th><th>Host</th></tr>
    <tr><td>192.168.1.60</td><td>AA:BB:CC:11:22:44</td><td>Printer</td></tr>
    </table></div>
    """
    tdevs = _devices_from_scan(_parse_page(tbl_page), "")
    assert len(tdevs) == 1, tdevs
    assert tdevs[0]["mac"] == "AA:BB:CC:11:22:44"
    assert tdevs[0]["ip"] == "192.168.1.60"
    assert tdevs[0]["hostname"] == "Printer"

    # ---- XML data endpoint -> devices
    xml = """<ajax_response_xml_root>
    <OBJ_Wlan_ClientStat_ID>
    <Instance>
      <ParaName>MACAddress</ParaName><ParaValue>40:EC:99:AA:BB:02</ParaValue>
      <ParaName>IPAddress</ParaName><ParaValue>192.168.1.70</ParaValue>
      <ParaName>HostName</ParaName><ParaValue>Tablet</ParaValue>
      <ParaName>InBytes</ParaName><ParaValue>5000/6000</ParaValue>
    </Instance>
    </OBJ_Wlan_ClientStat_ID>
    </ajax_response_xml_root>"""
    parsed = parse_luquid(xml)
    assert "OBJ_Wlan_ClientStat_ID" in parsed, parsed
    xdevs = _devices_from_xml(parsed, "wifi")
    assert len(xdevs) == 1, xdevs
    assert xdevs[0]["mac"] == "40:EC:99:AA:BB:02"
    assert xdevs[0]["hostname"] == "Tablet"
    assert xdevs[0]["rx"] == 5000.0 and xdevs[0]["tx"] == 6000.0

    # ---- snapshot_all must satisfy the poller's extraction contract
    class FakeZte(ZteRouter):
        """Driver with its HTTP layer replaced by fixtures."""

        def __init__(self):
            super().__init__(password="x")
            self._pages = {"lan": "/lan", "wlan": "/wlan", "dhcp": "/dhcp",
                           "topology": "/topo", "home": "/home"}
            self._discovered = True

        def _page_endpoints(self, role):
            # non-empty endpoint list is what makes _collect_devices visit
            # the role at all (a None page alone is skipped)
            return {"lan": lan_page, "dhcp": tbl_page}.get(role), \
                ["/ep/" + role]

        def _fetch_endpoint(self, ep, referer_url):
            return xml if referer_url == "/wlan" else None

        def _ensure(self):
            pass

        def _home_info(self):
            return {"data": {"ModelName": "ZXHN F6600P",
                             "SerialNumber": "ZTE123456"}}

    z = FakeZte()
    snap = z.snapshot_all()
    assert set(snap) >= {"all_device", "home_info", "flow_new"}, snap.keys()
    got = extract_devices(snap["all_device"])
    macs = {d["mac"] for d in got}
    assert {"AA:BB:CC:11:22:33", "40:EC:99:AA:BB:01",
            "AA:BB:CC:11:22:44", "40:EC:99:AA:BB:02"} <= macs, macs
    u = parse_usage(snap["flow_new"])
    assert u and u["total"] is None, u      # FibreX is unlimited: no quota
    assert u["used"] >= 0, u
    # bytes counted exactly once: 123456+65432 + 1000+2000 + 5000+6000
    expect_mb = (123456 + 65432 + 1000 + 2000 + 5000 + 6000) / 1048576.0
    assert abs(snap["flow_new"]["mon_download_flow"] - expect_mb) < 0.01, \
        snap["flow_new"]
    # peak-hold: a device leaving must not walk the counter backwards
    z._usage_peak_mb = 99.0
    assert z.snapshot_all()["flow_new"]["mon_download_flow"] >= 99.0
    z.reset_usage()
    assert z.current_usage_mb() == 0.0

    # ---- ZLT-only API is refused loudly, not silently wrong
    for fn in (lambda: z.cmd(3, "GET"), lambda: z.cmd(278, "GET"),
               lambda: z.build(232, "GET")):
        try:
            fn()
            raise AssertionError("ZTE driver must refuse ZLT commands")
        except RouterError:
            pass

    # ---- capability flags drive the gates
    assert z.kind == "zte" and z.features["vouchers"] is False
    assert OduRouter.kind == "zlt" and OduRouter.features["vouchers"] is True

    cfg = Config()
    p = Poller(cfg)
    p.router = z
    assert p.feat("vouchers") is False and p.feat("portal") is False
    res = p.push_dhcp_dns("192.168.1.99", "192.168.1.99")
    assert res["ok"] is False and "ZLT" in res["error"], res
    p.router = OduRouter(password="x")
    assert p.feat("vouchers") is True

    # ---- factory + fingerprint
    assert isinstance(open_router(ip="192.168.1.1", kind="zte"), ZteRouter)
    assert isinstance(open_router(ip="192.168.0.1", kind="zlt"), OduRouter)
    with mock.patch("odu_tracker.router.probe_kind",
                    return_value=(True, "zte")):
        assert isinstance(open_router(ip="192.168.1.1"), ZteRouter)
    with mock.patch("socket.create_connection") as cc, \
            mock.patch("odu_tracker.router.OduRouter.build",
                       side_effect=RuntimeError("not zlt")), \
            mock.patch("odu_tracker.router.requests.get") as rg:
        cc.return_value.close = lambda: None
        rg.return_value.text = '<html>var x = {_sessionTOKEN", "abc123"}</html>'
        assert probe_kind("192.168.1.1") == (True, "zte")
    with mock.patch("socket.create_connection") as cc, \
            mock.patch("odu_tracker.router.OduRouter.build",
                       return_value={"success": "1"}):
        cc.return_value.close = lambda: None
        assert probe_kind("192.168.0.1") == (True, "zlt")
    with mock.patch("socket.create_connection") as cc:
        cc.return_value.close = lambda: None
        assert probe_kind("192.168.1.1", known="zte") == (True, "zte")

    # ---- /api/meta capability flags: an UNKNOWN kind must keep FULL
    # features. Mobile has no "no ODU" gate (desktop does), so sending
    # false/true/false here silently hides Block + Soft-cut from an ODU
    # user whose router has not been fingerprinted yet.
    #
    # trial_api_url must be EMPTY (disarmed), not an unreachable host:
    # refresh() treats any non-empty URL as armed, and on failure
    # trial._bootstrap_local() PERSISTS a 24h trial into the shared config
    # file, which would hand test_base_paywall a live trial and turn its
    # expected 403 into a 200.
    from odu_tracker.web.app import create_app
    mcfg = Config()
    mcfg.set("router_kind", "", persist=False)
    mcfg.set("license_switch_url", "http://127.0.0.1:9/nope", persist=False)
    mcfg.set("trial_api_url", "", persist=False)
    mcfg.set("trial", None, persist=False)     # never leave a minted record
    mc = create_app(mcfg, Poller(mcfg)).test_client()

    def _meta(kind):
        # probe_gateways must be pinned: the arm of gateway discovery
        # would otherwise SCAN the real network (this test machine's
        # own gateway can answer on 192.168.1.1 and adopt a kind)
        with mock.patch("socket.create_connection") as cc, \
                mock.patch("odu_tracker.web.app.probe_kind",
                           return_value=(True, kind)), \
                mock.patch("odu_tracker.web.app.probe_gateways",
                           return_value=("", "")):
            cc.return_value.close = lambda: None
            return mc.get("/api/meta").get_json()

    full = {"zlt": True, "vouchers": True, "portal": True}
    off = {"zlt": False, "vouchers": False, "portal": False}
    unknown = _meta("")
    assert unknown["features"] == full, unknown["features"]
    assert unknown["router_kind"] == "", unknown["router_kind"]
    assert _meta("zlt")["features"] == full, _meta("zlt")["features"]
    zte = _meta("zte")
    assert zte["features"] == off, zte["features"]
    assert zte["router_kind"] == "zte", zte["router_kind"]

    # ---- discover() must not re-enter itself. A slow GPON ONT needs
    # ~105 s for the 70-page crawl, past the 60-120 s idle session, so the
    # mid-crawl bounce reaches login() -> discover() again. Guarded, that
    # inner call must return at once instead of nesting a second crawl.
    zr = ZteRouter(ip="192.168.1.1")
    crawls = {"n": 0}

    def _nesting_crawl(cap):
        crawls["n"] += 1
        zr.discover()                      # the old code re-entered here
    zr._crawl = _nesting_crawl
    zr.discover()
    assert crawls["n"] == 1, f"discover re-entered {crawls['n']} times"
    assert zr._discovering is False, "guard flag must clear after the crawl"

    # a crawl that dies must leave _discovered False so it retries later
    zr2 = ZteRouter(ip="192.168.1.1")

    def _dies(cap):
        raise RuntimeError("router went away mid-crawl")
    zr2._crawl = _dies
    try:
        zr2.discover()
    except RuntimeError:
        pass
    assert zr2._discovered is False, "a failed crawl must stay retryable"
    assert zr2._discovering is False, "guard flag must clear on failure"

    print("zte driver           ok (page/XML parse, snapshot contract,\n"
          "                            byte accounting, gates, factory,\n"
          "                            meta defaults, no re-entrancy)")


def seed_poller_pass():
    """Run Poller.fast_poll against a fake router; verify Store rows."""
    cfg = Config()
    poller = Poller(cfg)
    from odu_tracker.router import OduRouter
    poller.router = OduRouter(password="x")
    fake = {
        "all_device": {"success": True, "dhcp_list_info": [
            {"mac": "AA:BB:CC:11:22:33", "ip": "192.168.0.101", "interface": "wlan",
             "hostname": "Ade-phone"},
            {"mac": "40:ec:99:aa:bb:01", "ip": "192.168.0.113", "interface": "wlan",
             "hostname": "USB-kali"},
        ]},
        "flow": {"success": True, "mon_download_flow": "10333.00", "limitSize": "100",
                 "flow_limit_unit": "1", "dl_mon_flow": "9000.00", "ul_mon_flow": "1333.00",
                 "limitSwitch": "1"},
        "sys_status": {"success": True, "signal_lvl": "4", "network_type_str": "5G(NSA)",
                       "sim_status": "1", "network_operator": "MTN-NG"},
        "battery": {"success": True},
    }
    with mock.patch.object(type(poller.router), "snapshot_all", return_value=fake):
        poller.fast_poll()
    devs = store.q("SELECT * FROM devices ORDER BY mac")
    assert len(devs) == 2, devs
    kal = [d for d in devs if d["last_hostname"] == "USB-kali"][0]
    assert kal["risklevel"] == "high", (kal["risklevel"], json.loads(kal["riskreasons"]))
    alerts = store.recent_alerts()
    assert any("New device" in a["title"] for a in alerts)
    assert any("Dangerous" in a["title"] or "Suspicious" in a["title"] for a in alerts), alerts
    usage = store.current_usage()
    assert usage and abs(usage["used"] - 10.09) < 0.1, usage
    # second poll with a higher counter -> rate sample should appear
    fake["flow"]["mon_download_flow"] = "10349.00"
    with mock.patch.object(type(poller.router), "snapshot_all", return_value=fake):
        time.sleep(2.2)
        poller.fast_poll()
    assert poller.current_rate and poller.current_rate > 0, poller.current_rate
    print("poller -> store      ok  (devices, alerts, usage %.2f GB, avg %.2f Mbps)"
          % (usage["used"], poller.current_rate))


def test_dns_parser():
    import struct
    from odu_tracker.dns_proxy import build_portal_reply, parse_query_name
    # A query for example.com
    qname = b"\x07example\x03com\x00"
    dom, end = parse_query_name(qname, 0)
    assert dom == "example.com", dom
    # Denied clients: A is the portal, HTTPS/SVCB (65) must not carry a hint.
    def query(qtype):
        return (b"\x12\x34" + struct.pack(">HHHHHH", 0x0100, 1, 0, 0, 0, 0)
                + qname + struct.pack(">HH", qtype, 1))
    a = build_portal_reply(query(1), 1, "192.168.0.50")
    assert a[2:4] == struct.pack(">H", 0x8180)
    assert struct.unpack(">H", a[6:8])[0] == 1          # one answer
    assert a.endswith(bytes(map(int, "192.168.0.50".split("."))))
    https = build_portal_reply(query(65), 65, "192.168.0.50")
    assert struct.unpack(">H", https[6:8])[0] == 0      # no answers, no hint
    assert b"192.168.0.50" not in https and len(https) < len(query(65)) + 16
    print("dns name parser      ok")


def test_web_api():
    cfg = Config()
    from odu_tracker.web.app import create_app
    poller = Poller(cfg)
    app = create_app(cfg, poller)
    c = app.test_client()
    cfg.set("app_license", None)              # v1.5.0: start unpaid
    r = c.get("/api/devices")
    assert r.get_json().get("error") == "auth_required"
    # fake a successful router login by patching OduRouter.login
    with mock.patch("odu_tracker.web.app.OduRouter.login", return_value={"ok": 1}), \
         mock.patch("socket.create_connection", return_value=mock.MagicMock()), \
         mock.patch("odu_tracker.web.app.probe_kind", return_value=(True, "zlt")):
        r = c.post("/api/login", json={"password": "anything"})
        assert r.get_json().get("ok"), r.get_json()
    # v1.5.0: signed in, but every data route stays dark until the
    # ₦2,500 unlock is in place (paid_required, not auth_required)
    r = c.get("/api/status")
    assert r.status_code == 403 and r.get_json()["error"] == "paid_required", \
        (r.status_code, r.get_json())
    from odu_tracker import app_license
    r = c.post("/api/applicense/activate",
               json={"code": app_license.expected_code()})
    assert r.get_json().get("paid"), r.get_json()
    r = c.get("/api/status")
    j = r.get_json()
    assert "usage" in j and "sys" in j, j.keys()
    r = c.get("/api/devices")
    j = r.get_json()
    assert j["count"] == 2, j["count"]
    kal = [x for x in j["devices"] if x["last_hostname"] == "USB-kali"][0]
    assert kal["risklevel"] == "high"
    # device hide/restore flow (block option was removed in v2.0.0)
    r = c.delete("/api/devices/AA:BB:CC:11:22:33", json={"extra_macs": []})
    assert r.status_code == 200 and r.get_json()["ok"] is True, r.get_json()
    r = c.post("/api/devices/restore")
    assert r.status_code == 200 and r.get_json()["ok"] is True, r.get_json()
    r = c.get("/api/usage?hours=2")
    assert "series" in r.get_json()
    r = c.get("/api/usage?since=install")          # empty table: no 500
    j = r.get_json()
    assert "series" in j and j["since"] <= time.time(), j
    r = c.get("/api/events")
    assert r.get_json()["events"]
    r = c.get("/api/sites?hours=6")
    j = r.get_json()
    assert {"domains", "clients", "url_rules"} <= set(j.keys())
    print("web api + auth       ok")


def test_sites_flow():
    ts = store.now()
    store.add_site(ts - 30, "192.168.0.101", None, "www.google.com")
    store.add_site(ts - 20, "192.168.0.101", None, "mail.google.com")
    store.add_site(ts - 10, "192.168.0.113", None, "www.youtube.com")
    s = store.site_summary(hours=1)
    domains = {x["domain"] for x in s}
    assert len(s) == 3 and {"www.google.com", "mail.google.com", "www.youtube.com"} == domains, s
    print("sites storage        ok")


# ------------------------------------------------------ v1.8.x: arm
class _FakeZltRouter:
    """A ZLT-shaped router for the arm/kick tests: cmd 223 client list
    (nested 'data' shape, like some revisions), cmd 278 deny/allow bands
    and a cmd 3 DHCP config that can accept or refuse writes."""
    def __init__(self, clients, refuse_278=False, refuse_3=False,
                empty_223=False):
        self.logged_in = True
        self.features = {"zlt": True, "vouchers": True, "portal": True}
        self.clients = clients
        self.refuse_278 = refuse_278
        self.refuse_3 = refuse_3
        self.empty_223 = empty_223
        self.gate = {"1": {"mode": "close", "macs": []},
                     "0": {"mode": "close", "macs": []}}
        self.dhcp = {"main_dns": "8.8.8.8", "vice_dns": "8.8.8.8",
                    "lanIp": "192.168.0.1", "netMask": "255.255.255.0",
                    "dhcpServer": "1", "ipBegin": "192.168.0.100",
                    "ipEnd": "192.168.0.200", "expireTime": "24h"}
        self.writes_3 = []
    def cmd(self, cmd, method="GET", extra=None):
        if cmd == 223:
            if self.empty_223:
                return {"data": {}}
            return {"data": {"dhcp_list_info": [
                {"mac": m, "ip": ip} for m, ip in self.clients]}}
        if cmd == 278 and method == "GET":
            st = self.gate[(extra or {}).get("subcmd")]
            return {"datas": {"macfilter": st["mode"],
                              "maclist": [{"mac": m} for m in st["macs"]]}}
        if cmd == 278 and method == "POST":
            if self.refuse_278:
                return {"success": False, "message": "filter disabled"}
            datas = (extra or {})["datas"]
            self.gate[(extra or {}).get("subcmd")] = {
                "mode": datas["macfilter"],
                "macs": [e["mac"].lower() for e in datas["maclist"]]}
            return {"success": True, "message": ""}
        if cmd == 3 and method == "GET":
            return dict(self.dhcp)
        if cmd == 3 and method == "POST":
            if self.refuse_3:
                return {"success": False}
            self.writes_3.append(dict((extra or {})))
            self.dhcp.update({k: str(v) for k, v in (extra or {}).items()})
            return {"success": True}
        return {"success": True, "message": ""}


def _seed_kick_world():
    """Fresh vouchers/devices for an arm test. Returns claimed MAC."""
    store.exec("DELETE FROM devices")
    store.exec("DELETE FROM alerts")
    from odu_tracker import voucher
    for t in ("vouchers", "voucher_claims", "voucher_usage"):
        store.exec(f"DELETE FROM {t}")
    voucher.invalidate_deny_cache()
    voucher.invalidate_usage_cache()
    code = voucher.generate(count=1, quota_mb=100)[0]
    voucher.claim(code, mac="AA:AA:AA:AA:AA:01", ip="192.168.0.10")
    store.exec("INSERT INTO devices(mac, first_seen, last_seen, blocked) "
               "VALUES(?,?,?,1)",
               ("AA:AA:AA:AA:AA:03", store.now(), store.now()))
    voucher.invalidate_deny_cache()
    voucher.invalidate_usage_cache()
    return "AA:AA:AA:AA:AA:01"


def test_gateway_discovery():
    """probe_gateways + _odu_probe adoption: the configured address first,
    the usual gateway addresses after, and a found gateway is ADOPTED."""
    from odu_tracker import router as rmod
    from odu_tracker.web import app as webapp

    fake_socket = mock.MagicMock()
    live = set()
    def _connect(addr, timeout=None):
        if addr[0] in live:
            return mock.MagicMock()
        raise OSError("refused")
    fake_socket.create_connection = _connect
    fake_socket.gethostbyname_ex = lambda h: (h, [], ["192.168.9.50"])
    fake_socket.gethostname = lambda: "testbox"
    s = mock.MagicMock()
    s.getsockname.return_value = ("192.168.9.50", 0)
    fake_socket.socket = lambda *a, **k: s

    # (1) nothing alive anywhere
    with mock.patch.dict("sys.modules", {"socket": fake_socket}), \
            mock.patch.object(rmod, "probe_kind",
                              lambda ip, timeout=2.0, known="": (False, "")):
        assert rmod.probe_gateways(timeout=0.05, configured="192.168.0.1") \
            == ("", "")

    # (2) a FibreX answers at 192.168.1.1
    live.update({"192.168.1.1"})
    with mock.patch.dict("sys.modules", {"socket": fake_socket}), \
            mock.patch.object(rmod, "probe_kind",
                              lambda ip, timeout=2.0, known="":
                              (ip in live, "zte" if ip in live else "")):
        assert rmod.probe_gateways(timeout=0.05,
                                   configured="192.168.0.1") \
            == ("192.168.1.1", "zte")

    # (3) an HTTP server that is NEITHER platform must be skipped
    live.update({"192.168.0.254"})
    with mock.patch.dict("sys.modules", {"socket": fake_socket}), \
            mock.patch.object(rmod, "probe_kind",
                              lambda ip, timeout=2.0, known="":
                              (ip == "192.168.1.1",
                               "zte" if ip == "192.168.1.1" else "")):
        assert rmod.probe_gateways(timeout=0.05,
                                   configured="192.168.0.1") \
            == ("192.168.1.1", "zte")

    # (4) an ODU at its normal address wins via the configured ip first
    live.clear(); live.update({"192.168.0.1"})
    with mock.patch.dict("sys.modules", {"socket": fake_socket}), \
            mock.patch.object(rmod, "probe_kind",
                              lambda ip, timeout=2.0, known="":
                              (True, "zlt" if ip == "192.168.0.1" else "")):
        assert rmod.probe_gateways(timeout=0.05,
                                   configured="192.168.0.1") \
            == ("192.168.0.1", "zlt")

    # (5) _odu_probe adopts a discovered gateway: /api/check reports it
    cfg = Config()
    cfg.set("router_ip", "192.168.0.1", persist=False)
    cfg.set("router_kind", "", persist=False)
    poller = Poller(cfg)
    c = webapp.create_app(cfg, poller).test_client()
    live.clear(); live.update({"192.168.1.1"})
    real_cc = _connect
    def _cc2(addr, timeout=None):
        return real_cc(addr, timeout)
    with mock.patch("socket.create_connection", _cc2), \
            mock.patch.object(webapp, "probe_kind",
                              lambda ip, timeout=2.0, known="":
                              (ip in live, "zte" if ip in live else "")), \
            mock.patch.object(webapp, "probe_gateways",
                              return_value=("192.168.1.1", "zte")):
        j = c.get("/api/check").get_json()
    assert j.get("reachable") and j.get("kind") == "zte", j
    assert j.get("ip") == "192.168.1.1", j
    assert cfg.get("router_ip") == "192.168.1.1", "gateway must be adopted"
    assert cfg.get("router_kind") == "zte", "platform must be adopted"
    print("gateway discovery  ok  (scan adopts a found gateway, "
          "unknown HTTP servers skipped, ODU fast path kept)")


def test_kick_shapes():
    """The reconnect kick reads every client-list shape, falls back to the
    tracker table, and reports a deny that did not stick."""
    from odu_tracker import voucher

    claimed = _seed_kick_world()
    with mock.patch("odu_tracker.voucher.time.sleep"):
        # (1) nested 'data' shape (the v1.8.0 silent no-op)
        r = _FakeZltRouter([("AA:AA:AA:AA:AA:01", "192.168.0.10"),
                            ("AA:AA:AA:AA:AA:03", "192.168.0.12"),
                            ("AA:AA:AA:AA:AA:04", "192.168.0.13")])
        res = voucher.kick_unclaimed_devices(r, exempt_macs=())
        assert res["stage"].startswith("cmd 223"), res
        assert len(res["kicked"]) == 1 and "AA:AA:AA:AA:AA:04" in res["kicked"][0], res
        assert res["failed"] == [] and res["skipped"] == [], res
        for band in r.gate.values():
            assert band["macs"] == [] and band["mode"] == "close", r.gate

        # (2) cmd 223 empty -> tracker-table fallback kicks the recent device
        store.exec("INSERT INTO devices(mac, first_seen, last_seen, last_ip) "
                   "VALUES(?,?,?,?)",
                   ("AA:AA:AA:AA:AA:06", store.now() - 60, store.now() - 5,
                    "192.168.0.16"))
        r2 = _FakeZltRouter([], empty_223=True)
        res2 = voucher.kick_unclaimed_devices(r2, exempt_macs=())
        assert res2["stage"].startswith("tracker table"), res2
        assert len(res2["kicked"]) == 1 and "AA:AA:AA:AA:AA:06" in res2["kicked"][0], res2

        # (3) a deny that does not land is FAILED, never counted as kicked
        r3 = _FakeZltRouter([("AA:AA:AA:AA:AA:07", "192.168.0.17")],
                            refuse_278=True)
        res3 = voucher.kick_unclaimed_devices(r3, exempt_macs=())
        assert res3["kicked"] == [] and len(res3["failed"]) == 1, res3
        assert "did not stick" in res3["failed"][0], res3
    print("kick shapes        ok  (nested list, tracker fallback, "
          "no-op deny reported failed)")


def test_arm_reconnect_end_to_end():
    """Arming on a healthy stack: DNS pushed with the short lease, every
    unclaimed connected device kicked, alerts written for each outcome."""
    import socket as _s
    from odu_tracker.web import app as webapp
    from odu_tracker import voucher

    claimed = _seed_kick_world()
    cfg = Config()
    cfg.set("portal_enforced", False, persist=False)
    poller = Poller(cfg)
    fake = _FakeZltRouter([("AA:AA:AA:AA:AA:01", "192.168.0.10"),
                           ("AA:AA:AA:AA:AA:03", "192.168.0.12"),
                           ("AA:AA:AA:AA:AA:04", "192.168.0.13")])
    c = webapp.create_app(cfg, poller).test_client()
    with mock.patch("odu_tracker.web.app.OduRouter.login",
                   return_value={"ok": 1}), \
         mock.patch("socket.create_connection", return_value=mock.MagicMock()), \
         mock.patch("odu_tracker.web.app.probe_kind", return_value=(True, "zlt")):
        r = c.post("/api/login", json={"password": "x"})
        assert r.get_json().get("ok"), r.get_json()
    # arming is a paid route: activate this device's licence (the same
    # expected_code() path test_web_api uses)
    from odu_tracker import app_license
    r = c.post("/api/applicense/activate",
               json={"code": app_license.expected_code()})
    assert r.get_json().get("paid"), r.get_json()
    # the fake router goes in AFTER login (login's poller.start() would
    # open a real router object otherwise)
    poller.router = fake

    u = _s.socket(_s.AF_INET, _s.SOCK_DGRAM)
    t = _s.socket(_s.AF_INET, _s.SOCK_STREAM)
    u.bind(("0.0.0.0", 0)); t.bind(("0.0.0.0", 0))
    u_port, t_port = u.getsockname()[1], t.getsockname()[1]
    u.close(); t.close()
    saved = (cfg.get("dns_proxy_port"), cfg.get("portal_port"))
    try:
        cfg.set("dns_proxy_port", u_port, persist=False)
        cfg.set("portal_port", t_port, persist=False)
        with mock.patch("odu_tracker.voucher.time.sleep"), \
                mock.patch("odu_tracker.poller.time.sleep", lambda s: None), \
                mock.patch.object(poller, "_my_lan_ip", return_value="192.168.0.2"), \
                mock.patch("odu_tracker.voucher.mac_for_ip",
                           lambda router, ip: None):
            r = c.post("/api/portal/enforce", json={"enabled": True})
            j = r.get_json()
            assert r.status_code == 200 and j.get("ok"), (r.status_code, j)
            assert cfg.get("portal_enforced") is True, "arm must persist"
            my_ip = j.get("myIp")
            assert my_ip, j
            # the DNS push must have landed on the fake router with 2h lease
            assert fake.dhcp["main_dns"] == my_ip, fake.dhcp
            assert fake.dhcp["vice_dns"] == my_ip, fake.dhcp
            assert fake.dhcp["expireTime"] == "2h", fake.dhcp
            # wait for the reconnect thread (its sleeps are mocked away)
            import time as _tt
            deadline = _tt.time() + 30
            while _tt.time() < deadline:
                for th in __import__("threading").enumerate():
                    if th.name == "arm-kick":
                        th.join(timeout=5)
                rows = store.q("SELECT title, detail FROM alerts")
                if any("refreshed" in (a["title"] or "") for a in rows):
                    break
                _tt.sleep(0.2)
            alerts = store.q("SELECT title, detail FROM alerts")
            blob = " ".join(f"{a['title']} {a['detail'] or ''}" for a in alerts)
            assert "stale DNS refreshed" in blob, blob
            assert "AA:AA:AA:AA:AA:04" in blob, blob
            kicked = [a for a in alerts if "refreshed" in (a["title"] or "")]
            detail = kicked[0]["detail"] or ""
            assert claimed not in detail, "claimed device must not be kicked"
            assert "AA:AA:AA:AA:AA:03" not in detail, \
                "manually blocked device must not be kicked"
            # the gate is clean afterwards (everyone can rejoin)
            for band in fake.gate.values():
                assert band["macs"] == [], fake.gate
    finally:
        cfg.set("dns_proxy_port", saved[0], persist=False)
        cfg.set("portal_port", saved[1], persist=False)
        cfg.set("portal_enforced", False, persist=False)
        from odu_tracker import dns_proxy as _dp
        if _dp._singleton:
            _dp._singleton.stop()
    print("arm reconnect      ok  (DNS+2h lease pushed, unclaimed device "
          "kicked, claimed/blocked left alone, alerts written)")


def test_dhcp_lease_push():
    """push_dhcp_dns: expire override, no-op when unchanged, and the
    rejected-lease fallback that still lands the DNS change."""
    cfg = Config()
    poller = Poller(cfg)

    # accepts the short lease and reports it
    r = _FakeZltRouter([])
    poller.router = r
    res = poller.push_dhcp_dns("192.168.0.2", "192.168.0.2", expire="2h")
    assert res["ok"] and res["unchanged"] is False, res
    assert r.dhcp["expireTime"] == "2h" and r.dhcp["main_dns"] == "192.168.0.2"

    # already there -> no-op, no router write
    before = len(r.writes_3)
    res = poller.push_dhcp_dns("192.168.0.2", "192.168.0.2", expire="2h")
    assert res["unchanged"] is True and len(r.writes_3) == before, res

    # a firmware that refuses the short lease: DNS still lands, old lease kept
    class RefuseLease(_FakeZltRouter):
        def cmd(self, cmd, method="GET", extra=None):
            if cmd == 3 and method == "POST" \
                    and str((extra or {}).get("expireTime")) != "24h":
                return {"success": False}
            return _FakeZltRouter.cmd(self, cmd, method, extra)
    r2 = RefuseLease([])
    poller.router = r2
    res = poller.push_dhcp_dns("192.168.0.2", "192.168.0.2", expire="2h")
    assert res["ok"] and res.get("lease_fallback"), res
    assert r2.dhcp["main_dns"] == "192.168.0.2", r2.dhcp
    assert r2.dhcp["expireTime"] == "24h", r2.dhcp
    print("dhcp lease push     ok  (short lease, no-op, fallback)")


def test_default_deny():
    """New device on the LAN = NO internet until it claims a voucher.

    The product rule under test: with the portal armed, every resolvable
    device WITHOUT an active claim is denied (voucher.deny_checker -> the
    DNS proxy answers every lookup with the claim page), and claiming,
    revoking and exhaustion all flip the verdict the right way.
    """
    from odu_tracker import voucher
    voucher.init()
    mac = "DE:AD:BE:EF:00:01"
    ip = "198.51.100.77"           # TEST-NET-2: never in this box's ARP table
    portal_host = "192.168.0.168"  # exempt: the host serving the claim page
    router_ip = "192.168.0.1"      # exempt: infrastructure
    store.exec("DELETE FROM vouchers")
    store.exec("DELETE FROM voucher_claims")
    store.exec("DELETE FROM voucher_usage")
    store.exec("DELETE FROM devices WHERE mac=?", (mac,))
    voucher.invalidate_deny_cache()
    voucher.invalidate_usage_cache()
    store.exec("INSERT INTO devices(mac, first_seen, last_seen, last_ip) "
               "VALUES(?,?,?,?)", (mac, store.now(), store.now(), ip))
    deny = voucher.deny_checker(exempt_ips=(portal_host, router_ip))
    try:
        # 1. brand-new device, no claim -> DENIED (the default)
        assert deny(ip) is True, "unclaimed device must be denied"
        # 2. portal host / router are never hijacked
        assert deny(portal_host) is False, "portal host must be exempt"
        assert deny(router_ip) is False, "router must be exempt"
        # 3. a device we cannot identify yet fails OPEN (documented: it is
        #    caught on a later query once ARP/poller resolve its MAC)
        assert deny("198.51.100.200") is False, "unknown MAC fails open"
        # 4. claim -> allowed within seconds
        [code] = voucher.generate(1, quota_mb=1024, note="deny-test")
        voucher.claim(code, mac=mac, ip=ip, router=None)
        assert deny(ip) is False, "claimed device must pass"
        # 5. revoke -> straight back to the portal
        voucher.revoke(code)
        voucher.invalidate_deny_cache()
        assert deny(ip) is True, "revoked claim must lose access"
        # 6. claimed but quota burnt -> exhausted -> portal again
        [code2] = voucher.generate(1, quota_mb=1024, note="deny-test")
        voucher.claim(code2, mac=mac, ip=ip, router=None)
        assert deny(ip) is False
        voucher.set_device_used_mb(mac, voucher.device_quota_mb(mac))
        voucher.invalidate_usage_cache()
        assert deny(ip) is True, "exhausted device must be denied"
        print("default-deny policy  ok  (new->portal, claim->pass, "
              "revoke/exhaust->portal)")
    finally:
        store.exec("DELETE FROM vouchers")
        store.exec("DELETE FROM voucher_claims")
        store.exec("DELETE FROM voucher_usage")
        store.exec("DELETE FROM devices WHERE mac=?", (mac,))
        voucher.invalidate_deny_cache()
        voucher.invalidate_usage_cache()


def test_portal_arm_guards():
    """Arming must never claim success it can't honor.

    Regression guards for the "APK portal doesn't activate" incident:
      (a) Android refuses to arm - it cannot bind :53/:80 - instead of
          persisting portal_enforced and pointing the LAN's DNS at a phone
          that serves nothing (total lockout, claim page unreachable);
      (b) a stack that failed to bind refuses to arm and NEVER moves the
          router's DHCP DNS to a dead resolver;
      (c) a healthy stack arms, persists the flag and reports the
          http:// claim-page URL (the portal is HTTP-only - no :443).
    """
    import socket as _s
    from odu_tracker.web import app as webapp

    cfg = Config()
    cfg.set("portal_enforced", False, persist=False)
    poller = Poller(cfg)
    app = webapp.create_app(cfg, poller)
    c = app.test_client()
    with mock.patch("odu_tracker.web.app.OduRouter.login", return_value={"ok": 1}), \
         mock.patch("socket.create_connection", return_value=mock.MagicMock()), \
         mock.patch("odu_tracker.web.app.probe_kind", return_value=(True, "zlt")):
        r = c.post("/api/login", json={"password": "x"})
        assert r.get_json().get("ok"), r.get_json()

    pushed = []
    poller.push_dhcp_dns = (lambda m, v, expire=None:
                            pushed.append((m, v, expire)) or {"ok": True})

    # (a) the phone may never arm
    with mock.patch.object(webapp, "on_android", return_value=True):
        r = c.post("/api/portal/enforce", json={"enabled": True})
    j = r.get_json()
    assert r.status_code == 501, (r.status_code, j)
    assert "phone" in j["error"] and "desktop" in j["error"], j
    assert cfg.get("portal_enforced") is False, "android must not persist armed"
    assert pushed == [], "android must not move router DNS"

    # (b) bind failure -> refuse to arm, router DNS untouched
    blocker_u = _s.socket(_s.AF_INET, _s.SOCK_DGRAM)
    blocker_t = _s.socket(_s.AF_INET, _s.SOCK_STREAM)
    blocker_u.bind(("0.0.0.0", 0))
    blocker_t.bind(("0.0.0.0", 0))
    blocker_t.listen(1)
    saved = (cfg.get("dns_proxy_port"), cfg.get("portal_port"))
    try:
        cfg.set("dns_proxy_port", blocker_u.getsockname()[1], persist=False)
        cfg.set("portal_port", blocker_t.getsockname()[1], persist=False)
        r = c.post("/api/portal/enforce", json={"enabled": True})
        j = r.get_json()
        assert r.status_code == 503, (r.status_code, j)
        assert "bind" in (j.get("error") or ""), j
        assert cfg.get("portal_enforced") is False, "bind fail must not persist"
        assert pushed == [], "router DNS must not move to a dead resolver"
    finally:
        blocker_u.close()
        blocker_t.close()
        cfg.set("dns_proxy_port", saved[0], persist=False)
        cfg.set("portal_port", saved[1], persist=False)

    # (c) healthy stack on free high ports (tests never touch :53/:80)
    u = _s.socket(_s.AF_INET, _s.SOCK_DGRAM)
    t = _s.socket(_s.AF_INET, _s.SOCK_STREAM)
    u.bind(("0.0.0.0", 0))
    t.bind(("0.0.0.0", 0))
    u_port, t_port = u.getsockname()[1], t.getsockname()[1]
    u.close()
    t.close()                         # release so the app can bind them
    try:
        cfg.set("dns_proxy_port", u_port, persist=False)
        cfg.set("portal_port", t_port, persist=False)
        r = c.post("/api/portal/enforce", json={"enabled": True})
        j = r.get_json()
        assert r.status_code == 200 and j.get("ok"), (r.status_code, j)
        assert cfg.get("portal_enforced") is True, "healthy arm must persist"
        assert str(j.get("portal_url", "")).startswith("http://"), j
        r = c.post("/api/portal/enforce", json={"enabled": False})
        j = r.get_json()
        assert j.get("ok"), j
        assert cfg.get("portal_enforced") is False, "disarm must clear flag"
    finally:
        cfg.set("dns_proxy_port", saved[0], persist=False)
        cfg.set("portal_port", saved[1], persist=False)
        from odu_tracker import dns_proxy as _dp
        if _dp._singleton:
            _dp._singleton.stop()
    print("portal arm guards    ok  (android=refused, bind-fail=refused, "
          "healthy arm reports http:// URL)")


def test_base_paywall():
    """v1.5.0 - the ₦2,500 unlock: gate, Paystack verify, reinstall code."""
    from odu_tracker import app_license, paystack
    cfg = Config()
    cfg.set("app_license", None)              # start from a clean slate
    from odu_tracker.web.app import create_app
    app = create_app(cfg, Poller(cfg))
    c = app.test_client()

    m = c.get("/api/meta").get_json()
    assert m["paid"] is False and m["price_label"] == "₦2,500", m

    st = c.get("/api/applicense").get_json()
    assert st["paid"] is False and st["unlock_code"] is None, st
    # pre-payment the device code may show, the unlock code must NOT
    assert st["device_code"].startswith("ODU-"), st
    assert st["price_kobo"] == 250000 and st["paystack"]["public_key"], st

    # signed in but unpaid => nothing to read
    with mock.patch("odu_tracker.web.app.OduRouter.login", return_value={"ok": 1}), \
         mock.patch("socket.create_connection", return_value=mock.MagicMock()), \
         mock.patch("odu_tracker.web.app.probe_kind", return_value=(True, "zlt")):
        c.post("/api/login", json={"password": "x"})
    r = c.get("/api/devices")
    assert r.status_code == 403 and r.get_json()["error"] == "paid_required", \
        (r.status_code, r.get_json())

    # bad reference / failed charge never unlocks
    assert c.post("/api/applicense/verify",
                  json={"reference": "not a ref!"}).status_code == 400
    with mock.patch("odu_tracker.web.app.paystack.verify",
                    return_value=(False, {}, "payment is failed")):
        r = c.post("/api/applicense/verify", json={"reference": "OT123"})
        assert r.status_code == 400, r.get_json()
    assert app_license.is_paid(cfg) is False

    # a confirmed ₦2,500 charge activates and hands over the code
    info = {"reference": "OT123", "amount": 250000, "currency": "NGN",
            "email": "buyer@example.com"}
    with mock.patch("odu_tracker.web.app.paystack.verify",
                    return_value=(True, info, "")):
        r = c.post("/api/applicense/verify", json={"reference": "OT123"})
    j = r.get_json()
    assert r.status_code == 200 and j["paid"] is True, j
    assert j["unlock_code"] == app_license.expected_code(), j

    # amount/currency enforcement lives in paystack.verify itself
    cfg.set("paystack_secret_key", "sk_test_x", persist=False)
    with mock.patch("odu_tracker.paystack._get", return_value={
            "status": True, "data": {"status": "success", "amount": 10000,
                                     "currency": "NGN",
                                     "customer": {"email": "a@b.c"}}}):
        ok, _, err = paystack.verify(cfg, "REF123")
        assert not ok and "short" in err, (ok, err)
    with mock.patch("odu_tracker.paystack._get", return_value={
            "status": True, "data": {"status": "success", "amount": 250000,
                                     "currency": "NGN",
                                     "customer": {"email": "a@b.c"}}}):
        ok, pinfo, err = paystack.verify(cfg, "REF123")
        assert ok and pinfo["email"] == "a@b.c", (ok, err)

    # reinstall path: another device's code fails, this device's works
    cfg.set("app_license", None)
    r = c.post("/api/applicense/activate", json={"code": "0000-0000-0000-0000"})
    assert r.status_code == 400, r.get_json()
    r = c.post("/api/applicense/activate",
               json={"code": app_license.expected_code()})
    j = r.get_json()
    assert r.status_code == 200 and j["paid"] is True, j
    assert app_license.is_paid(cfg) is True

    # v1.5.0: the base unlock ALSO opens the Vouchers tab - one price,
    # every feature (a separately-sold pre-1.5.0 code would count too)
    j = c.get("/api/license").get_json()
    assert j["locked"] is False and j["kind"] == "included", j
    r = c.get("/api/vouchers")
    assert r.status_code != 403, (r.status_code, r.get_json())

    # force-update gate: remote min_version above the running version
    # flips /api/meta before login/paywall; unreachable switch URL so the
    # background refresher can't race this assertion
    cfg.set("license_switch_url", "http://127.0.0.1:9/nope", persist=False)
    cfg.set("voucher_switch", {"min_version": "99.0.0"}, persist=False)
    m = c.get("/api/meta").get_json()
    assert m["update"]["required"] is True and \
        m["update"]["latest"] == "99.0.0", m["update"]
    j = c.post("/api/updatecheck").get_json()
    assert j["update"]["required"] is True, j          # still forced
    cfg.set("voucher_switch", {"min_version": ""}, persist=False)
    m = c.get("/api/meta").get_json()
    assert m["update"]["required"] is False, m["update"]  # gate lifted
    cfg.set("voucher_switch", None, persist=False)

    print("base paywall         ok  (403 paid_required, verify, reinstall,\n"
          "                            vouchers included, update gate)")


def test_android_trust_store():
    """The APK has no usable CA store (p4a builds OpenSSL with no
    --openssldir, and CPython with --prefix=<build dir>), so every
    https:// call from a device failed with CERTIFICATE_VERIFY_FAILED
    wrapped in a URLError - surfaced to a paying buyer as
    "cannot reach Paystack (URLError)" AFTER the charge had landed.

    config._install_trust_store must hand Android a real bundle, and
    must leave desktop on its own (fresher) system store."""
    import odu_tracker.config as cfgmod
    keys = ("ANDROID_PRIVATE", "ANDROID_ARGUMENT", "ANDROID_APP_PATHS",
            "SSL_CERT_FILE", "SSL_CERT_DIR")
    saved = {k: os.environ.get(k) for k in keys}
    try:
        for k in keys:
            os.environ.pop(k, None)

        # desktop: never redirected away from its system store
        cfgmod._install_trust_store()
        assert not os.environ.get("SSL_CERT_FILE") and \
            not os.environ.get("SSL_CERT_DIR"), \
            "desktop must keep its own trust store"

        # pretend we are inside the APK
        os.environ["ANDROID_PRIVATE"] = "/tmp"
        assert cfgmod.on_android() is True
        cfgmod._install_trust_store()
        bundle = os.environ.get("SSL_CERT_FILE") or os.environ.get("SSL_CERT_DIR")
        assert bundle, "android got no CA bundle - every https call would fail"
        assert os.path.isfile(bundle) or os.path.isdir(bundle), bundle

        # a bundle the platform already chose must be respected
        os.environ["SSL_CERT_FILE"] = "/already/set/by/platform"
        cfgmod._install_trust_store()
        assert os.environ["SSL_CERT_FILE"] == "/already/set/by/platform"
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    print("android trust store   ok  (device gets a CA bundle, desktop\n"
          "                            keeps its own, preset value honoured)")


def test_trial():
    """v1.5.0 - the 24h server-backed trial: pin, gate, expiry, anti-wipe."""
    from odu_tracker import app_license
    from odu_tracker import trial as app_trial
    cfg = Config()
    cfg.set("app_license", None)              # unpaid: the trial's world
    cfg.set("trial", None, persist=False)
    # no real network in tests: switch fetch stays unreachable
    cfg.set("license_switch_url", "http://127.0.0.1:9/nope", persist=False)
    from odu_tracker.web.app import create_app
    app = create_app(cfg, Poller(cfg))
    c = app.test_client()

    # disarmed (no endpoint): classic pay-on-first-launch, no record minted
    m = c.get("/api/meta").get_json()
    assert m["trial"]["active"] is False, m["trial"]
    assert not cfg.get("trial"), cfg.get("trial")     # never minted
    with mock.patch("odu_tracker.web.app.OduRouter.login",
                    return_value={"ok": 1}), \
         mock.patch("socket.create_connection", return_value=mock.MagicMock()), \
         mock.patch("odu_tracker.web.app.probe_kind", return_value=(True, "zlt")):
        c.post("/api/login", json={"password": "x"})
    r = c.get("/api/devices")
    assert r.status_code == 403 and \
        r.get_json()["error"] == "paid_required", (r.status_code, r.get_json())

    # armed but unreachable: a LOCAL 24h window opens (offline first run)
    cfg.set("trial_api_url", "http://127.0.0.1:9/nope", persist=False)
    app2 = create_app(cfg, Poller(cfg))
    c2 = app2.test_client()
    m = c2.get("/api/meta").get_json()
    t = m["trial"]
    assert t["active"] is True and t["remaining_s"] > 23 * 3600, t
    assert t["source"] == "local" and t["ended"] is False, t
    with mock.patch("odu_tracker.web.app.OduRouter.login",
                    return_value={"ok": 1}), \
         mock.patch("socket.create_connection", return_value=mock.MagicMock()), \
         mock.patch("odu_tracker.web.app.probe_kind", return_value=(True, "zlt")):
        c2.post("/api/login", json={"password": "x"})
    r = c2.get("/api/devices")                  # trial passes the paid gate
    assert r.status_code != 403, (r.status_code, r.get_json())
    r = c2.get("/api/vouchers")                 # ...including Vouchers
    assert r.status_code != 403, (r.status_code, r.get_json())

    # window runs out: the gate slams shut, paywall told "ended"
    rec = cfg.get("trial")
    rec["expires_at"] = int(time.time()) - 10
    cfg.set("trial", rec, persist=False)
    r = c2.get("/api/devices")
    j = r.get_json()
    assert r.status_code == 403 and j["error"] == "paid_required", j
    assert j["trial"]["ended"] is True and j["trial"]["active"] is False, j

    # clock wound back (last_seen in the future): permanently banned
    rec["expires_at"] = int(time.time()) + 12 * 3600
    rec["last_seen"] = int(time.time()) + 3600
    cfg.set("trial", rec, persist=False)
    assert app_trial.active(cfg) is False, cfg.get("trial")
    app_trial.refresh(cfg)                      # even offline the ban sticks
    assert cfg.get("trial").get("banned") == 1, cfg.get("trial")
    assert c2.get("/api/devices").status_code == 403

    # anti-reinstall: the SERVER's pinned record survives a local wipe
    cfg.set("trial", None, persist=False)       # "user cleared app data"
    pinned = {"started_at": 1700000000,
              "expires_at": 1700000000 + app_trial.TRIAL_S}
    with mock.patch.object(app_trial, "_post", return_value=pinned):
        app_trial.refresh(cfg)
    got = cfg.get("trial")
    assert got["started_at"] == pinned["started_at"], got
    assert got["source"] == "server" and "banned" not in got, got
    with mock.patch.object(app_trial, "_post", return_value=pinned):
        app_trial.refresh(cfg)                  # same window, every time
    assert cfg.get("trial")["started_at"] == pinned["started_at"]

    # paid users never touch the trial machinery
    cfg.set("app_license", {"code": app_license.expected_code()},
            persist=False)
    assert app_license.is_paid(cfg) is True
    before = dict(cfg.get("trial"))
    assert app_trial.refresh(cfg) is False, cfg.get("trial")
    assert cfg.get("trial") == before, cfg.get("trial")

    print("24h trial            ok  (disarmed, local pin, gate, expiry,\n"
          "                            clock ban, server anti-reinstall)")


def test_report_card():
    """v1.7.0 - the shareable monthly report card.

    /api/report has to aggregate a month straight from the tables the
    poller already fills (usage, snapshots, devices, sites, vouchers,
    speed tests, alerts) without asking the router for anything, and it
    has to stay behind the same auth + paywall as every other data route.

    Everything is seeded into a long-finished month so the assertions are
    exact: no other test writes to March 2000, so counts there are ours
    alone rather than "at least one of ours mixed with somebody else's".
    """
    from odu_tracker import app_license
    cfg = Config()
    cfg.set("app_license", {"code": app_license.expected_code()}, persist=False)
    from odu_tracker.web.app import create_app
    app = create_app(cfg, Poller(cfg))
    c = app.test_client()

    r = c.get("/api/report")
    assert r.status_code == 401, (r.status_code, r.get_json())

    with mock.patch("odu_tracker.web.app.OduRouter.login", return_value={"ok": 1}), \
         mock.patch("socket.create_connection", return_value=mock.MagicMock()), \
         mock.patch("odu_tracker.web.app.probe_kind", return_value=(True, "zlt")):
        c.post("/api/login", json={"password": "x"})

    # March 2000: 31 days, and no other test in this suite writes there
    d1 = time.mktime((2000, 3, 5, 6, 0, 0, 0, 0, -1))
    d2 = time.mktime((2000, 3, 6, 6, 0, 0, 0, 0, -1))
    mac = "AA:BB:CC:00:00:99"

    store.add_usage_sample(d1, 10.0, "GB", 250)      # 10.0 -> 15.5 = one bucket
    store.add_usage_sample(d2, 15.5, "GB", 250)
    store.add_usage_sample(store.now() + 5, 10.0, "GB", 250)   # latest = the plan
    store.exec("INSERT INTO snapshots(ts, mac, ip, iface) VALUES(?,?,?,?)",
               (d1, mac, "192.168.0.77", "wlan1"))
    store.upsert_device({"mac": mac, "ts": d1, "ip": "192.168.0.77",
                         "iface": "wlan1", "hostname": "Report-Phone"})
    store.add_site(d1, "192.168.0.77", mac, "report-test.example")
    store.add_site(d2, "192.168.0.77", mac, "report-test.example")
    store.exec("INSERT INTO vouchers(code, quota_mb, created_at) VALUES(?,?,?)",
               ("RCTEST1", 500, d1))
    store.exec("INSERT INTO voucher_claims(code, mac, claimed_at) VALUES(?,?,?)",
               ("RCTEST1", "AA:BB:CC:00:00:98", d2))
    store.add_speed_test({"ts": d1, "down_mbps": 20.0, "up_mbps": 10.0, "ping_ms": 40})
    store.add_speed_test({"ts": d2, "down_mbps": 30.0, "up_mbps": 20.0, "ping_ms": 60})
    # add_alert stamps its own ts, so insert directly to land in March 2000
    store.exec("INSERT INTO alerts(ts, level, title, detail) VALUES(?,?,?,?)",
               (d1, "info", "report card test", "seeded for the report card"))

    r = c.get("/api/report?month=2000-03")
    assert r.status_code == 200, (r.status_code, r.get_json())
    d = r.get_json()
    assert d["period"] == "2000-03" and d["label"] == "March 2000", d
    assert d["days_in_month"] == 31 and d["elapsed_days"] == 31, d
    assert d["days_tracked"] == 1, d["days_tracked"]
    assert d["usage"]["used_gb"] == 5.5, d["usage"]      # 15.5 - 10.0
    assert d["usage"]["plan_gb"] == 250, d["usage"]
    assert d["usage"]["pct"] == 2.2, d["usage"]           # 5.5 / 250
    assert d["usage"]["peak"]["gb"] == 5.5, d["usage"]
    assert d["usage"]["series"][0]["delta"] == 5.5, d["usage"]
    assert d["devices"] == {"seen": 1, "new": 1}, d["devices"]
    assert d["top_device"]["hostname"] == "Report-Phone", d["top_device"]
    assert d["top_device"]["hits"] == 2 and d["top_device"]["share"] == 1.0, d["top_device"]
    assert d["top_domain"] == {"domain": "report-test.example", "hits": 2}, d["top_domain"]
    assert d["vouchers"] == {"issued": 1, "claimed": 1}, d["vouchers"]
    assert d["speed"] == {"down": 25.0, "up": 15.0, "ping": 50, "tests": 2}, d["speed"]
    assert d["alerts"] == 1, d["alerts"]
    assert d["has_data"] is True, d

    # a month with no samples of its own reports zeros, not somebody else's
    r = c.get("/api/report?month=2000-01")
    d = r.get_json()
    assert r.status_code == 200 and d["period"] == "2000-01", d
    assert d["usage"]["used_gb"] == 0 and d["has_data"] is False, d
    assert d["top_device"] is None and d["top_domain"] is None, d

    # junk month params fall back to the current month instead of a 500
    for bad in ("", "banana", "1999-13", "2026-02-31", "0-0"):
        r = c.get("/api/report?month=" + bad)
        assert r.status_code == 200, (bad, r.status_code, r.get_json())
        t = time.localtime()
        assert r.get_json()["period"] == f"{t.tm_year:04d}-{t.tm_mon:02d}", bad

    # rolling ranges: hour buckets for a day, day buckets for three weeks,
    # week buckets across a 26-year install, and the router's monthly
    # counter offered only where it means something (the current month)
    r = c.get("/api/report?range=24h")
    assert r.status_code == 200, (r.status_code, r.get_json())
    d = r.get_json()
    assert d["range"] == "24h" and d["period"] == "24h", d
    assert d["label"] == "Last 24 hours" and d["short"] == "24 HOURS", d
    assert d["bucket"] == "hour" and 24 <= d["bar_count"] <= 26, d
    assert d["days_in_month"] is None, d
    assert d["usage"]["router_gb"] is None, d["usage"]   # counter is monthly
    assert d["usage"]["forecast_gb"] is None, d["usage"]

    r = c.get("/api/report?range=21d")
    d = r.get_json()
    assert r.status_code == 200 and d["bucket"] == "day", d
    assert 21 <= d["bar_count"] <= 23, d["bar_count"]
    assert d["label"] == "Last 3 weeks" and d["short"] == "3 WEEKS", d

    r = c.get("/api/report?range=install")
    d = r.get_json()
    assert r.status_code == 200 and d["range"] == "install", d
    assert d["period"] == "install" and d["label"] == "Since install", d
    assert d["bucket"] == "week" and d["bar_count"] > 60, d
    assert d["install_ts"] == d1 and d["window_start"] == d1, d
    # the window spans everything ever sampled; the March 2000 pair is
    # the big monotonic stretch (the poller test leaves small samples
    # near now, so the sum is at least 5.5, never less)
    assert d["usage"]["used_gb"] >= 5.5, d["usage"]
    assert d["usage"]["peak"]["gb"] == 5.5, d["usage"]
    assert d["usage"]["router_gb"] is None, d["usage"]

    # junk range reads as the default month
    r = c.get("/api/report?range=banana")
    t = time.localtime()
    j = r.get_json()
    assert r.status_code == 200 and j["range"] == "month", j
    assert j["period"] == f"{t.tm_year:04d}-{t.tm_mon:02d}", j

    # the current month carries BOTH numbers: the router's counter (the
    # seeded latest sample reads 10 GB) next to what the app tracked in
    # this window, with the plan percent off the hero, not the tracked sum
    r = c.get("/api/report")
    d = r.get_json()
    u = d["usage"]
    assert u["router_gb"] == 10.0, u
    assert u["before_install_gb"] == round(max(0.0, u["router_gb"] - u["used_gb"]), 2), u
    assert u["before_install_gb"] > 0, u          # the gap the card exists for
    assert u["pct"] == 4.0, u                     # 10.0 / 250 plan, hero-based
    assert d["bucket"] == "day", d
    assert d["bar_count"] == d["days_in_month"] and d["bar_count"] >= 28, d
    assert d["range"] == "month", d

    print("report card         ok  (auth, month buckets, plan pct, top\n"
          "                            device/domain, vouchers, speed,\n"
          "                            alerts, empty month, junk params,\n"
          "                            24h/3wk/install ranges, router\n"
          "                            counter next to tracked usage)")


# ---------------------------------------------------- v1.9.0: Airtel ODU
class _FakeResp:
    def __init__(self, text, status=200):
        self.text = text
        self.status_code = status

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")

    def json(self):
        return json.loads(self.text)


class _FakeHttp:
    """Stands in for requests.Session: hands every POST to `handler` and
    records the exact JSON body that went out, so a test can assert on the
    address, the token and the headers of every single call."""
    def __init__(self, handler):
        self.handler = handler
        self.headers = {}
        self.sent = []

    def post(self, url, data=None, timeout=None):
        payload = json.loads(data)
        self.sent.append(payload)
        out = self.handler(payload)
        if not isinstance(out, str):
            out = json.dumps(out)
        return _FakeResp(out)


def _airtel_unit():
    """An Airtel ODU: refuses numeric addressing, answers only by UUID, has
    no MAC gate (23/278) but does answer the DHCP DNS push (3), the client
    list (223) and the plan counter (337)."""
    state = {"logins": 0, "writes": 0, "fail_cmd": None, "fail_msg": ""}

    def handler(payload):
        cmd = payload.get("cmd")
        if state["fail_cmd"] is not None and cmd == state["fail_cmd"]:
            state["fail_cmd"] = None
            return {"success": False, "message": state["fail_msg"]}
        if cmd in (23, 278):                       # no UUID maps to these
            return {"success": False, "message": "cmd not support"}
        if cmd in (104, 232):                      # numeric ids mean nothing
            return {"message": "cmd not support"}
        if cmd == UUID_CMDS["prelogin"]:
            return {"success": True}
        if cmd == UUID_CMDS["login_token"]:
            return {"success": True, "token": "T-1"}
        if cmd == UUID_CMDS["login"]:
            state["logins"] += 1
            assert payload.get("token") == "T-1", payload
            assert payload.get("passwd") == \
                hashlib.sha256(b"T-1" + b"pw").hexdigest(), payload
            return {"success": True, "sessionId": f"SID-{state['logins']}"}
        if cmd == UUID_CMDS["write_token"]:
            state["writes"] += 1
            return {"success": True, "token": f"W-{state['writes']}"}
        if cmd == UUID_CMDS["stations"]:
            return {"success": True, "dhcp_list_info": [
                {"mac": "AA:BB:CC:00:00:01", "ip": "192.168.254.10",
                 "hostname": "phone", "interface": "wlan"}]}
        if cmd == UUID_CMDS["lan"]:
            return {"success": True, "lanIp": "192.168.254.1",
                    "main_dns": "192.168.254.1", "vice_dns": ""}
        if cmd == UUID_CMDS["traffic"]:
            return {"success": True, "limitSize": "100",
                    "flow_limit_unit": "1"}
        if cmd == UUID_CMDS["loop"]:
            return {"success": True, "networkState": "connected",
                    "signal_lvl": "3", "network_type_str": "LTE"}
        if cmd == UUID_CMDS["netinfo"]:
            return {"success": True, "RSRP": "-98", "SINR": "12"}
        return {"message": "cmd not support"}

    return state, handler


def _mtn_unit():
    """The platform that ships today: numeric addressing, token refreshed
    after every POST, and never capability-probed."""
    state = {"logins": 0, "refreshes": 0, "probes": 0}

    def handler(payload):
        cmd = payload.get("cmd")
        if cmd in (3, 23, 223, 278, 337):
            state["probes"] += 1                    # must stay 0
            return {"success": True, "lanIp": "192.168.0.1"}
        if cmd == 104:
            return {"success": "1"}
        if cmd == 232:
            return {"success": "1", "token": "MT-1", "netx_login_time": "0"}
        if cmd == 100:
            state["logins"] += 1
            assert payload.get("passwd") == \
                hashlib.sha256(b"MT-1" + b"pw").hexdigest(), payload
            assert "token" not in payload, payload   # MTN never sends one
            return {"success": True, "sessionId": "MSID"}
        if cmd == 233:
            state["refreshes"] += 1
            return {"token": "MT-2"}
        return {"success": True}

    return state, handler


def test_airtel_dialect():
    """Airtel's ODU runs the same handshake over UUID addressing.

    Guards the three things that would break it silently: the handshake
    negotiating to UUID without ever spending a second password attempt,
    writes minting a fresh one-shot token instead of replaying a spent one,
    and the capability probe switching enforcement OFF rather than letting
    the UI offer a MAC gate the firmware has no command for.
    """
    from odu_tracker.router import GATEWAY_CANDIDATES, OduRouter, probe_kind

    # the Airtel ODU answers on its own gateway address, which discovery
    # has to consider when the configured address is dead
    assert "192.168.254.1" in GATEWAY_CANDIDATES, GATEWAY_CANDIDATES

    # ---- negotiation, addressing, headers
    state, handler = _airtel_unit()
    r = OduRouter(ip="192.168.254.1", password="pw")
    # Referer only: an Origin header makes this firmware answer NO_AUTH and
    # drop the session on the spot. Carry the real session's headers into
    # the fake so what is asserted here is what would go on the wire.
    assert r._http.headers.get("Referer") == "http://192.168.254.1/index.html"
    assert "Origin" not in r._http.headers, dict(r._http.headers)
    http = _FakeHttp(handler)
    http.headers.update(r._http.headers)
    r._http = http

    r.login("pw")
    assert r.dialect == "uuid" and r.logged_in, r.dialect
    assert r.session_id == "SID-1", r.session_id
    # the numeric handshake was tried first and gave up BEFORE any password
    # went out, so exactly one login POST ever reached the router
    assert state["logins"] == 1, state
    # no MAC gate anywhere: enforcement reports itself unavailable
    assert r.features["vouchers"] is False and r.features["portal"] is False
    assert r.features["zlt"] is True, r.features
    # ...while the platform stays the ODU, so the app keeps monitoring it
    assert r.kind == "zlt"

    # reads go out on the UUID address, not the numeric id
    out = r.cmd(223, "GET")
    assert "dhcp_list_info" in out, out
    assert http.sent[-1]["cmd"] == UUID_CMDS["stations"], http.sent[-1]

    # every write mints a fresh one-shot token immediately before the POST
    r.cmd(3, "POST", {"main_dns": "192.168.254.2"})
    mint, write = http.sent[-2], http.sent[-1]
    assert mint["cmd"] == UUID_CMDS["write_token"] and mint["method"] == "GET"
    assert write["cmd"] == UUID_CMDS["lan"] and write["token"] == "W-1", write
    r.cmd(3, "POST", {"main_dns": "192.168.254.2"})
    assert http.sent[-1]["token"] == "W-2", http.sent[-1]   # never replayed

    # ---- a lapsed session re-logs in, in any of its three flavours
    for flavour in ("LOGIN_TIMEOUT", "Invalid CSRF Token"):
        before = state["logins"]
        state["fail_cmd"] = UUID_CMDS["loop"] if flavour == "LOGIN_TIMEOUT" \
            else UUID_CMDS["lan"]
        state["fail_msg"] = flavour
        if flavour == "LOGIN_TIMEOUT":
            assert r.cmd(113, "GET").get("networkState") == "connected"
        else:
            r.cmd(3, "POST", {"main_dns": "192.168.254.3"})
            assert http.sent[-1]["token"] == \
                f"W-{state['writes']}", (flavour, http.sent[-1])
        assert state["logins"] > before, flavour

    # ---- stray bytes before the JSON are skipped, like the stock web app
    real_post = http.post

    def junky(url, data=None, timeout=None):
        payload = json.loads(data)
        if payload.get("cmd") == UUID_CMDS["netinfo"]:
            return _FakeResp("<html>boot</html>" + json.dumps(
                {"success": True, "RSRP": "-91"}))
        return real_post(url, data=data, timeout=timeout)

    http.post = junky
    assert r.cmd(402, "GET").get("RSRP") == "-91"
    http.post = real_post

    # ---- fingerprinting: an Airtel unit is recognised as the ODU platform
    with mock.patch("socket.create_connection") as cc, \
            mock.patch("odu_tracker.router.requests.Session",
                       lambda: _FakeHttp(handler)):
        cc.return_value.close = lambda: None
        assert probe_kind("192.168.254.1") == (True, "zlt")

    # ---- the MTN platform is untouched: numeric, refreshed, never probed
    mstate, mhandler = _mtn_unit()
    m = OduRouter(ip="192.168.0.1", password="pw")
    m._http = _FakeHttp(mhandler)
    m.login("pw")
    assert m.dialect == "num" and m.logged_in and m.session_id == "MSID"
    assert mstate["logins"] == 1 and mstate["probes"] == 0, mstate
    assert mstate["refreshes"] >= 1, mstate          # token still refreshed
    assert "features" not in m.__dict__, "MTN must never be capability-probed"
    assert m.features == {"zlt": True, "vouchers": True, "portal": True}
    assert m.token == "MT-2", m.token

    # ---- /api/meta must not re-widen a probe result
    from odu_tracker.web.app import create_app
    mcfg = Config()
    mcfg.set("router_kind", "zlt", persist=False)
    mcfg.set("license_switch_url", "http://127.0.0.1:9/nope", persist=False)
    mcfg.set("trial_api_url", "", persist=False)
    mcfg.set("trial", None, persist=False)
    p = Poller(mcfg)
    p.router = OduRouter(ip="192.168.254.1")
    p.router.features = {"zlt": True, "vouchers": False, "portal": False}
    c = create_app(mcfg, p).test_client()
    with mock.patch("socket.create_connection") as cc, \
            mock.patch("odu_tracker.web.app.probe_kind",
                       return_value=(True, "zlt")), \
            mock.patch("odu_tracker.web.app.probe_gateways",
                       return_value=("", "")):
        cc.return_value.close = lambda: None
        meta = c.get("/api/meta").get_json()
    assert meta["features"] == {"zlt": True, "vouchers": False,
                                "portal": False}, meta["features"]
    assert meta["router_kind"] == "zlt", meta["router_kind"]

    print("airtel dialect      ok  (numeric->UUID negotiation, Referer-only,\n"
          "                            one-shot write tokens, re-auth x3,\n"
          "                            capability probe off, MTN untouched,\n"
          "                            fingerprint + meta merge)")


def test_https_client_and_versions():
    """Shared strictly-verified HTTPS client + version sync across platforms."""
    import re, ssl, urllib.error
    from odu_tracker import __version__, https_client

    ca = https_client.find_ca_bundle()
    assert ca and os.path.isfile(ca), f"no CA bundle found: {ca!r}"
    ctx = https_client.make_ssl_context(strict=True)
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname is True
    ctx_relaxed = https_client.make_ssl_context(strict=False)
    assert ctx_relaxed.verify_mode == ssl.CERT_REQUIRED and ctx_relaxed.check_hostname is True

    # Simulate Android SSL error -> falls back to native HttpsURLConnection
    with mock.patch("odu_tracker.https_client.on_android", return_value=True), \
         mock.patch("urllib.request.urlopen",
                    side_effect=urllib.error.URLError(ssl.SSLError("CERTIFICATE_VERIFY_FAILED"))), \
         mock.patch("odu_tracker.https_client._android_https_request",
                    return_value=b'{"ok":true}') as native_mock:
        res = https_client.fetch_json("https://odu-tracker-site.vercel.app/api/verify?reference=OT123",
                                      retries=0)
        assert res == {"ok": True}, res
        assert native_mock.called

    # Ensure buildozer.spec & electron package.json stay synced with __version__
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    spec = open(os.path.join(root, "android_app", "buildozer.spec"), encoding="utf-8").read()
    m = re.search(r"^version\s*=\s*(\S+)", spec, re.M)
    assert m and m.group(1) == __version__, f"buildozer.spec {m and m.group(1)} != {__version__}"
    pkg = json.load(open(os.path.join(root, "packaging", "electron", "package.json"), encoding="utf-8"))
    assert pkg["version"] == __version__, f"package.json {pkg['version']} != {__version__}"
    print("https + versions    ok  (CA bundle, strict TLS, Android native fallback, version sync)")


if __name__ == "__main__":
    test_https_client_and_versions()
    test_extract_devices()
    test_parse_usage()
    test_risk()
    test_zte_driver()
    seed_poller_pass()
    test_dns_parser()
    test_sites_flow()
    test_base_paywall()
    test_android_trust_store()
    test_trial()
    test_web_api()
    test_default_deny()
    test_portal_arm_guards()
    test_report_card()
    test_airtel_dialect()
    # v1.8.x battery runs LAST and must leave the store clean (its
    # voucher/device seeds would flip the paywall's licence kind)
    test_gateway_discovery()
    test_dhcp_lease_push()
    test_kick_shapes()
    test_arm_reconnect_end_to_end()
    store.exec("DELETE FROM devices")
    store.exec("DELETE FROM alerts")
    for t in ("vouchers", "voucher_claims", "voucher_usage"):
        store.exec(f"DELETE FROM {t}")
    print("\nALL SYNTHETIC TESTS PASSED")
