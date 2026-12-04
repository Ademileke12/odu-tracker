"""Scenario test: does arming the portal kick a device with NO voucher?

Full arm flow against a fake ZLT router (real portal + DNS threads on
free ports, mocked router command layer, no network):

  ACT 1  three devices are connected: one with an active voucher,
         one manually blocked, one with NO claim (the test subject).
         Arm the portal -> the no-claim device must be deauthenticated
         (deny lands in the router's filter) and re-admitted, while
         the portal (claim page) is verifiably UP at that moment.
  ACT 2  a second unclaimed device joins, the first one CLAIMS a
         voucher. Re-arm -> only the new device is kicked; the
         voucher holder is left alone.
  ACT 3  the kicked device redeems its voucher too. Re-arm -> nobody
         is kicked, the alert says every device holds an active claim.

Every act also asserts the router's DHCP DNS is the enforcement host
(the precondition for the kick to achieve anything) and that the
gate ends in clean state (nobody stranded off the SSID).
"""
import os
import sys
import tempfile
import threading
import time
import unittest.mock as mock

os.environ["XDG_DATA_HOME"] = tempfile.mkdtemp(prefix="odu-test-arm-")
sys.path.insert(0, ".")

from odu_tracker import store
from odu_tracker import config as _config
_config.DEFAULTS["trial_api_url"] = ""
_config.DEFAULTS["paystack_verify_url"] = ""

from odu_tracker import voucher
from odu_tracker import app_license
from odu_tracker.config import Config
from odu_tracker.poller import Poller
from odu_tracker.web import app as webapp

store.init()
voucher.init()

CLAIMED = "AA:AA:AA:AA:AA:11"
BLOCKED = "AA:AA:AA:AA:AA:22"
NOCLAIM = "AA:AA:AA:AA:AA:33"      # the test subject
NEWDEV = "AA:AA:AA:AA:AA:44"


class FakeZlt:
    logged_in = True
    features = {"zlt": True, "vouchers": True, "portal": True}

    def __init__(self):
        self.clients = []
        self.gate = {"1": {"mode": "close", "macs": []},
                     "0": {"mode": "close", "macs": []}}
        self.dhcp = {"main_dns": "8.8.8.8", "vice_dns": "8.8.8.8",
                     "lanIp": "192.168.0.1", "netMask": "255.255.255.0",
                     "dhcpServer": "1", "ipBegin": "192.168.0.100",
                     "ipEnd": "192.168.0.200", "expireTime": "24h"}
        self.deny_events = []       # (mac, ts) - every deny that LANDED

    def cmd(self, cmd, method="GET", extra=None):
        if cmd == 223:
            return {"data": {"dhcp_list_info": [
                {"mac": m, "ip": f"192.168.0.{10 + i}"}
                for i, m in enumerate(self.clients)]}}
        if cmd == 278 and method == "GET":
            st = self.gate[(extra or {}).get("subcmd")]
            return {"datas": {"macfilter": st["mode"],
                              "maclist": [{"mac": m} for m in st["macs"]]}}
        if cmd == 278 and method == "POST":
            datas = (extra or {})["datas"]
            sub = (extra or {}).get("subcmd")
            mode, macs = datas["macfilter"], [e["mac"].upper()
                                              for e in datas["maclist"]]
            self.gate[sub] = {"mode": mode, "macs": macs}
            if mode == "deny":
                for m in macs:
                    if (m, sub) not in self.deny_events:
                        self.deny_events.append((m, sub))
            return {"success": True, "message": ""}
        if cmd == 3 and method == "GET":
            return dict(self.dhcp)
        if cmd == 3 and method == "POST":
            self.dhcp.update({k: str(v) for k, v in (extra or {}).items()})
            return {"success": True}
        return {"success": True, "message": ""}


def fresh_world():
    for t in ("devices", "alerts", "vouchers", "voucher_claims",
              "voucher_usage", "events"):
        store.exec(f"DELETE FROM {t}")
    voucher.invalidate_deny_cache()
    voucher.invalidate_usage_cache()
    # one active voucher holder, one manually blocked device
    code = voucher.generate(count=1, quota_mb=100)[0]
    voucher.claim(code, mac=CLAIMED, ip="192.168.0.10")
    store.exec("INSERT INTO devices(mac, first_seen, last_seen, blocked) "
               "VALUES(?,?,?,1)", (BLOCKED, store.now(), store.now()))
    voucher.invalidate_deny_cache()
    voucher.invalidate_usage_cache()


def arm(c, cfg, poller, fake, expect_kicked):
    """Arm the portal, wait for the reconnect thread, return alerts."""
    store.exec("DELETE FROM alerts")
    denies_before = len(fake.deny_events)
    r = c.post("/api/portal/enforce", json={"enabled": True})
    j = r.get_json()
    assert r.status_code == 200 and j.get("ok"), (r.status_code, j)
    my_ip = j["myIp"]

    # the kick thread runs with its sleeps mocked away; wait for its work
    deadline = time.time() + 30
    while time.time() < deadline:
        done = any(a["title"].startswith("Portal arm:") and "ON" not in a["title"]
                   for a in store.q("SELECT title FROM alerts"))
        kicked = any("refreshed" in (a["title"] or "")
                     for a in store.q("SELECT title FROM alerts"))
        nothing = any("nothing to reconnect" in (a["title"] or "")
                      for a in store.q("SELECT title FROM alerts"))
        if kicked or nothing:
            break
        time.sleep(0.2)

    # preconditions that make the kick meaningful
    assert fake.dhcp["main_dns"] == my_ip, fake.dhcp
    assert fake.dhcp["vice_dns"] == my_ip, fake.dhcp
    assert fake.dhcp["expireTime"] == "2h", fake.dhcp
    from odu_tracker import portal as _portal
    assert _portal.status().get("running"), "claim page must be UP"

    alerts = store.q("SELECT title, detail FROM alerts")
    blob = " ".join(f"{a['title']}|{a['detail'] or ''}" for a in alerts)
    denies_now = {m for m, _ in fake.deny_events[denies_before:]}
    if expect_kicked:
        assert expect_kicked <= denies_now, \
            f"expected {expect_kicked} kicked, denies landed: {denies_now}"
        assert "stale DNS refreshed" in blob, blob
    else:
        assert not denies_now, f"nobody should be denied: {denies_now}"
        assert "nothing to reconnect" in blob, blob
    # nobody stranded: the gate is empty and closed afterwards
    for band in fake.gate.values():
        assert band["macs"] == [] and band["mode"] == "close", fake.gate
    return blob


def main():
    fresh_world()
    cfg = Config()
    cfg.set("portal_enforced", False, persist=False)
    poller = Poller(cfg)
    fake = FakeZlt()
    fake.clients = [CLAIMED, BLOCKED, NOCLAIM]
    c = webapp.create_app(cfg, poller).test_client()

    with mock.patch("odu_tracker.web.app.OduRouter.login",
                   return_value={"ok": 1}):
        r = c.post("/api/login", json={"password": "x"})
        assert r.get_json().get("ok"), r.get_json()
    r = c.post("/api/applicense/activate",
               json={"code": app_license.expected_code()})
    assert r.get_json().get("paid"), r.get_json()
    poller.router = fake            # the fake goes in after login

    import socket as _s
    u, t = _s.socket(_s.AF_INET, _s.SOCK_DGRAM), _s.socket(_s.AF_INET,
                                                           _s.SOCK_STREAM)
    u.bind(("0.0.0.0", 0)); t.bind(("0.0.0.0", 0))
    saved = (cfg.get("dns_proxy_port"), cfg.get("portal_port"))
    cfg.set("dns_proxy_port", u.getsockname()[1], persist=False)
    cfg.set("portal_port", t.getsockname()[1], persist=False)
    u.close(); t.close()

    try:
        with mock.patch("odu_tracker.voucher.time.sleep"), \
                mock.patch("odu_tracker.poller.time.sleep", lambda s: None), \
                mock.patch.object(poller, "_my_lan_ip",
                                  return_value="192.168.0.2"), \
                mock.patch("odu_tracker.voucher.mac_for_ip",
                           lambda router, ip: None):
            # ACT 1: the no-claim device must be kicked, others untouched
            blob = arm(c, cfg, poller, fake, expect_kicked={NOCLAIM})
            assert NOCLAIM in blob and "refreshed" in blob, blob
            assert CLAIMED not in blob.split("refreshed")[1], blob
            assert BLOCKED not in blob.split("refreshed")[1], blob
            print(f"ACT 1 ok: no-claim {NOCLAIM} kicked with portal up; "
                  f"voucher holder and blocked device untouched")

            # ACT 2: a new device joins, the old subject claims a voucher;
            # re-arm -> only the NEW device is kicked
            fake.clients = [CLAIMED, BLOCKED, NOCLAIM, NEWDEV]
            code2 = voucher.generate(count=1, quota_mb=50)[0]
            voucher.claim(code2, mac=NOCLAIM, ip="192.168.0.12")
            voucher.invalidate_deny_cache()
            n_before = len(fake.deny_events)
            blob2 = arm(c, cfg, poller, fake, expect_kicked={NEWDEV})
            denies2 = {m for m, _ in fake.deny_events[n_before:]}
            assert denies2 == {NEWDEV}, denies2
            print(f"ACT 2 ok: only the new unclaimed {NEWDEV} kicked; "
                  f"{NOCLAIM} (now holding a voucher) left alone")

            # ACT 3: everyone holds a voucher -> nobody kicked
            code3 = voucher.generate(count=1, quota_mb=50)[0]
            voucher.claim(code3, mac=NEWDEV, ip="192.168.0.13")
            voucher.invalidate_deny_cache()
            arm(c, cfg, poller, fake, expect_kicked=set())
            print(f"ACT 3 ok: every device holds an active voucher - "
                  f"re-arm kicks nobody")
        print("\nARM-KICK SCENARIO PASSED: a connected device with no "
              "voucher claim is deauthenticated while the portal is up, "
              "a voucher holder never is, and nobody is stranded.")
    finally:
        cfg.set("dns_proxy_port", saved[0], persist=False)
        cfg.set("portal_port", saved[1], persist=False)
        cfg.set("portal_enforced", False, persist=False)
        from odu_tracker import dns_proxy as _dp
        if _dp._singleton:
            _dp._singleton.stop()


if __name__ == "__main__":
    main()
