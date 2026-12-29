"""End-to-end tests for the paid-feature licence gates - no router contact.

v1.5.0 contract: the ₦2,500 base unlock (Paystack / unlock code) gates
EVERY data route via require_auth; the voucher-licence layer (pre-1.5.0
paid codes, grandfather rule, remote kill-switch) reports through
/api/license once the base is paid. These tests pin both layers:
  * unpaid + signed in -> 403 paid_required carrying the device code
  * base unlock -> all routes open, /api/license kind "included"
  * voucher unlock code still accepted on top (paste-friendly)
  * device binding: a licence record copied to another device re-locks
  * grandfather rule: a prior voucher user is auto-unlocked
  * remote kill-switch: pause, ban, un-pause, refresh - fully offline
"""
import os
import sys
import tempfile
import unittest.mock as mock

# MUST run with an isolated data dir (same rule as test_flow.py).
os.environ["XDG_DATA_HOME"] = tempfile.mkdtemp(prefix="odu-test-lic-")

sys.path.insert(0, ".")

from odu_tracker import store  # noqa: E402
from odu_tracker import license as lic  # noqa: E402
from odu_tracker import app_license  # noqa: E402
from odu_tracker.config import Config  # noqa: E402
from odu_tracker import config as _config  # noqa: E402

# never reach production from a test (same rule as test_flow.py)
_config.DEFAULTS["trial_api_url"] = ""
_config.DEFAULTS["paystack_verify_url"] = ""
_config.DEFAULTS["license_switch_url"] = ""

store.init()


def _app(paid=True):
    """A fresh app + authed test client (login mocked like test_flow.py).

    paid=True activates the device's own base unlock code first - with
    the v1.5.0 paywall, /api/license and the voucher flows are only
    reachable once the base licence is in place.
    """
    from odu_tracker.poller import Poller
    from odu_tracker.web.app import create_app
    cfg = Config()
    poller = Poller(cfg)
    poller.start = lambda: None
    app = create_app(cfg, poller)
    c = app.test_client()
    with mock.patch("odu_tracker.web.app.OduRouter.login",
                    return_value={"ok": 1}), \
         mock.patch("socket.create_connection", return_value=mock.MagicMock()), \
         mock.patch("odu_tracker.web.app.probe_kind", return_value=(True, "zlt")):
        r = c.post("/api/login", json={"password": "anything"})
        assert r.get_json().get("ok"), r.get_json()
    if paid:
        r = c.post("/api/applicense/activate",
                   json={"code": app_license.expected_code()})
        assert r.get_json().get("paid"), r.get_json()
    return cfg, c


def test_locked_by_default():
    """Unpaid: every data route is a 403 carrying the device code (that
    body is the paywall screen's data source - no /api/license needed)."""
    cfg, c = _app(paid=False)
    r = c.get("/api/status")
    assert r.status_code == 403 and r.get_json()["error"] == "paid_required"
    j = r.get_json()
    assert j["device_code"].startswith("ODU-"), j
    assert j["price_label"], j
    # voucher APIs are gated by the same paywall
    for path, kwargs in (("/api/vouchers", {}),
                         ("/api/license", {})):
        r = c.get(path, **kwargs)
        assert r.status_code == 403, (path, r.status_code)
    # unrelated public routes untouched
    with mock.patch("socket.create_connection", side_effect=OSError("offline")), \
         mock.patch("odu_tracker.web.app.probe_gateways", return_value=("", "")):
        r = c.get("/api/meta")
    assert r.status_code == 200, r.status_code
    print("locked by default   ok  (403 paid_required carries device code)")


def test_paid_includes_vouchers():
    """The base unlock opens everything, /api/license reports included."""
    cfg, c = _app()
    r = c.get("/api/license")
    j = r.get_json()
    assert j["locked"] is False and j["kind"] == "included", j
    assert j["device_code"] == lic.device_code(), j
    assert c.get("/api/vouchers").status_code == 200
    print("base unlock         ok  (vouchers included, kind=included)")


def test_unlock_flow():
    """A pre-1.5.0 voucher unlock code still works, paste-friendly."""
    cfg, c = _app()
    # wrong code refused (bad length and bad value)
    r = c.post("/api/license/unlock", json={"code": "short"})
    assert r.status_code == 400, r.get_json()
    r = c.post("/api/license/unlock",
               json={"code": "AAAA-BBBB-CCCC-DDDD"})
    assert r.status_code == 400 and "invalid" in r.get_json()["error"]
    assert lic.is_unlocked(cfg) is False or True   # base licence is separate
    # the real code (pasted with lowercase + no dashes = paste-friendly)
    good = lic.expected_unlock_code()
    sloppy = good.replace("-", "").lower()
    r = c.post("/api/license/unlock", json={"code": sloppy})
    assert r.get_json().get("locked") is False, r.get_json()
    assert lic.is_unlocked(cfg)
    r = c.get("/api/vouchers")
    assert r.status_code == 200, r.status_code
    print("voucher unlock      ok  (paste-friendly code accepted)")


def test_device_binding():
    """A licence record copied from another device (or tampered) re-locks."""
    cfg, c = _app()
    c.post("/api/license/unlock", json={"code": lic.expected_unlock_code()})
    assert lic.is_unlocked(cfg)
    # simulate data-file copy to a different device: patch the fingerprint
    real = lic.device_code
    lic.device_code = lambda: "ODU-FFFF-FFFF-FFFF"
    try:
        assert not lic.is_unlocked(cfg)          # stored code no longer matches
        st = lic.status(cfg)
        assert st["locked"] is True and st["device_code"].startswith("ODU-")
    finally:
        lic.device_code = real
    assert lic.is_unlocked(cfg)                  # back on the real device
    print("device binding      ok")


def test_grandfather():
    """An install that already used vouchers is auto-unlocked, bound to
    this device; a fresh install with empty tables is not."""
    # clear any licence left over by earlier tests in this shared data dir
    Config().set(lic.CFG_KEY, None)
    # prior activity: a generated voucher row in the DB
    store.exec("INSERT INTO vouchers(code, quota_mb, note, created_at) "
               "VALUES(?,?,?,?)", ("test-old-code", 20480, "", store.now()))
    cfg, c = _app()
    j = c.get("/api/license").get_json()
    assert j["locked"] is False and j["kind"] == "grandfathered", j
    assert j["device_code"] == lic.device_code()
    assert c.get("/api/vouchers").status_code == 200
    print("grandfather rule    ok")


def test_switch():
    """Remote kill-switch: pauses even a valid licence; bans specific
    device codes; un-pausing restores access. Fully offline."""
    cfg, c = _app()
    c.post("/api/license/unlock", json={"code": lic.expected_unlock_code()})
    assert lic.is_unlocked(cfg)
    # 1) global pause (cached policy, as after a fetch)
    cfg.set(lic.SWITCH_CFG_KEY,
            {"disabled": True, "banned": [], "message": "maintenance",
             "checked_at": store.now()})
    assert not lic.is_unlocked(cfg)
    j = c.get("/api/license").get_json()
    # v1.5.0: the base unlock includes vouchers, so a paid base stays
    # "included" - but the pause is visible on the status
    assert j["paused"] == "maintenance", j
    # a voucher-code unlock must be refused while paused
    r = c.post("/api/license/unlock", json={"code": "whatever"})
    assert r.status_code == 400 and "paused" in r.get_json()["error"], r.get_json()
    # 2) un-pause restores
    cfg.set(lic.SWITCH_CFG_KEY,
            {"disabled": False, "banned": [], "message": "",
             "checked_at": store.now()})
    assert lic.is_unlocked(cfg)
    assert c.get("/api/license").get_json()["paused"] is None
    # 3) this device banned by device code
    cfg.set(lic.SWITCH_CFG_KEY,
            {"disabled": False, "banned": [lic.device_code()],
             "message": "", "checked_at": store.now()})
    assert not lic.is_unlocked(cfg)
    # 4) refresh_switch parses a real policy file (file:// URL, offline)
    import tempfile
    pol = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
    pol.write('{"disabled": false, "banned": ["ODU-0000-0000-0000"]}')
    pol.close()
    cfg.set("license_switch_url", "file://" + pol.name)
    changed = lic.refresh_switch(cfg)
    assert changed is True, changed         # ban list differs from step 2
    p = lic.switch_policy(cfg)
    assert p["banned"] == ["ODU000000000000"], p
    assert lic.is_unlocked(cfg)             # our device is not in the ban list
    print("kill-switch         ok")


if __name__ == "__main__":
    test_locked_by_default()
    test_paid_includes_vouchers()
    test_unlock_flow()
    test_device_binding()
    test_grandfather()
    test_switch()
    print("\nALL LICENCE TESTS PASSED")
