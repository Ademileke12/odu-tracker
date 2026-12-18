"""SQLite persistence: devices, presence samples, usage samples, events, sites."""
import datetime
import json
import sqlite3
import threading
import time
from pathlib import Path

from .config import db_path

_lock = threading.RLock()
_conn: sqlite3.Connection = None


SCHEMA = """
CREATE TABLE IF NOT EXISTS devices(
    mac TEXT PRIMARY KEY,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    first_ip TEXT, last_ip TEXT,
    first_iface TEXT, last_iface TEXT,
    last_hostname TEXT,
    vendor TEXT,
    trusted INTEGER DEFAULT 0,
    blocked INTEGER DEFAULT 0,
    blocked_at INTEGER,
    softcut INTEGER DEFAULT 0,
    softcut_at INTEGER,
    riskscore REAL DEFAULT 0,
    risklevel TEXT DEFAULT 'unknown',
    riskreasons TEXT DEFAULT '[]',
    raw TEXT
);
CREATE TABLE IF NOT EXISTS snapshots(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    mac TEXT, ip TEXT, iface TEXT
);
CREATE INDEX IF NOT EXISTS idx_snap_ts ON snapshots(ts);
CREATE INDEX IF NOT EXISTS idx_snap_mac ON snapshots(mac);

CREATE TABLE IF NOT EXISTS usage_samples(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    used REAL, unit TEXT,
    total REAL, raw TEXT
);
CREATE INDEX IF NOT EXISTS idx_usage_ts ON usage_samples(ts);

CREATE TABLE IF NOT EXISTS events(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    mac TEXT, ip TEXT,
    kind TEXT NOT NULL,
    level TEXT DEFAULT 'info',
    detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_ev_ts ON events(ts);

CREATE TABLE IF NOT EXISTS sites(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    client_ip TEXT, mac TEXT, domain TEXT
);
CREATE INDEX IF NOT EXISTS idx_sites_ts ON sites(ts);
CREATE INDEX IF NOT EXISTS idx_sites_domain ON sites(domain);

CREATE TABLE IF NOT EXISTS alerts(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    level TEXT, title TEXT, detail TEXT,
    read INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS settings_data(key TEXT PRIMARY KEY, value TEXT);

CREATE TABLE IF NOT EXISTS raw_cache(name TEXT PRIMARY KEY, ts INTEGER, body TEXT);

CREATE TABLE IF NOT EXISTS speed_tests(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    down_mbps REAL, up_mbps REAL, ping_ms REAL,
    bytes_used INTEGER
);
CREATE INDEX IF NOT EXISTS idx_speed_ts ON speed_tests(ts);

CREATE TABLE IF NOT EXISTS signal_samples(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    rsrp REAL, rsrq REAL, sinr REAL,
    level INTEGER, net_type TEXT
);
CREATE INDEX IF NOT EXISTS idx_sig_ts ON signal_samples(ts);

CREATE TABLE IF NOT EXISTS outages(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at INTEGER NOT NULL,
    ended_at INTEGER,
    reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_out_ts ON outages(started_at);
"""


def init():
    global _conn
    if _conn is None:
        _conn = sqlite3.connect(str(db_path()), check_same_thread=False)
        _conn.row_factory = sqlite3.Row
        with _lock:
            _conn.executescript(SCHEMA)
            _conn.commit()
            for col_sql in (
                "ALTER TABLE devices ADD COLUMN softcut INTEGER DEFAULT 0",
                "ALTER TABLE devices ADD COLUMN softcut_at INTEGER",
                "ALTER TABLE devices ADD COLUMN softcut_until INTEGER",
                "ALTER TABLE devices ADD COLUMN schedule TEXT",
                "ALTER TABLE devices ADD COLUMN nickname TEXT",
                "ALTER TABLE devices ADD COLUMN category TEXT DEFAULT ''",
            ):
                try:
                    _conn.execute(col_sql)
                    _conn.commit()
                except sqlite3.OperationalError:
                    pass  # column already exists
    return _conn


def q(sql, args=(), fetch="all"):
    init()
    with _lock:
        cur = _conn.execute(sql, args)
        if fetch == "all":
            return [dict(r) for r in cur.fetchall()]
        if fetch == "one":
            return dict(cur.fetchone() or {})
        return cur.lastrowid


def exec(sql, args=()):
    init()
    with _lock:
        cur = _conn.execute(sql, args)
        _conn.commit()
        return cur.lastrowid, cur.rowcount


def many_exec(statements):
    """Run a list of (sql, args) inside one transaction."""
    init()
    with _lock:
        for sql, args in statements:
            _conn.execute(sql, args)
        _conn.commit()


# ---------------------------------------------------------------- helpers
def now() -> int:
    return int(time.time())


def day_start(ts=None) -> int:
    d = datetime.datetime.fromtimestamp(ts or now())
    d = d.replace(hour=0, minute=0, second=0, microsecond=0)
    return int(d.timestamp())


# ---------------------------------------------------------------- devices
def upsert_device(rec: dict):
    """rec: {mac, ip, iface, hostname, vendor, ts, raw}"""
    mac = rec["mac"]
    existing = q("SELECT * FROM devices WHERE mac=?", (mac,), fetch="one")
    ts = rec.get("ts") or now()
    if not existing:
        exec(
            """INSERT INTO devices(mac, first_seen, last_seen, first_ip, last_ip,
                                  first_iface, last_iface, last_hostname, vendor, raw)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (mac, ts, ts, rec.get("ip"), rec.get("ip"), rec.get("iface"), rec.get("iface"),
             rec.get("hostname"), rec.get("vendor") or "", json.dumps(rec.get("raw") or {})),
        )
        # new-device event
        exec("INSERT INTO events(ts, mac, ip, kind, level, detail) VALUES(?,?,?,?,?,?)",
             (ts, mac, rec.get("ip"), "new_device", "warning",
              f"First seen: {rec.get('hostname') or '(no hostname)'} @ {rec.get('ip')}"))
        return True  # freshly created
    # seen again: update last_* fields
    exec(
        """UPDATE devices SET last_seen=?, last_ip=COALESCE(?,last_ip),
            last_iface=COALESCE(?,last_iface),
            last_hostname=COALESCE(?,last_hostname),
            raw=? WHERE mac=?""",
        (ts, rec.get("ip"), rec.get("iface"), rec.get("hostname"),
         json.dumps(rec.get("raw") or {}), mac),
    )
    ip_changed = existing["last_ip"] != rec.get("ip")
    if ip_changed and rec.get("ip"):
        exec("INSERT INTO events(ts, mac, ip, kind, level, detail) VALUES(?,?,?,?,?,?)",
             (ts, mac, rec.get("ip"), "ip_change", "info",
              f"IP changed {existing['last_ip']} -> {rec.get('ip')}"))
    return False


def mark_offline(mac):
    exec("INSERT INTO events(ts, mac, ip, kind, level, detail) VALUES(?,?,?,?,?,?)",
         (now(), mac, None, "leave", "info", "Device no longer present"))


def set_trust(mac, trusted: bool):
    exec("UPDATE devices SET trusted=? WHERE mac=?", (1 if trusted else 0, mac))


def set_blocked(mac, blocked: bool):
    exec("UPDATE devices SET blocked=?, blocked_at=? WHERE mac=?",
         (1 if blocked else 0, now() if blocked else None, mac))


def set_softcut(mac, softcut: bool, until_ts=None):
    exec("UPDATE devices SET softcut=?, softcut_at=?, softcut_until=? WHERE mac=?",
         (1 if softcut else 0, now() if softcut else None,
          int(until_ts) if (softcut and until_ts) else None, mac))


def set_device_profile(mac, nickname=None, category=None):
    nick = (nickname or "").strip()[:48]
    cat = (category or "").strip().lower()[:20]
    exec("UPDATE devices SET nickname=?, category=? WHERE UPPER(mac)=?",
         (nick or None, cat, str(mac).upper()))


def set_device_schedule(mac, schedule: dict):
    """Save a recurring soft-cut schedule: {enabled, start: 'HH:MM', end: 'HH:MM'}."""
    val = json.dumps(schedule) if schedule else None
    exec("UPDATE devices SET schedule=? WHERE UPPER(mac)=?", (val, str(mac).upper()))


def parse_schedule(raw) -> dict:
    if not raw:
        return {"enabled": False, "start": "22:00", "end": "06:00"}
    if isinstance(raw, dict):
        d = raw
    else:
        try:
            d = json.loads(raw)
        except Exception:
            d = {}
    return {
        "enabled": bool(d.get("enabled")),
        "start": str(d.get("start") or "22:00")[:5],
        "end": str(d.get("end") or "06:00")[:5],
    }


def is_schedule_active(sched, ts=None) -> bool:
    """True when a recurring HH:MM-HH:MM schedule covers the current local time."""
    s = parse_schedule(sched)
    if not s["enabled"]:
        return False
    try:
        sh, sm = [int(x) for x in s["start"].split(":")]
        eh, em = [int(x) for x in s["end"].split(":")]
    except Exception:
        return False
    dt = datetime.datetime.fromtimestamp(ts or now())
    cur = dt.hour * 60 + dt.minute
    start_m = sh * 60 + sm
    end_m = eh * 60 + em
    if start_m == end_m:
        return False
    if start_m < end_m:
        return start_m <= cur < end_m
    # overnight range (e.g. 22:00 -> 06:00)
    return cur >= start_m or cur < end_m


def hidden_macs() -> set:
    """Return set of MACs manually hidden/removed by the user."""
    raw = setting_get("hidden_devices") or []
    return {str(m).upper() for m in raw if m}


def hide_device(mac: str, extra_macs=None):
    """Remove a device (and any collapsed duplicate MACs) from display and DB."""
    macs = [str(mac).upper()]
    if extra_macs:
        for m in extra_macs:
            if m:
                macs.append(str(m).upper())
    macs = list(dict.fromkeys(macs))
    hidden = hidden_macs()
    for m in macs:
        hidden.add(m)
        exec("DELETE FROM devices WHERE UPPER(mac)=?", (m,))
        exec("DELETE FROM snapshots WHERE UPPER(mac)=?", (m,))
    setting_set("hidden_devices", sorted(hidden))
    return macs


def clear_hidden_devices() -> int:
    """Restore all manually removed devices so they can show again."""
    prev = hidden_macs()
    setting_set("hidden_devices", [])
    return len(prev)


def hide_all_devices() -> int:
    """Remove all currently known devices from display and DB (restorable)."""
    rows = q("SELECT DISTINCT UPPER(mac) AS mac FROM devices")
    macs = [r["mac"] for r in rows if r.get("mac")]
    hidden = hidden_macs()
    for m in macs:
        hidden.add(m)
    exec("DELETE FROM devices")
    exec("DELETE FROM snapshots")
    setting_set("hidden_devices", sorted(hidden))
    return len(macs)


def softcut_macs():
    """Return set of MACs currently under manual/timed/scheduled soft cut."""
    ts = now()
    # Auto-lift expired timed pauses
    exec("UPDATE devices SET softcut=0, softcut_until=NULL "
         "WHERE softcut=1 AND softcut_until IS NOT NULL AND softcut_until<=?", (ts,))
    rows = q("SELECT mac, softcut, schedule FROM devices WHERE softcut=1 OR schedule IS NOT NULL")
    out = set()
    for r in rows:
        if r.get("softcut") or is_schedule_active(r.get("schedule"), ts):
            out.add(r["mac"])
    return out


def online_macs(window=180):
    ts = now() - window
    rows = q("SELECT DISTINCT mac FROM snapshots WHERE ts>=?", (ts,))
    return {r["mac"] for r in rows}


# ---------------------------------------------------------------- alerts
def add_alert(level, title, detail=""):
    exec("INSERT INTO alerts(ts, level, title, detail) VALUES(?,?,?,?)",
         (now(), level, title, detail))


# ---------------------------------------------------------------- usage
def add_usage_sample(ts, used, unit, total):
    exec("INSERT INTO usage_samples(ts, used, unit, total) VALUES(?,?,?,?)",
         (ts, used, unit, total))


def usage_series(hours=24):
    since = now() - hours * 3600
    return q("SELECT ts, used, unit FROM usage_samples WHERE ts>=? ORDER BY ts", (since,))


def current_usage():
    r = q("SELECT ts, used, unit, total FROM usage_samples ORDER BY ts DESC LIMIT 1", fetch="one")
    return r


# ---------------------------------------------------------------- sites (dns)
def add_site(ts, client_ip, mac, domain):
    exec("INSERT INTO sites(ts, client_ip, mac, domain) VALUES(?,?,?,?)",
         (ts, client_ip, mac, domain))


def site_summary(hours=24, limit=200):
    since = now() - hours * 3600
    return q(
        """SELECT domain, COUNT(*) hits, COUNT(DISTINCT client_ip) clients,
                  MIN(ts) first_seen, MAX(ts) last_seen
           FROM sites WHERE ts>=? GROUP BY domain ORDER BY hits DESC LIMIT ?""",
        (since, limit))


def site_client_summary(hours=24, limit=100):
    since = now() - hours * 3600
    return q(
        """SELECT client_ip, COUNT(*) hits, COUNT(DISTINCT domain) domains
           FROM sites WHERE ts>=? GROUP BY client_ip ORDER BY hits DESC LIMIT ?""",
        (since, limit))


# ---------------------------------------------------------------- events
def recent_events(limit=100, kind=None):
    if kind:
        return q("SELECT * FROM events WHERE kind=? ORDER BY ts DESC LIMIT ?", (kind, limit))
    return q("SELECT * FROM events ORDER BY ts DESC LIMIT ?", (limit,))


def recent_alerts(limit=100):
    return q("SELECT * FROM alerts ORDER BY ts DESC LIMIT ?", (limit,))


# ---------------------------------------------------------------- speed tests
def add_speed_test(res: dict):
    exec("INSERT INTO speed_tests(ts, down_mbps, up_mbps, ping_ms, bytes_used) VALUES(?,?,?,?,?)",
         (res.get("ts") or now(), res.get("down_mbps"), res.get("up_mbps"),
          res.get("ping_ms"), res.get("bytes_used")))


def speed_history(limit=30):
    rows = q("SELECT ts, down_mbps, up_mbps, ping_ms, bytes_used FROM speed_tests "
             "ORDER BY ts DESC LIMIT ?", (limit,))
    vals = [r["down_mbps"] for r in rows if r["down_mbps"]]
    ups = [r["up_mbps"] for r in rows if r["up_mbps"]]
    return {
        "history": rows,
        "avg_down": round(sum(vals) / len(vals), 2) if vals else None,
        "avg_up": round(sum(ups) / len(ups), 2) if ups else None,
        "count": len(rows),
    }


# ---------------------------------------------------------------- settings
def setting_get(key, default=None):
    r = q("SELECT value FROM settings_data WHERE key=?", (key,), fetch="one")
    if not r:
        return default
    try:
        return json.loads(r["value"])
    except json.JSONDecodeError:
        return default


def setting_set(key, value):
    exec("INSERT INTO settings_data(key, value) VALUES(?, ?) "
         "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
         (key, json.dumps(value)))


# ---------------------------------------------------------------- raw cache
def cache_raw(name, body):
    exec("INSERT INTO raw_cache(name, ts, body) VALUES(?,?,?) "
         "ON CONFLICT(name) DO UPDATE SET ts=excluded.ts, body=excluded.body",
         (name, now(), json.dumps(body)))


# ------------------------------------------------------- signal & outages
def add_signal_sample(ts, rsrp=None, rsrq=None, sinr=None, level=None, net_type=""):
    exec("INSERT INTO signal_samples(ts, rsrp, rsrq, sinr, level, net_type) VALUES(?,?,?,?,?,?)",
         (int(ts or now()), rsrp, rsrq, sinr, level, str(net_type or "")[:32]))
    # Keep last 7 days so DB stays lean
    cutoff = now() - 7 * 86400
    exec("DELETE FROM signal_samples WHERE ts<?", (cutoff,))


def signal_history(hours=24):
    since = now() - max(1, int(hours)) * 3600
    return q("SELECT ts, rsrp, rsrq, sinr, level, net_type FROM signal_samples "
             "WHERE ts>=? ORDER BY ts", (since,))


def record_outage_state(is_online: bool, reason: str = ""):
    """Open or close an outage record on WAN / router state transitions."""
    ts = now()
    open_row = q("SELECT id, started_at FROM outages WHERE ended_at IS NULL "
                 "ORDER BY started_at DESC LIMIT 1", fetch="one")
    if not is_online:
        if not open_row:
            exec("INSERT INTO outages(started_at, ended_at, reason) VALUES(?,NULL,?)",
                 (ts, str(reason or "Connection lost")[:160]))
            add_alert("danger", "Connection outage detected", reason or "Router or WAN link went offline")
    else:
        if open_row:
            dur_s = max(1, ts - int(open_row["started_at"]))
            exec("UPDATE outages SET ended_at=? WHERE id=?", (ts, open_row["id"]))
            mins = round(dur_s / 60.0, 1)
            add_alert("success", "Connection restored",
                      f"Back online after {mins} min" if dur_s >= 60 else f"Back online after {dur_s}s")


def recent_outages(limit=30):
    rows = q("SELECT id, started_at, ended_at, reason FROM outages ORDER BY started_at DESC LIMIT ?", (limit,))
    ts = now()
    for r in rows:
        end = r["ended_at"] or ts
        r["duration_s"] = max(0, int(end) - int(r["started_at"]))
        r["ongoing"] = r["ended_at"] is None
    return rows


def uptime_pct(hours=24) -> float:
    ts = now()
    win = max(1, int(hours)) * 3600
    since = ts - win
    rows = q("SELECT started_at, ended_at FROM outages WHERE ended_at IS NULL OR ended_at>=?", (since,))
    down = 0
    for r in rows:
        s = max(since, int(r["started_at"]))
        e = min(ts, int(r["ended_at"] or ts))
        if e > s:
            down += (e - s)
    return round(max(0.0, min(100.0, 100.0 * (1.0 - down / win))), 2)


# ----------------------------------------------- data budget & burn-rate
DEFAULT_BUDGET = {
    "plan_gb": 0,           # 0 = auto from router plan or disabled
    "reset_day": 1,         # 1..28
    "daily_spike_gb": 0,    # 0 = disabled
    "thresholds": [50, 75, 90],
    "fired": {"period": "", "pcts": [], "spike_day": ""},
}


def budget_config() -> dict:
    raw = setting_get("data_budget") or {}
    out = dict(DEFAULT_BUDGET)
    out.update({k: raw[k] for k in DEFAULT_BUDGET if k in raw})
    out["plan_gb"] = max(0.0, float(out.get("plan_gb") or 0))
    out["reset_day"] = max(1, min(28, int(out.get("reset_day") or 1)))
    out["daily_spike_gb"] = max(0.0, float(out.get("daily_spike_gb") or 0))
    out["thresholds"] = sorted({int(x) for x in (out.get("thresholds") or []) if 1 <= int(x) <= 100})
    if not isinstance(out.get("fired"), dict):
        out["fired"] = {"period": "", "pcts": [], "spike_day": ""}
    return out


def set_budget_config(patch: dict) -> dict:
    cur = budget_config()
    if "plan_gb" in patch:
        cur["plan_gb"] = max(0.0, float(patch["plan_gb"] or 0))
    if "reset_day" in patch:
        cur["reset_day"] = max(1, min(28, int(patch["reset_day"] or 1)))
    if "daily_spike_gb" in patch:
        cur["daily_spike_gb"] = max(0.0, float(patch["daily_spike_gb"] or 0))
    if "thresholds" in patch and isinstance(patch["thresholds"], list):
        cur["thresholds"] = sorted({int(x) for x in patch["thresholds"] if 1 <= int(x) <= 100})
    if "fired" in patch and isinstance(patch["fired"], dict):
        cur["fired"] = patch["fired"]
    setting_set("data_budget", cur)
    return cur


def compute_budget_forecast(used_gb=None, day_used_gb=None, router_plan_gb=None) -> dict:
    """Compute live burn-rate, days remaining at current pace, and cycle projection."""
    import calendar
    cfg = budget_config()
    plan = cfg["plan_gb"] if cfg["plan_gb"] > 0 else (float(router_plan_gb) if router_plan_gb else 0.0)
    used = float(used_gb) if used_gb is not None else 0.0
    today = datetime.date.today()
    rday = cfg["reset_day"]
    days_in_month = calendar.monthrange(today.year, today.month)[1]
    if today.day >= rday:
        cycle_start = datetime.date(today.year, today.month, min(rday, days_in_month))
        ny, nm = (today.year + 1, 1) if today.month == 12 else (today.year, today.month + 1)
        next_dim = calendar.monthrange(ny, nm)[1]
        cycle_end = datetime.date(ny, nm, min(rday, next_dim))
    else:
        py, pm = (today.year - 1, 12) if today.month == 1 else (today.year, today.month - 1)
        prev_dim = calendar.monthrange(py, pm)[1]
        cycle_start = datetime.date(py, pm, min(rday, prev_dim))
        cycle_end = datetime.date(today.year, today.month, min(rday, days_in_month))

    days_in_cycle = max(1, (cycle_end - cycle_start).days)
    days_elapsed = max(1, (today - cycle_start).days + 1)
    days_left_cycle = max(0, (cycle_end - today).days)
    daily_avg = round(used / days_elapsed, 2) if used > 0 else 0.0
    projected = round(daily_avg * days_in_cycle, 1) if daily_avg > 0 else 0.0
    remaining = round(max(0.0, plan - used), 2) if plan > 0 else None
    pct = round(min(100.0, 100.0 * used / plan), 1) if plan > 0 else None
    days_left_pace = round(remaining / daily_avg, 1) if (remaining is not None and daily_avg > 0) else None
    on_track = (projected <= plan) if plan > 0 else True
    return {
        "plan_gb": round(plan, 1),
        "custom_plan_gb": cfg["plan_gb"],
        "reset_day": rday,
        "daily_spike_gb": cfg["daily_spike_gb"],
        "thresholds": cfg["thresholds"],
        "used_gb": round(used, 2),
        "day_used_gb": round(float(day_used_gb or 0), 2),
        "remaining_gb": remaining,
        "pct_used": pct,
        "daily_avg_gb": daily_avg,
        "projected_gb": projected,
        "days_elapsed": days_elapsed,
        "days_in_cycle": days_in_cycle,
        "days_left_cycle": days_left_cycle,
        "days_left_pace": days_left_pace,
        "on_track": on_track,
        "period_key": cycle_start.isoformat(),
    }
