"""Scan history in SQLite (stdlib only). Devices are keyed by MAC address; each scan records which devices answered,
so the UI can show first/last seen, a presence strip, and flag devices that just joined."""
import json
import os
import sqlite3
import threading
import time
from contextlib import contextmanager

DB_PATH = os.environ.get("SCANNER_DB", os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "scanner.db"))
PRESENCE_SCANS = 20  # how many recent scans the presence strip covers

_SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    mac TEXT PRIMARY KEY,
    name TEXT,                       -- user-given name
    trusted INTEGER NOT NULL DEFAULT 0,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    last_ip TEXT,
    last_info TEXT                   -- JSON of the last identified device (offline devices are shown from this)
);
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    range TEXT,
    online_count INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS presence (
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    mac TEXT NOT NULL,
    PRIMARY KEY (scan_id, mac)
);
CREATE INDEX IF NOT EXISTS presence_mac ON presence(mac);
"""


class Store:
    def __init__(self, path=None):
        self.path = path or DB_PATH
        if self.path != ":memory:":
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.executescript(_SCHEMA)

    @contextmanager
    def _tx(self):
        with self._lock, self._conn:
            yield self._conn

    # ---- reading ---------------------------------------------------------------------------------------------
    def known(self):
        """{mac: record} for every device ever seen, with presence over the last scans."""
        with self._lock:
            scans = [r["id"] for r in self._conn.execute("SELECT id FROM scans ORDER BY id DESC LIMIT ?", (PRESENCE_SCANS,))]
            seen = {}
            if scans:
                marks = ",".join("?" * len(scans))
                for r in self._conn.execute(f"SELECT mac, scan_id FROM presence WHERE scan_id IN ({marks})", scans):
                    seen.setdefault(r["mac"], set()).add(r["scan_id"])
            out = {}
            for r in self._conn.execute("SELECT * FROM devices"):
                out[r["mac"]] = {
                    "mac": r["mac"], "name": r["name"], "trusted": bool(r["trusted"]),
                    "first_seen": r["first_seen"], "last_seen": r["last_seen"], "last_ip": r["last_ip"],
                    "last_info": json.loads(r["last_info"]) if r["last_info"] else None,
                    # oldest -> newest, 1 = answered that scan
                    "presence": [1 if s in seen.get(r["mac"], ()) else 0 for s in reversed(scans)],
                }
            return out

    def scan_count(self):
        with self._lock:
            return self._conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]

    # ---- writing ---------------------------------------------------------------------------------------------
    def record_scan(self, ip_range, devices, now=None):
        """Store one finished scan. Returns the set of MACs that were new to the database."""
        now = now or time.time()
        new = set()
        with self._tx() as c:
            existing = {r["mac"] for r in c.execute("SELECT mac FROM devices")}
            scan_id = c.execute("INSERT INTO scans(ts, range, online_count) VALUES (?,?,?)", (now, ip_range, len(devices))).lastrowid
            for d in devices:
                mac = d["mac"]
                info = json.dumps({k: v for k, v in d.items() if k not in ("name", "trusted", "is_new", "first_seen", "last_seen", "presence", "status")})
                if mac in existing:
                    c.execute("UPDATE devices SET last_seen=?, last_ip=?, last_info=? WHERE mac=?", (now, d["ip"], info, mac))
                else:
                    new.add(mac)
                    c.execute("INSERT INTO devices(mac, first_seen, last_seen, last_ip, last_info) VALUES (?,?,?,?,?)", (mac, now, now, d["ip"], info))
                c.execute("INSERT OR IGNORE INTO presence(scan_id, mac) VALUES (?,?)", (scan_id, mac))
            # keep the history bounded: drop scans beyond the last 500
            c.execute("DELETE FROM scans WHERE id <= (SELECT MAX(id) FROM scans) - 500")
        return new

    def update_device(self, mac, name=None, trusted=None, set_name=False):
        """Rename and/or (un)trust a device. Creates the row if the MAC has not been stored yet."""
        with self._tx() as c:
            row = c.execute("SELECT mac FROM devices WHERE mac=?", (mac,)).fetchone()
            if not row:
                return False
            if set_name:
                c.execute("UPDATE devices SET name=? WHERE mac=?", (name or None, mac))
            if trusted is not None:
                c.execute("UPDATE devices SET trusted=? WHERE mac=?", (1 if trusted else 0, mac))
        return True

    def forget(self, mac):
        with self._tx() as c:
            c.execute("DELETE FROM presence WHERE mac=?", (mac,))
            return c.execute("DELETE FROM devices WHERE mac=?", (mac,)).rowcount > 0
