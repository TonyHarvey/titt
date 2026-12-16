"""The hub's own state in one SQLite database (hub 2.57.0): STATE_DIR/hub.db.

Before 2.57.0 the hub kept about 40 JSON files and 3 append-only logs in STATE_DIR. The web page, the alert webhook and
the scheduled jobs (separate processes) read and wrote them with no locking, so two saves at the same moment could lose
one of them, and pages that read alert history parsed the whole log every time.

Now every module keeps calling the same paths (STATE_DIR/notify.json, STATE_DIR/alert_history.jsonl, ...) through this
module, and the data lives in hub.db:
* docs:   one row per former JSON file (name = file name), the JSON text, when it last changed.
* events: one row per line of a former log (actions.log, autoheal_log.jsonl, alert_history.jsonl), indexed by time.
* meta:   which old files have been copied in.

load(path, default) / save(path, data) / update(path, fn, default) replace json.load / write_json / read-modify-write.
update() holds the database's write lock while fn runs, so two processes changing the same settings can't lose
each other's change. append(path, row) / read_log(path, since) replace the logs.

The first time a name is used, the old file (if any) is copied in, in the same transaction. The old file is left where it
was and no longer used (a downgrade to 2.56 would find the settings as they were at the upgrade).

Kept as plain files (not in hub.db):
* anything outside STATE_DIR itself (/etc/alert-assistant/remote.json, STATE_DIR/onboard/*, upgrade/*, reports/...),
* files written by the root jobs: backup-status.json, selfcheck.json (FILE_ONLY).
Root jobs (selfcheck, hub-backup, onboard --root) open hub.db read-only. They never create it or write to it, so its owner
stays the hub's user. Writing a database name as root raises StoreError.

Rollback journal (not WAL), synchronous=FULL: no -wal/-shm files that a root reader could create with the wrong owner,
and a power cut leaves the last committed state. The nightly backup takes a consistent copy with snapshot().
Moving to PostgreSQL later means changing this file only.
"""
import json
import os
import sqlite3
import threading
import time

import safefile

STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/alert-assistant")
DB_NAME = "hub.db"
FILE_ONLY = {"backup-status.json", "selfcheck.json"}
LOGS = {"actions.log", "autoheal_log.jsonl", "alert_history.jsonl"}
BUSY_MS = 30000
_local = threading.local()
_DONE = set()
_SCHEMA_DONE = set()


class StoreError(Exception):
    pass


def _state_dir():
    # read at call time: the tests (and hub_main --run) set STATE_DIR after import
    return os.path.abspath(os.environ.get("STATE_DIR", STATE_DIR))


def db_path():
    return os.path.join(_state_dir(), DB_NAME)


def _root():
    """True for a root job on a hub whose state folder belongs to the hub's user: it only reads hub.db, so the database
    (and its journal) never end up owned by root. Root in a root-owned folder (tests, a bare container) writes normally."""
    if not (hasattr(os, "geteuid") and os.geteuid() == 0):
        return False
    try:
        return os.stat(_state_dir()).st_uid != 0
    except OSError:
        return False


def in_db(path):
    """True when this path's data lives in hub.db."""
    p = os.path.abspath(path)
    return os.path.dirname(p) == _state_dir() and os.path.basename(p) not in FILE_ONLY and os.path.basename(p) != DB_NAME


SCHEMA = """
CREATE TABLE IF NOT EXISTS docs (name TEXT PRIMARY KEY, data TEXT NOT NULL, updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, log TEXT NOT NULL, t REAL NOT NULL, data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS events_log_t ON events (log, t);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS agent_jobs (id TEXT PRIMARY KEY, agent TEXT NOT NULL, created REAL NOT NULL, expires REAL NOT NULL,
  payload TEXT NOT NULL, sig TEXT NOT NULL, state TEXT NOT NULL, picked REAL, done REAL, result TEXT);
CREATE INDEX IF NOT EXISTS agent_jobs_agent ON agent_jobs (agent, state);
"""


def _conn():
    """One connection per thread (and per process, per STATE_DIR). None when the database can't be opened read-only yet."""
    path = db_path()
    key = (os.getpid(), path)
    c = getattr(_local, "c", None)
    if c is not None and getattr(_local, "key", None) == key:
        return c
    if _root():
        if not os.path.exists(path):
            return None
        c = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=BUSY_MS / 1000, isolation_level=None,
                            check_same_thread=False)
    else:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        new = not os.path.exists(path)
        c = sqlite3.connect(path, timeout=BUSY_MS / 1000, isolation_level=None, check_same_thread=False)
        if new:
            try:
                os.chmod(path, 0o600)      # holds secrets (sign-in, tokens), like the 600 files it replaces
            except OSError:
                pass
        c.execute("PRAGMA synchronous=FULL")
        if new or path not in _SCHEMA_DONE:       # once per process: the web page opens one connection per request thread
            c.execute("PRAGMA journal_mode=DELETE")
            c.executescript(SCHEMA)
            _SCHEMA_DONE.add(path)
    c.execute(f"PRAGMA busy_timeout={BUSY_MS}")
    _local.c, _local.key = c, key
    return c


class _Tx:
    """BEGIN IMMEDIATE ... COMMIT (ROLLBACK on error): holds the write lock for the whole read-modify-write."""

    def __init__(self, c):
        self.c = c

    def __enter__(self):
        self.c.execute("BEGIN IMMEDIATE")
        return self.c

    def __exit__(self, et, ev, tb):
        self.c.execute("COMMIT" if et is None else "ROLLBACK")
        return False


def _writable():
    if _root():
        raise StoreError("root jobs only read the hub's database; write this from the hub's own user")
    return _conn()


def _migrate_doc(c, name):
    """Inside a write transaction: copy the old JSON file in, once."""
    if c.execute("SELECT 1 FROM meta WHERE key=?", ("doc:" + name,)).fetchone():
        return
    c.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", ("doc:" + name, str(time.time())))
    if c.execute("SELECT 1 FROM docs WHERE name=?", (name,)).fetchone():
        return
    try:
        with open(os.path.join(_state_dir(), name)) as f:
            text = f.read()
        json.loads(text)
    except (OSError, ValueError):
        return
    c.execute("INSERT INTO docs (name, data, updated) VALUES (?, ?, ?)", (name, text, time.time()))


def _migrate_log(c, name):
    if c.execute("SELECT 1 FROM meta WHERE key=?", ("log:" + name,)).fetchone():
        return
    c.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", ("log:" + name, str(time.time())))
    rows = safefile.read_jsonl(os.path.join(_state_dir(), name))
    c.executemany("INSERT INTO events (log, t, data) VALUES (?, ?, ?)", [(name, _row_t(r, 0), json.dumps(r)) for r in rows])


def _row_t(r, default):
    """A row's time: "t" (epoch), else "time" (ISO text, the audit log), else default."""
    if not isinstance(r, dict):
        return float(default)
    if isinstance(r.get("t"), (int, float)):
        return float(r["t"])
    try:
        from datetime import datetime
        return datetime.fromisoformat(str(r.get("time", ""))).timestamp()
    except ValueError:
        return float(default)


def _ready(name, log=False):
    """Make sure the old file has been copied in (a no-op after the first time in this process)."""
    k = (os.getpid(), db_path(), ("log:" if log else "doc:") + name)
    if k in _DONE:
        return
    c = _conn()
    if c is None:
        return
    if not _root() and not c.execute("SELECT 1 FROM meta WHERE key=?", (k[2],)).fetchone():
        with _Tx(c):
            (_migrate_log if log else _migrate_doc)(c, name)
    _DONE.add(k)     # root: read-only, whatever is there


# ------------------------------------------------------------------ documents (former JSON files)
def read(path):
    """Like json.load(open(path)): raises FileNotFoundError when there's nothing saved and ValueError when it isn't JSON,
    so existing `try: ... except (OSError, ValueError)` code keeps working unchanged."""
    if not in_db(path):
        with open(path) as f:
            return json.load(f)
    name = os.path.basename(path)
    try:
        _ready(name)
        c = _conn()
        row = c.execute("SELECT data FROM docs WHERE name=?", (name,)).fetchone() if c else None
    except sqlite3.Error as e:
        raise OSError(f"hub database: {e}")
    if not row:
        raise FileNotFoundError(path)
    return json.loads(row[0])


def load(path, default=None):
    """The saved data for this path, or default (missing, unreadable or not valid JSON)."""
    if not in_db(path):
        return safefile.read_json(path, default)
    name = os.path.basename(path)
    try:
        _ready(name)
        c = _conn()
        if c is None:
            return default
        row = c.execute("SELECT data FROM docs WHERE name=?", (name,)).fetchone()
        return json.loads(row[0]) if row else default
    except (sqlite3.Error, ValueError):
        return default


def save(path, data, mode=None, **dump_kw):
    """Replace the data for this path. mode only applies to paths kept as files."""
    if not in_db(path):
        return safefile.write_json(path, data, mode=mode, **dump_kw)
    name = os.path.basename(path)
    text = json.dumps(data, default=dump_kw.get("default"), sort_keys=dump_kw.get("sort_keys", False))
    c = _writable()
    _ready(name)
    with _Tx(c):
        c.execute("INSERT OR REPLACE INTO docs (name, data, updated) VALUES (?, ?, ?)", (name, text, time.time()))


def update(path, fn, default=None):
    """Read-modify-write under one lock: new = fn(current or default); fn may change it in place and return None.
    Returns the saved value."""
    import copy
    if not in_db(path):
        cur = safefile.read_json(path, copy.deepcopy(default))
        new = fn(cur)
        new = cur if new is None else new
        safefile.write_json(path, new)
        return new
    name = os.path.basename(path)
    c = _writable()
    _ready(name)
    with _Tx(c):
        row = c.execute("SELECT data FROM docs WHERE name=?", (name,)).fetchone()
        try:
            cur = json.loads(row[0]) if row else copy.deepcopy(default)
        except ValueError:
            cur = copy.deepcopy(default)
        new = fn(cur)
        new = cur if new is None else new
        c.execute("INSERT OR REPLACE INTO docs (name, data, updated) VALUES (?, ?, ?)", (name, json.dumps(new), time.time()))
    return new


def delete(path):
    if not in_db(path):
        try:
            os.remove(path)
        except OSError:
            pass
        return
    name = os.path.basename(path)
    c = _writable()
    _ready(name)
    with _Tx(c):
        c.execute("DELETE FROM docs WHERE name=?", (name,))


def changed(path):
    """When this path's data last changed (epoch seconds), 0 if never. Cheap: for 're-read when it changes' caches."""
    if not in_db(path):
        try:
            return os.stat(path).st_mtime
        except OSError:
            return 0
    try:
        _ready(os.path.basename(path))
        c = _conn()
        row = c.execute("SELECT updated FROM docs WHERE name=?", (os.path.basename(path),)).fetchone() if c else None
        return row[0] if row else 0
    except sqlite3.Error:
        return 0


# ------------------------------------------------------------------ logs (former append-only files)
def append(path, row):
    """Add one row (a dict with "t", epoch seconds) to a log."""
    if not in_db(path):
        with open(path, "a") as f:
            f.write(json.dumps(row, default=str) + "\n")
        return
    name = os.path.basename(path)
    if _root():       # a root job never writes hub.db (it would be fine, but keep one writer user); log it instead
        import logging
        logging.getLogger("store").warning("not logged (root): %s %s", name, json.dumps(row, default=str)[:300])
        return
    c = _writable()
    _ready(name, log=True)
    with _Tx(c):
        c.execute("INSERT INTO events (log, t, data) VALUES (?, ?, ?)", (name, _row_t(row, time.time()), json.dumps(row, default=str)))


def tail(path, n=50):
    """The newest n rows of a log, newest first."""
    if not in_db(path):
        return safefile.read_jsonl(path)[-n:][::-1]
    name = os.path.basename(path)
    try:
        _ready(name, log=True)
        c = _conn()
        if c is None:
            return []
        out = []
        for (d,) in c.execute("SELECT data FROM events WHERE log=? ORDER BY id DESC LIMIT ?", (name, int(n))):
            try:
                out.append(json.loads(d))
            except ValueError:
                pass
        return out
    except sqlite3.Error:
        return []


def read_log(path, since=None, until=None):
    """The log's rows, oldest first; only since <= t < until when given."""
    if not in_db(path):
        rows = safefile.read_jsonl(path)
        return [r for r in rows if isinstance(r, dict) and (since is None or r.get("t", 0) >= since)
                and (until is None or r.get("t", 0) < until)]
    name = os.path.basename(path)
    try:
        _ready(name, log=True)
        c = _conn()
        if c is None:
            return []
        q, args = "SELECT data FROM events WHERE log=?", [name]
        if since is not None:
            q += " AND t>=?"
            args.append(float(since))
        if until is not None:
            q += " AND t<?"
            args.append(float(until))
        out = []
        for (d,) in c.execute(q + " ORDER BY t, id", args):
            try:
                out.append(json.loads(d))
            except ValueError:
                continue
        return out
    except sqlite3.Error:
        return []


def prune_log(path, before):
    """Delete a log's rows older than `before` (epoch seconds). Returns how many went."""
    if not in_db(path):
        return 0
    c = _writable()
    _ready(os.path.basename(path), log=True)
    with _Tx(c):
        return c.execute("DELETE FROM events WHERE log=? AND t<?", (os.path.basename(path), float(before))).rowcount


# ------------------------------------------------------------------ backup / checks
def snapshot(dest):
    """A consistent copy of hub.db at dest (for the nightly backup, which runs as root). False if there's no database."""
    src = db_path()
    if not os.path.exists(src):
        return False
    s = sqlite3.connect(f"file:{src}?mode=ro", uri=True, timeout=BUSY_MS / 1000)
    try:
        d = sqlite3.connect(dest)
        try:
            s.backup(d)
        finally:
            d.close()
    finally:
        s.close()
    os.chmod(dest, 0o600)
    return True


def check():
    """(ok, detail) for the health test."""
    c = _conn()
    if c is None:
        return True, "no database yet"
    r = c.execute("PRAGMA quick_check").fetchone()
    ok = bool(r) and r[0] == "ok"
    n = c.execute("SELECT COUNT(*) FROM docs").fetchone()[0]
    e = c.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    size = os.path.getsize(db_path()) / 1e6
    return ok, (f"{n} settings files and {e} log rows, {size:.1f} MB" if ok else f"integrity check: {r and r[0]}")


# ------------------------------------------------------------------ agent job queue (hub 2.58.0, agent_jobs.py)
def job_add(job_id, agent, payload, sig, expires):
    c = _writable()
    with _Tx(c):
        c.execute("INSERT INTO agent_jobs (id, agent, created, expires, payload, sig, state) VALUES (?, ?, ?, ?, ?, ?, 'queued')",
                  (job_id, agent, time.time(), float(expires), payload, sig))


def job_take(agent):
    """The oldest queued, unexpired job for this agent, marked running in the same transaction (so it's handed out once).
    Returns (id, payload, sig) or None. Expired queued jobs are marked expired."""
    c = _writable()
    now = time.time()
    with _Tx(c):
        c.execute("UPDATE agent_jobs SET state='expired', done=? WHERE agent=? AND state='queued' AND expires<?", (now, agent, now))
        row = c.execute("SELECT id, payload, sig FROM agent_jobs WHERE agent=? AND state='queued' ORDER BY created LIMIT 1",
                        (agent,)).fetchone()
        if row:
            c.execute("UPDATE agent_jobs SET state='running', picked=? WHERE id=?", (now, row[0]))
    return row


def job_finish(job_id, agent, result):
    """Store a running job's result. False if it isn't this agent's running job (unknown, already done, cancelled)."""
    c = _writable()
    with _Tx(c):
        n = c.execute("UPDATE agent_jobs SET state='done', done=?, result=? WHERE id=? AND agent=? AND state='running'",
                      (time.time(), json.dumps(result), job_id, agent)).rowcount
    return n == 1


def job_cancel(job_id):
    """Cancel a job nobody has picked up. True if it was still queued."""
    c = _writable()
    with _Tx(c):
        return c.execute("UPDATE agent_jobs SET state='cancelled', done=? WHERE id=? AND state='queued'",
                         (time.time(), job_id)).rowcount == 1


def job_get(job_id):
    """{state, picked, done, result} or None."""
    c = _conn()
    row = c.execute("SELECT state, picked, done, result FROM agent_jobs WHERE id=?", (job_id,)).fetchone() if c else None
    if not row:
        return None
    return {"state": row[0], "picked": row[1], "done": row[2], "result": json.loads(row[3]) if row[3] else None}


def job_prune(before):
    """Delete finished jobs older than `before` (their scripts can hold settings; results are in the audit log)."""
    c = _writable()
    with _Tx(c):
        return c.execute("DELETE FROM agent_jobs WHERE created<? AND state!='queued' AND state!='running'", (float(before),)).rowcount
