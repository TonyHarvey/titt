"""Replays a hub test snapshot (step3/app/snapshot.py) in the demo hub: SNAPSHOT=file.json.gz python3 rig.py

Every Prometheus, Alertmanager and Loki answer comes from the file, with times moved forward so the data looks
as fresh as when it was recorded. A query the file doesn't have answers empty (and is logged to /tmp/titt-replay-miss.log)."""
import gzip, json, os, re, sys, time
from datetime import datetime, timezone, timedelta
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "step3", "app"))
import snapshot as S

SNAP = {}
SHIFT = 0.0
MISS = open(os.path.join("/tmp", "titt-replay-miss.log"), "a")
_by_query = {}


def load(path):
    global SNAP, SHIFT
    op = gzip.open if path.endswith(".gz") else open
    with op(path, "rt", encoding="utf-8") as f:
        SNAP = json.load(f)
    SHIFT = time.time() - SNAP["recorded_at"]
    for k in SNAP["prom"]:
        q = k[2:].rsplit(" @-", 1)[0] if k.startswith("Q ") else k[2:].rsplit(" [", 1)[0]
        _by_query.setdefault(k[0] + q, k)
    return SNAP


def customers():
    return sorted({r["metric"].get("customer") for res in SNAP["prom"].values() if isinstance(res, list)
                   for r in res if isinstance(r, dict) and isinstance(r.get("metric"), dict) and r["metric"].get("customer")})


def _ts(v):
    """Values that look like a unix time from around the recording move forward with it."""
    rec = SNAP["recorded_at"]
    return v + SHIFT if rec - 5 * 365 * 86400 < v < rec + 86400 else v


def _lookup(kind, key, query):
    res = SNAP["prom"].get(key)
    if res is None:
        k2 = _by_query.get(kind + query)
        res = SNAP["prom"].get(k2) if k2 else None
    if res is None:
        MISS.write(key.replace("\n", " ") + "\n"); MISS.flush()
    return res or []


def prom(query, at=None):
    out = []
    for s in _lookup("Q", S.key_instant(query, at), query):
        try:
            out.append((s["metric"], _ts(float(s["value"][1]))))
        except (KeyError, ValueError, TypeError):
            pass
    return out


def prom_range(query, start, end, step):
    out = []
    for s in _lookup("R", S.key_range(query, start, end, step), query):
        try:
            out.append((s["metric"], [(float(t) + SHIFT, _ts(float(v))) for t, v in s["values"]]))
        except (KeyError, ValueError, TypeError):
            pass
    return out


ISO = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d")


def _shift_iso(o):
    if isinstance(o, dict):
        return {k: (_move(v) if k in ("startsAt", "endsAt", "updatedAt") and isinstance(v, str) else _shift_iso(v)) for k, v in o.items()}
    if isinstance(o, list):
        return [_shift_iso(v) for v in o]
    return o


def _move(v):
    if not ISO.match(v) or v.startswith("0001"):
        return v
    try:
        d = datetime.fromisoformat(v.replace("Z", "+00:00")[:26] + ("+00:00" if v.endswith("Z") else v[-6:] if v[-6] in "+-" else ""))
    except ValueError:
        return v
    return (d + timedelta(seconds=SHIFT)).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class R:
    def __init__(s, d): s._d, s.status_code, s.text = d, 200, json.dumps(d)
    def json(s): return s._d
    def raise_for_status(s): pass


def fake_get(url, *a, params=None, **kw):
    for pre, tag in ((os.environ.get("AM_URL", "http://am.test"), "am:"), (os.environ.get("LOKI_URL", "http://127.0.0.1:3100"), "loki:")):
        if isinstance(url, str) and url.startswith(pre):
            k = S.key_http(tag + url[len(pre):], params)
            if k in SNAP["http"]:
                return R(_shift_iso(SNAP["http"][k]))
            if tag == "am:" and "/api/v2/silences" in url:
                return R([])
            MISS.write(k + "\n"); MISS.flush()
            raise ConnectionError("not in the snapshot: " + k)
    raise ConnectionError("offline replay: " + str(url))
