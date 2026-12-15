"""Sophos Central link (read-only API). Hub 2.15.0.

Per customer, saved on Customer > Security > Sophos Central (STATE_DIR/sophos.json, 600): client ID + secret from
Sophos Central > Global Settings > API Credentials Management (role "Service Principal Read-Only").
sophos-poll.timer (every 15 min) caches every endpoint's health and the open alerts in sophos-results.json;
new high/medium alerts and machines whose health turns bad are emailed once (high ones pushed to the phone).

python sophos.py [--customer bwl] [--print]
"""
import argparse
import logging
import time

import requests

import cloudwatch as CW

SETTINGS = "sophos.json"
RESULTS = "sophos-results.json"
SEEN = "sophos-seen.json"
ID_URL = "https://id.sophos.com/api/v2/oauth2/token"
WHOAMI = "https://api.central.sophos.com/whoami/v1"
log = logging.getLogger("sophos")


class SophosError(Exception):
    pass


def settings(cust):
    s = CW.load(SETTINGS).get(cust, {})
    return {"client_id": s.get("client_id", ""), "has_secret": bool(s.get("secret")),
            "saved_by": s.get("saved_by"), "saved_at": s.get("saved_at")}


def save_settings(cust, client_id, secret, user):
    import re
    client_id, secret = client_id.strip(), secret.strip()
    if not re.match(r"^[0-9a-fA-F-]{36}$", client_id):
        raise SophosError("The client ID is a GUID like 1a2b3c4d-....")
    allc = CW.load(SETTINGS)
    old = allc.get(cust, {})
    if not secret and not old.get("secret"):
        raise SophosError("Paste the client secret too (Sophos shows it only once).")
    allc[cust] = {"client_id": client_id, "secret": secret or old["secret"], "saved_by": user, "saved_at": time.time()}
    CW.save(SETTINGS, allc, secret=True)
    return "Saved. Press Check now to test it."


def _session(cust):
    s = CW.load(SETTINGS).get(cust)
    if not s or not s.get("secret"):
        raise SophosError("Sophos Central isn't set up for this customer yet.")
    r = requests.post(ID_URL, timeout=20, data={"grant_type": "client_credentials", "client_id": s["client_id"],
                                                 "client_secret": s["secret"], "scope": "token"})
    if r.status_code != 200:
        raise SophosError(f"Sophos sign-in failed ({r.status_code}): check the client ID and secret.")
    h = {"Authorization": f"Bearer {r.json()['access_token']}"}
    who = requests.get(WHOAMI, headers=h, timeout=20).json()
    if who.get("idType") != "tenant":
        raise SophosError(f"These are {who.get('idType', 'unknown')}-level credentials; create them inside the customer's "
                          "own Sophos Central (tenant), not the partner/organisation dashboard.")
    h["X-Tenant-ID"] = who["id"]
    return who["apiHosts"]["dataRegion"].rstrip("/"), h


def _pages(url, h, size):
    """Sophos pages either by nextKey (endpoints) or by page number (alerts)."""
    out, params, page = [], {"pageSize": size, "pageTotal": "true"}, 1
    for _ in range(100):
        r = requests.get(url, headers=h, params=params, timeout=30)
        if r.status_code >= 400:
            raise SophosError(f"Sophos API {r.status_code}: {r.text[:200]}")
        j = r.json()
        out += j.get("items", [])
        pg = j.get("pages", {})
        if pg.get("nextKey"):
            params = {"pageSize": size, "pageFromKey": pg["nextKey"]}
        elif pg.get("total") and page < int(pg["total"]):
            page += 1
            params = {"pageSize": size, "page": page}
        else:
            break
    return out


def poll(cust):
    base, h = _session(cust)
    eps = _pages(f"{base}/endpoint/v1/endpoints", h, 500)
    machines = {}
    for e in eps:
        hl = e.get("health") or {}
        name = (e.get("hostname") or "").upper()
        machines[name] = {
            "health": hl.get("overall", "unknown"),
            "threats": (hl.get("threats") or {}).get("status", ""),
            "services": (hl.get("services") or {}).get("status", ""),
            "stopped": [s.get("name") for s in ((hl.get("services") or {}).get("serviceDetails") or []) if s.get("status") != "running"],
            "tamper": e.get("tamperProtectionEnabled"),
            "last_seen": e.get("lastSeenAt"),
            "type": e.get("type"),
            "products": [p.get("code") for p in e.get("assignedProducts") or []],
            "os": (e.get("os") or {}).get("name", ""),
        }
    alerts = []
    for a in _pages(f"{base}/common/v1/alerts", h, 100):
        alerts.append({"id": a.get("id"), "severity": a.get("severity"), "category": a.get("category"),
                       "description": a.get("description", ""), "machine": ((a.get("managedAgent") or {}).get("name") or "").upper(),
                       "raised": a.get("raisedAt"), "product": a.get("product")})
    return {"at": time.time(), "ok": True, "machines": machines, "alerts": alerts}


def _uk(v):
    """Sophos gives UTC ISO times; the hub shows UK time everywhere."""
    try:
        import noise
        from datetime import datetime
        from zoneinfo import ZoneInfo
        t = noise._ts(v)
        return datetime.fromtimestamp(t, ZoneInfo("Europe/London")).strftime("%a %d %b %H:%M") if t else (v or "")
    except Exception:
        return v or ""


def findings(res):
    out = []
    for a in res.get("alerts", []):
        if a["severity"] in ("high", "medium"):
            out.append({"key": f"alert:{a['id']}", "severity": "critical" if a["severity"] == "high" else "warning",
                        "title": f"Sophos {a['severity']} alert on {a['machine'] or 'a machine'}: {a['description'][:120]}",
                        "detail": f"{a.get('category', '')}, raised {_uk(a.get('raised'))}. Open Sophos Central > Alerts for the details and actions."})
    for name, m in res.get("machines", {}).items():
        if m["health"] == "bad":
            out.append({"key": f"bad:{name}", "severity": "warning", "title": f"Sophos health is bad on {name}",
                        "detail": (f"Stopped: {', '.join(m['stopped'])}. " if m["stopped"] else "")
                                  + f"Threats: {m['threats'] or 'n/a'}. Check the machine in Sophos Central."})
        if m.get("tamper") is False:
            out.append({"key": f"tamper:{name}", "severity": "warning", "title": f"Sophos tamper protection is off on {name}",
                        "detail": "Malware (or a user) could switch Sophos off. Turn it back on: Sophos Central > the device > Tamper protection."})
    return out


def check(cust, notify=True):
    allr = CW.load(RESULTS)
    try:
        res = poll(cust)
    except (SophosError, requests.RequestException, KeyError, ValueError) as e:
        res = {"at": time.time(), "ok": False, "error": str(e)[:300], "machines": allr.get(cust, {}).get("machines", {}), "alerts": []}
    allr[cust] = res
    CW.save(RESULTS, allr)
    if notify and res["ok"]:
        CW.notify_new("Sophos", cust, findings(res), SEEN)
    return res


def results(cust):
    return CW.load(RESULTS).get(cust)


def machine(cust, inst):
    r = results(cust) or {}
    name = inst.split(":")[0].upper()
    m = r.get("machines", {}).get(name)
    if m is None:
        return None
    return m | {"alerts": [a for a in r.get("alerts", []) if a["machine"] == name], "at": r.get("at")}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--customer")
    ap.add_argument("--print", action="store_true")
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO)
    for cust in ([a.customer] if a.customer else list(CW.load(SETTINGS))):
        r = check(cust, notify=not a.print)
        print(cust, "OK" if r["ok"] else r.get("error"), len(r.get("machines", {})), "machines", len(r.get("alerts", [])), "alerts")


if __name__ == "__main__":
    main()
