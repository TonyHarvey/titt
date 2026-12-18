"""Machines the hub silently stopped checking (hub 2.68.0).

A switched-off machine is still checked: its site's Prometheus keeps trying it, so it shows as "down" and alerts.
But when a machine drops off the site's list of machines to check, Prometheus forgets it: it vanishes from Overview,
Machines and every count, and none of its problems can show. That happened at home on 16 Dec (every VM the hub
had added stopped being checked at the same minute), and nothing said so.

find() lists Windows and Linux machines that were checked at some point in the last 7 days but aren't now, with a
reason when the hub can tell one:
  * not on the hub's list any more (discovery "added"), and not uninstalled on purpose,
  * on the hub's list, but the site hasn't fetched the list for a while (its Prometheus can't reach the hub),
  * on the hub's list and fetched: the site's Prometheus was probably restarted with an older set-up or the
    machine is in its own targets file that changed.
Machines whose agent was uninstalled from the hub, or that discovery was told to ignore, aren't listed.
"""
import logging
import time
from datetime import datetime

from common import esc, prom

log = logging.getLogger("stopped")
LOOKBACK = "7d"
LIST_STALE = 900       # the site fetches the list every 5 minutes
_CACHE = [0, None]


def _q(s):
    return str(s).replace("\\", "").replace('"', "")


def find(customer=None, fresh=False):
    """[{customer, instance, job, last, why, fix}] newest-lost first. Cached for 60 s."""
    if not fresh and _CACHE[1] is not None and time.time() - _CACHE[0] < 60:
        rows = _CACHE[1]
    else:
        rows = _find()
        _CACHE[:] = [time.time(), rows]
    return [r for r in rows if not customer or r["customer"] == customer]


def _find():
    sel = 'job=~"windows|linux"'
    try:
        now = {(l.get("customer"), l.get("instance"), l.get("job")) for l, _ in prom(f"max by (customer, instance, job) (up{{{sel}}})")}
        seen = prom(f"max by (customer, instance, job) (last_over_time(timestamp(up{{{sel}}})[{LOOKBACK}:10m]))")
    except Exception:
        log.exception("stopped-checking query failed")
        return []
    try:
        import discovery
        state = discovery._load()
    except Exception:
        state = {}
    out = []
    for l, last in seen:
        k = (l.get("customer"), l.get("instance"), l.get("job"))
        if not all(k) or k in now:
            continue
        c, inst, job = k
        name = inst.split(":")[0]
        st = state.get(c, {}) if isinstance(state, dict) else {}
        up_name = name.upper()
        if up_name in st.get("uninstalled", {}) or up_name in st.get("ignored", {}):
            continue
        # renamed or re-added under another case/port: the same machine is still checked
        if any(n[0] == c and n[2] == job and n[1].split(":")[0].upper() == up_name for n in now):
            continue
        added = {n.upper(): a for n, a in st.get("added", {}).items()}
        fetched = st.get("sd_seen", 0)
        if up_name in added:
            if fetched and time.time() - fetched > LIST_STALE:
                why = (f"Still on the hub's list, but the site hasn't fetched that list since "
                       f"{datetime.fromtimestamp(fetched):%a %d %b %H:%M}.")
                fix = ("Check the site's Prometheus can reach the hub on port 8080 and that its hub_list_token file "
                       "matches the one the site installer wrote (Settings > Customers > re-run the site set-up line).")
            else:
                why = "On the hub's list, and the site fetches that list, but the site's Prometheus isn't checking it."
                fix = "Open the site's Prometheus page /targets: if it isn't listed, restart Prometheus on the site."
        else:
            why = "No longer on the hub's list of machines for this site."
            fix = ("Add again from Customer > Agents ('Machines not monitored yet'), or put back in the site's own targets "
                   "file if it was there. A machine that's gone for good drops off this list after 7 days.")
        out.append({"customer": c, "instance": inst, "name": name, "job": job, "last": float(last), "why": why, "fix": fix})
    return sorted(out, key=lambda r: (-r["last"], r["customer"], r["name"]))


def one(customer, instance):
    for r in find(customer):
        if r["instance"] == instance or r["name"].upper() == instance.split(":")[0].upper():
            return r
    return None


def _when(t):
    return datetime.fromtimestamp(t).strftime("%a %d %b %H:%M")


def card(customer=None, label=lambda c: c):
    """Overview: a warning card listing them, or "" when there are none."""
    rows = find(customer)
    if not rows:
        return ""
    from urllib.parse import quote
    groups = {}
    for r in rows:
        groups.setdefault((r["customer"], r["why"], r["fix"]), []).append(r)
    h = [f"<div class='card' id=stopped><h2>The hub stopped checking {len(rows)} machine{'s' if len(rows) != 1 else ''}</h2>"
         "<p class=muted>These were being checked until recently, then dropped off their site's list. They don't show "
         "as down, aren't counted above and none of their problems can show until they're checked again.</p>"]
    for (c, why, fix), rs in groups.items():
        names = ", ".join(f"<a href='/machine?m={quote(c + '|' + r['instance'])}'>{esc(r['name'])}</a>"
                          f" <span class=muted>(last {_when(r['last'])})</span>" for r in rs)
        h.append(f"<p><b>{esc(label(c))}:</b> {names}</p><p class=muted>{esc(why)} {esc(fix)}</p>")
    h.append("</div>")
    return "".join(h)


def notice(customer, instance):
    """Machine page for a machine that's no longer checked: why, instead of just "isn't reporting"."""
    r = one(customer, instance)
    if not r:
        return ""
    return (f"<div class='notice err'>The hub stopped checking {esc(r['name'])} on {_when(r['last'])}. {esc(r['why'])} "
            f"{esc(r['fix'])}</div>")
