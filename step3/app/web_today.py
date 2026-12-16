"""Today page: the morning summary (what happened overnight, what needs you).

Part of the web page (hub 2.57.0 split investigate_web.py into web_*.py; investigate_web is the entry point and
re-exports every name, so other modules keep using investigate_web.X).
"""
import base64
import hmac
import json
import store
import logging
import os
import re
import secrets
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
from zoneinfo import ZoneInfo

from common import CFG, agent_version_q, esc, os_name, prom, ul
from version import AGENT_VERSION, HUB_VERSION
from investigate import investigate, parse_when
import expected_off


def _setup_line():
    try:
        import setup_check
        return setup_check.today_line(sys.modules["investigate_web"])
    except Exception:
        logging.exception("set-up line failed")
        return ""


def today_page(q):
    """One page each morning: what broke overnight, what the hub fixed by itself, and the three things that need you."""
    import today as T
    from urllib.parse import quote
    key = q.get("w", "night")
    if key not in T.WINDOWS:
        key = "night"
    active = _active_alerts(fresh=False)
    d = T.gather(key, active)
    many = len(customers()) > 1
    who = lambda r: (f"<span class=muted>{esc(cust_label(r['customer']))}</span> " if many and r.get("customer") else "")
    now = datetime.now(UK)
    greet = "Good morning" if now.hour < 12 else "Good afternoon" if now.hour < 18 else "Good evening"
    since = datetime.fromtimestamp(d["start"], UK)
    pick = "".join(f"<a href='/today?w={k}' class='{'on' if k == key else ''}'>{esc(v)}</a>" for k, v in T.WINDOWS.items())
    broke = d["broke"]
    n_open = sum(r["state"] == "open" for r in broke)
    n_fixed = sum(r["state"] == "fixed" for r in broke)
    n_clear = sum(r["state"] == "cleared" for r in broke)
    auto_ok = d.get("fixed_count", 0)
    needs = d["needs"]
    h = [f"<h1>{greet}</h1><p class=sub>Everything since {since:%a %d %b %H:%M}, across "
         f"{'all your customers' if many else 'your machines'}. Updated {now:%H:%M}.</p>",
         hub_problems(), _setup_line(), f"<div class=stabs>{pick}</div>"]
    h += [f"<div class='notice err'>{esc(e)}</div>" for e in d["errors"]]
    h += ["<div class=kpis>",
          kpi("Needs you", len(needs), "bad" if any(x["score"] >= 80 for x in needs) else "warn" if needs else "ok"),
          kpi("New problems", len(broke), "warn" if broke else "ok"),
          kpi("Fixed by TITT", auto_ok, "ok"),
          kpi("Cleared by themselves", n_clear, ""), "</div>"]

    # 1. the three things that need you
    h.append("<div class=card><h2>Needs you</h2>")
    if not needs:
        h.append("<div class=empty>Nothing needs you. Everything is healthy or was fixed by TITT.</div>")
    for i, x in enumerate(needs[:3], 1):
        tone_ = "bad" if x["score"] >= 80 else "warn"
        links = alert_links(x["labels"]) if x.get("labels") else ""
        h.append(f"<div class=alert><span class='badge {tone_}'>{i}</span><div class=what><b>{who(x)}{esc(x['title'])}</b>"
                 f"<div class=muted>{esc(x['why'])}</div><div class=links style='margin-top:4px'>"
                 f"<a href='{esc(x['link'])}'>{esc(x['label'])}</a>{links}</div></div>"
                 f"<span class=when>{esc(_ago(x['since'])) if x.get('since') else ''}</span></div>")
    if len(needs) > 3:
        rest = "".join(f"<div class=alert><span class='badge {'bad' if x['score'] >= 80 else 'warn'}'>{i}</span><div class=what>"
                       f"<b>{who(x)}{esc(x['title'])}</b><div class=muted>{esc(x['why'])}</div></div>"
                       f"<a href='{esc(x['link'])}'>{esc(x['label'])}</a></div>" for i, x in enumerate(needs[3:], 4))
        h.append(f"<details><summary class=muted style='cursor:pointer;margin-top:8px'>{len(needs) - 3} more, less urgent</summary>{rest}</details>")
    h.append("</div><div class=grid2>")

    # 2. what broke
    from freshstart import AGAIN_BADGE
    STATE = {"open": ("bad", "still open"), "fixed": ("ok", "fixed by TITT"), "cleared": ("", "cleared by itself"),
             "silenced": ("", "ignored")}
    rows = []
    for r in broke[:40]:
        t, word = STATE[r["state"]]
        m = quote(r["customer"] + "|" + r["instance"]) if r["instance"] else ""
        name = (f"<a href='/machine?m={m}'>{esc(r['machine'])}</a>" if m else esc(r["customer"]))
        lasted = "" if r["state"] == "open" else f", lasted {_dur(r['last'] - r['first'])}"
        rows.append(f"<div class=alert><span class='badge {t}'>{word}</span><div class=what>{who(r)}<b>{name}</b> · "
                    f"{esc(r['alert'])}{CRIT_BADGE if r['severity'] == 'critical' else ''}"
                    f"{AGAIN_BADGE if r.get('recurring') else ''}"
                    f"<div class=muted>started {_hm(r['first'])}{lasted}</div></div></div>")
    more = f"<p class=muted>And {len(broke) - 40} more.</p>" if len(broke) > 40 else ""
    ne = len(d["earlier"])
    earlier = (f"<p class=muted>{ne} older problem{'s were' if ne != 1 else ' was'} already open before "
               f"{since:%H:%M} (see <a href='/'>Overview</a>).</p>" if d["earlier"] else "")
    fh = d.get("fresh_hidden") or {}
    if fh:
        earlier += ("<p class=muted>Left out after Start fresh: " + esc(", ".join(f"{m} ({n} from before)" for m, n in sorted(fh.items())))
                    + ". Anything that happens again there still shows.</p>")
    h.append(f"<div class=card><h2>What broke</h2>{''.join(rows) or '<div class=empty>Nothing broke.</div>'}{more}{earlier}</div>")

    # 3. what the hub did by itself
    did = []
    for r in d["autofixes"]:
        m = quote(r.get("customer", "") + "|" + r.get("machine", ""))
        tone_, word = {"fixed": ("ok", "fixed"), "still_open": ("warn", "ran, alert still open")}.get(r.get("outcome"), ("bad", "failed"))
        did.append((r["t"], f"<div class=alert><span class='badge {tone_}'>{word}</span>"
                    f"<div class=what>{who(r)}<b><a href='/machine?m={m}'>{esc(r.get('machine', ''))}</a></b> · "
                    f"{esc(r.get('fix_title') or r.get('fix'))}<div class=muted>for {esc(r.get('alert', ''))}: "
                    f"{esc(str(r.get('result', ''))[:160])}</div></div><span class=when>{_hm(r['t'])}</span></div>"))
    for p in d["patch_nights"]:
        word = ("running" if p["state"] == "running" else f"{len(p['bad'])} need a look" if p["bad"] else
                f"patched, {len(p['offline'])} skipped (offline)" if p["offline"] else "all patched")
        did.append((0, f"<div class=alert><span class='badge {'bad' if p['bad'] else 'ok'}'>patch night</span><div class=what>"
                    f"{who(p)}<b>{p['servers']} server{'s' if p['servers'] != 1 else ''}</b> · {esc(word)}"
                    + (f"<div class=muted>skipped (offline): {esc(', '.join(p['offline']))}</div>" if p["offline"] else "")
                    + f"</div><a href='/customer?c={quote(p['customer'])}&tab=patch'>Details</a></div>"))
    for e in d["auto_actions"]:
        if e.get("action") == "patch-night":
            continue
        what = T.AUTO_ACTION_NAMES.get(e.get("action"), e.get("action", ""))
        if e.get("fix"):
            import fixes
            ft = fixes.FIXES.get(e["fix"], (e["fix"],))[0]
            what = AUTOHEAL_TITLES.get(e["fix"]) or re.sub(r"\s*'?\{\w+\}'?", "", ft).strip() or e["fix"]
        bad = e.get("stage") in ("failed", "error")
        word = "failed" if bad else "done"
        if e.get("action") == "health-test":
            nf = e.get("failed") if "failed" in e else (int((re.search(r"(\d+) failed", str(e.get("result", ""))) or [0, 0])[1]))
            nw = e.get("warned") if "warned" in e else (int((re.search(r"(\d+) warnings", str(e.get("result", ""))) or [0, 0])[1]))
            bad = bool(nf)
            word = f"{nf} not working" if nf else f"{nw} warning{'s' if nw != 1 else ''}" if nw else "all OK"
            if nw and not nf:
                bad = None
        did.append((e["_t"], f"<div class=alert><span class='badge {'bad' if bad else 'warn' if bad is None else 'ok'}'>{word}</span>"
                    f"<div class=what>{who(e)}<b>{esc(e.get('machine') or cust_label(e.get('customer', '')) or 'Hub')}</b> · {esc(what)}"
                    f"<div class=muted>{esc(str(e.get('result') or e.get('step') or '')[:160])}</div></div>"
                    f"<span class=when>{_hm(e['_t'])}</span></div>"))
    rs = d["restarts"]
    if rs:
        names = ", ".join(f"{r['machine']} ({_hm(r['t'])})" for r in rs[:12]) + (f" and {len(rs) - 12} more" if len(rs) > 12 else "")
        did.append((1, f"<div class=alert><span class=badge>restarted</span><div class=what><b>{len(rs)} machine"
                    f"{'s' if len(rs) != 1 else ''}</b><div class=muted>{esc(names)}</div></div></div>"))
    did.sort(key=lambda x: -x[0])
    h.append("<div class=card><h2>What TITT did by itself</h2>"
             + ("".join(x for _, x in did) or "<div class=empty>Nothing needed doing.</div>")
             + "<p class=muted>Automatic fixes are set on <a href='/settings?tab=autoheal'>Settings &gt; Auto-heal</a>.</p></div>")
    h.append("</div>")
    return "".join(h)


# names from the other page modules, imported last so the modules can use each other's functions
from web_core import (  # noqa: E402
    AUTOHEAL_TITLES, CRIT_BADGE, UK, _active_alerts, _ago, _dur,
    _hm, cust_label, customers, hub_problems, kpi,
)
from web_overview import (  # noqa: E402
    alert_links,
)
