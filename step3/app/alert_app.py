"""Receives Alertmanager webhooks, asks Claude for a diagnosis, emails it.

If Claude is unavailable or declines, a plain email is still sent, so alerts
never depend on the AI working.
"""
import json
import logging
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from datetime import datetime
from zoneinfo import ZoneInfo
from typing import List, Literal

from pydantic import BaseModel

from common import CFG, ask_claude, esc, is_network_alert, machine_snapshot, network_snapshot, send_email, ul
import noise

UK = ZoneInfo("Europe/London")

log = logging.getLogger("alert-assistant")
CACHE = {}          # fingerprint+startsAt -> (time, advice)
CACHE_TTL = 24 * 3600
STATS = {"processed": 0, "ai_ok": 0, "ai_failed": 0, "email_failed": 0}


class Advice(BaseModel):
    headline: str
    what_is_happening: str
    likely_causes: List[str]
    fix_now: List[str]
    prevent: List[str]
    urgency: Literal["act now", "today", "this week", "monitor"]
    caveats: str


SYSTEM = """You are a senior Windows/Hyper-V systems administrator working for a small
managed IT provider. You receive one monitoring alert plus a snapshot of the
affected machine's current state from Prometheus (windows_exporter).

Write advice for the engineer who will fix it:
- headline: one line, plain English, include machine and the key number.
- what_is_happening: 2-3 sentences, plain English, using the actual figures.
- likely_causes: the most probable causes given THIS data, most likely first.
- fix_now: concrete numbered-style steps. "hub_buttons" lists the one-click fixes this email offers: when one of
  them does the job, tell the engineer to press it (by its title) instead of giving PowerShell. Otherwise give
  exact Windows tools, paths, PowerShell commands or Hyper-V Manager actions. Safe steps first.
- prevent: changes that stop this recurring.
- urgency: how soon it needs action.
- caveats: what the data can't tell us / what to check first. Be honest about
  uncertainty; never invent facts not in the data.
Keep it concise. Never recommend anything destructive without saying so.
CPU data notes: on Hyper-V hosts, cpu_pct_* is the host OS only;
host_physical_cpu_pct_incl_vms_* is the whole machine, and vm_cpu_cores_used_*
shows which VM uses the CPU (in cores, out of cpu_cores). top_processes_* (if
present) shows which processes on that machine use the CPU. If
hours_of_history_on_hub is under 24, say that 24h figures cover only that period.
Network alerts come with network_snapshot instead: internet tests per office
(site "main" = head office, others such as "riverside" are branch offices reached
over a site-to-site VPN), and DrayTek routers read over SNMP (WAN ports, traffic
in Mbit/s, errors, drops). Give DrayTek web UI menu paths (e.g. Online Status,
WAN >> Internet Access, VPN and Remote Access >> Connection Management,
System Maintenance >> Syslog). Riverside's router is on 5G behind carrier NAT.
Log lines: recent_log_lines (if present) are the machine's own event log / journal lines from just before the alert,
grouped with a count ("times"). Names, addresses and secrets were replaced with [user], [ip] and so on, and sign-in
events are counts only (security_event_counts). Use them to find the real cause and quote the provider and event id
(e.g. "Service Control Manager 7031"), but say so when they look unrelated to the alert. Alerts whose name starts with
"Log" were raised from a pattern in these log lines."""


def _start_ts(alert):
    try:
        return datetime.fromisoformat(alert.get("startsAt", "").replace("Z", "+00:00")).timestamp() + 60
    except ValueError:
        return time.time()


def fallback_advice(alert):
    a = alert.get("annotations", {})
    return Advice(
        headline=a.get("summary", alert["labels"].get("alertname", "Alert")),
        what_is_happening=a.get("description", ""),
        likely_causes=[], fix_now=[], prevent=[], urgency="today",
        caveats="AI analysis unavailable for this alert; showing the raw alert.")


def analyse(alert):
    key = alert.get("fingerprint", "") + alert.get("startsAt", "")
    hit = CACHE.get(key)
    if hit and time.time() - hit[0] < CACHE_TTL:
        return hit[1], True
    labels = alert["labels"]
    payload = {"alert": {"name": labels.get("alertname"), "severity": labels.get("severity"),
                         "labels": labels, "annotations": alert.get("annotations", {}),
                         "started": alert.get("startsAt"), "problem_began": started_text(alert)}}
    try:
        if labels.get("customer") and is_network_alert(labels):
            payload["network_snapshot"] = network_snapshot(labels["customer"])
        elif labels.get("customer") and labels.get("instance"):
            payload["machine_snapshot"] = machine_snapshot(labels["customer"], labels["instance"])
            from investigate import gather
            last = gather(labels["customer"], labels["instance"], time.time(), "1h")
            payload["last_hour_detail"] = {k: v for k, v in last.items() if not k.startswith("_")}
    except Exception as e:  # snapshot is a bonus; carry on without it
        log.warning("snapshot failed: %s", e)
    try:   # hub 2.62.0: the machine's own log lines from just before (cleaned; off on the Logs card = never)
        if labels.get("customer") and labels.get("instance") and not is_network_alert(labels):
            import log_insight
            ll = log_insight.ai_lines(labels["customer"], labels["instance"], _start_ts(alert))
            if ll:
                payload["recent_log_lines"] = ll
    except Exception as e:
        log.warning("log lines failed: %s", e)
    try:
        from fixes import alert_extras, for_alert
        fx = for_alert(labels)
        payload["hub_buttons"] = ([fx[2]] if fx else []) + [t for t, _ in alert_extras(labels)[:3]]
    except Exception:
        pass
    try:
        sev_ok = labels.get("severity", "warning") in [x.strip() for x in
                                                         os.environ.get("AI_ALERT_SEVERITIES", "critical,warning").split(",")]
        if not sev_ok:
            raise RuntimeError("AI advice not used for this severity (AI_ALERT_SEVERITIES)")
        advice = ask_claude(SYSTEM, payload, Advice)
        if advice is None:
            raise RuntimeError("Claude declined or stopped early")
        STATS["ai_ok"] += 1
    except Exception as e:
        log.warning("AI analysis failed: %s", e)
        STATS["ai_failed"] += 1
        advice = fallback_advice(alert)
    CACHE[key] = (time.time(), advice)
    return advice, False


COLOURS = {"act now": "#b42318", "today": "#c4320a", "this week": "#b54708", "monitor": "#475467"}


def buttons(lab):
    """Fix it / Investigate / Ignore buttons. Links open the hub page, which asks to approve."""
    from urllib.parse import quote
    from fixes import HUB_URL, for_alert
    btn = ("display:inline-block;padding:9px 16px;margin:0 8px 8px 0;border-radius:8px;"
           "font-weight:600;text-decoration:none;font-size:14px;")
    out, txt = [], []
    try:
        fx = for_alert(lab)
    except Exception:
        fx = None
    try:
        import autoheal
        fmode = autoheal.mode(fx[0]) if fx else "off"
    except Exception:
        fmode = "ask"
    if fx and fmode != "off" and not lab.get("_autohealed"):
        out.append(f'<a href="{esc(fx[3])}" style="{btn}background:#12b76a;color:#fff">Approve fix: {esc(fx[2])}</a>')
        txt.append(f"Approve fix ({fx[2]}): {fx[3]}")
    try:
        from fixes import alert_extras
        for t, link in alert_extras(lab)[:3]:
            out.append(f'<a href="{esc(link)}" style="{btn}background:#ecfdf3;color:#067647">{esc(t)}</a>')
            txt.append(f"{t}: {link}")
    except Exception:
        pass
    if lab.get("job") == "linux" or lab.get("alertname", "").startswith(("Linux", "ZFS")):
        if lab.get("ui", "").startswith("https://"):
            out.append(f'<a href="{esc(lab["ui"])}" style="{btn}background:#101828;color:#fff">Open Proxmox</a>')
            txt.append(f"Open Proxmox: {lab['ui']}")
    elif is_network_alert(lab):
        if lab.get("ui", "").startswith("https://"):
            out.append(f'<a href="{esc(lab["ui"])}" style="{btn}background:#101828;color:#fff">Open the router</a>')
            txt.append(f"Open the router: {lab['ui']}")
        net = f"{HUB_URL}/#network"
        out.append(f'<a href="{esc(net)}" style="{btn}background:#e0f7f3;color:#0f766e">Network status</a>')
        txt.append(f"Network status: {net}")
    elif lab.get("customer") and lab.get("instance"):
        link = f"{HUB_URL}/machine?tab=health&m={quote(lab['customer'] + '|' + lab['instance'])}"
        live = f"{HUB_URL}/machine?tab=health&live=1&m={quote(lab['customer'] + '|' + lab['instance'])}&ai=1"
        out.append(f'<a href="{esc(live)}" style="{btn}background:#101828;color:#fff">Live check</a>')
        out.append(f'<a href="{esc(link)}" style="{btn}background:#e0f7f3;color:#0f766e">History</a>')
        txt.append(f"Live check: {live}\nHistory: {link}")
    ign = noise.ignore_link(lab)
    if ign:
        out.append(f'<a href="{esc(ign)}" style="{btn}background:#f2f4f7;color:#344054">Ignore this alert</a>')
        txt.append(f"Ignore this alert: {ign}")
    if not out:
        return "", ""
    return (f'<div style="margin:16px 0">{"".join(out)}</div><p style="color:#98a2b3;font-size:11px">'
            "Buttons open the monitoring hub (on your network). Nothing runs until you approve it there.</p>",
            "\n".join(txt) + "\n")


def render_flapping(alert, n):
    lab = alert["labels"]
    bh, bt = buttons(lab)
    summ = alert.get("annotations", {}).get("summary", lab.get("alertname"))
    subject = f"[FLAPPING] {lab.get('customer', '')} · {summ}"
    html = f"""<div style="font-family:Segoe UI,Arial,sans-serif;max-width:680px">
<div style="border-left:6px solid #b54708;padding:8px 14px;background:#f9fafb">
<div style="font-size:12px;color:#667085">{esc(lab.get('customer'))} · {esc(lab.get('instance'))} · {esc(lab.get('alertname'))}</div>
<div style="font-size:18px;font-weight:600">This alert keeps coming and going</div></div>
<p><b>{esc(summ)}</b> has fired {n} times in the last 6 hours, each time clearing on its own.
To spare your inbox, you won't get more emails about it for 12 hours. It still shows on the hub's Overview page while active.</p>
<p>This usually means the threshold is too tight for this machine, or something is genuinely intermittent (a service crashing and
restarting, a link dropping). If it's normal for this machine, use <b>Ignore this alert</b>.</p>{bh}</div>"""
    text = (f"{summ} has fired {n} times in 6 hours and keeps clearing itself. No more emails about it for 12 hours.\n\n{bt}")
    return subject, html, text


def render(alert, adv, repeat):
    lab = alert["labels"]
    bh, bt = buttons(lab)
    colour = COLOURS.get(adv.urgency, "#475467")
    tag = " (still ongoing)" if repeat else ""
    again, again_t = "", ""
    try:
        import repeats
        n = repeats.times_this_month(lab)
        if n >= repeats.MIN_REPEATS and not repeat:
            fix = repeats.fix_for(lab.get("alertname"))
            again = (f'<div style="border:1px solid #fedf89;background:#fffaeb;padding:8px 12px;border-radius:8px;margin:10px 0">'
                     f'<b>This is the {n}{"th" if 10 <= n % 100 <= 20 else {1: "st", 2: "nd", 3: "rd"}.get(n % 10, "th")} time in '
                     f'30 days.</b> Permanent fix: {esc(fix)}</div>')
            again_t = f"This is time number {n} in 30 days. Permanent fix: {fix}\n\n"
            tag = f" ({n}x in 30 days)"
    except Exception:
        log.exception("repeat count failed")
    logh, logt = "", ""
    try:   # hub 2.62.0: what the machine's own log said just before (Logs and dashboards on)
        if lab.get("customer") and lab.get("instance") and not is_network_alert(lab):
            import log_insight
            from fixes import HUB_URL
            logh, logt = log_insight.email_block(lab["customer"], lab["instance"], esc, _start_ts(alert), HUB_URL)
    except Exception:
        log.exception("log lines for the email failed")
    html = f"""<div style="font-family:Segoe UI,Arial,sans-serif;max-width:680px">
<div style="border-left:6px solid {colour};padding:8px 14px;background:#f9fafb">
<div style="font-size:12px;color:#667085">{esc(lab.get('customer'))} · {esc(lab.get('instance'))} · {esc(lab.get('alertname'))}{esc(tag)}</div>
<div style="font-size:18px;font-weight:600">{esc(adv.headline)}</div>
<div style="color:{colour};font-weight:600">Urgency: {esc(adv.urgency)}</div></div>
{again}<p>{esc(adv.what_is_happening)}</p>
<h3>Likely causes</h3>{ul(adv.likely_causes)}
<h3>Fix now</h3>{ul(adv.fix_now)}
<h3>Prevent it happening again</h3>{ul(adv.prevent)}
<p style="color:#667085;font-size:13px"><b>Check first:</b> {esc(adv.caveats)}</p>{logh}{bh}
<p style="color:#98a2b3;font-size:11px">{esc(started_text(alert))}. AI-generated advice: review before acting.</p></div>"""
    text = (again_t + f"{adv.headline}\nUrgency: {adv.urgency}\n\n{adv.what_is_happening}\n\nLikely causes:\n"
            + "\n".join("- " + c for c in adv.likely_causes)
            + "\n\nFix now:\n" + "\n".join("- " + c for c in adv.fix_now)
            + "\n\nPrevent:\n" + "\n".join("- " + c for c in adv.prevent)
            + f"\n\nCheck first: {adv.caveats}\n\n{logt}{bt}")
    subject = f"[{lab.get('severity', 'alert').upper()}] {lab.get('customer', '')} · {adv.headline}{tag}"
    return subject, html, text


def uk_time(v):
    """Alertmanager time (ISO, UTC, maybe nanoseconds) -> "Tue 15 Dec 14:02" in UK time, like every hub page."""
    t = noise._ts(v)
    return datetime.fromtimestamp(t, UK).strftime("%a %d %b %H:%M") if t else "unknown"


def started_text(alert):
    """When the problem began, from the hub's alert history (a restart re-fires an alert with a new start time),
    and when this firing began if that's different."""
    s = alert.get("startsAt")
    try:
        b = noise.episode_start(alert.get("labels", {}), s)
    except Exception:
        b = 0
    f = noise._ts(s)
    if b and f and f - b > 60:
        return f"Problem began {uk_time(b)} (this firing {uk_time(f)}, after it blinked off for under an hour)"
    return f"Started {uk_time(s)}"


def _ticket(alert, healed=None):
    """Open, note or close the alert's Zammad ticket (zammad.py). Never raises; None when there's no ticket."""
    try:
        import zammad
        return zammad.on_alert(alert, healed)
    except Exception:
        log.exception("Zammad ticket failed")
        return None


def _ticket_line(tk, html, text):
    """Put the ticket number at the top of the alert email."""
    if not tk or not tk.get("number"):
        return html, text
    did = {"opened": "Ticket opened", "reopened": "Ticket re-opened", "noted": "Added to ticket"}.get(tk.get("did"), "Ticket")
    link = f' <a href="{esc(tk["url"])}">open it in Zammad</a>' if tk.get("url") else ""
    note = (f'<div style="font-family:Segoe UI,Arial,sans-serif;max-width:680px;color:#344054;font-size:13px;margin-bottom:8px">'
            f'{esc(did)}: <b>#{esc(tk["number"])}</b>{link}</div>')
    return note + html, f"{did}: #{tk['number']} {tk.get('url', '')}\n\n" + text


def _fire(alert, note=""):
    """Email (and push, ticket, auto-heal) one firing alert the normal way. note: a line for the top of the email
    (incidents.py uses it for an alert it held back and is now letting through)."""
    lab = alert.get("labels", {})
    try:
        import push
        ann = dict(alert.get("annotations", {}))
        if started_text(alert).startswith("Problem began"):    # same problem back after a short blink
            ann["summary"] = "Not new, back after a short break: " + (ann.get("summary") or lab.get("alertname", ""))
        push.alert(lab, ann)
    except Exception:
        log.exception("push failed")
    if alert.get("_flap") == "first":          # worked out once, when it arrived (handle)
        tk = _ticket(alert)
        subject, html, text = render_flapping(alert, noise.flap_count(alert))
        send_email(subject, *_ticket_line(tk, html, text))
        return
    healed = None
    try:
        import autoheal
        hmode, htitle, hres = autoheal.maybe_run(lab)
        if hres is not None:
            healed = (htitle, hres)
            lab["_autohealed"] = "1"
            log.info("auto-heal %s on %s: %s", htitle, lab.get("instance"), hres[:200])
    except Exception:
        log.exception("auto-heal failed")
    try:   # hub 2.59.0: low disk space -> scan the drive now (read-only), so "what's using the space" is ready
        import diskspace
        if diskspace.auto_scan(lab):
            log.info("disk scan started for %s %s", lab.get("instance"), lab.get("volume"))
    except Exception:
        log.exception("automatic disk scan failed")
    tk = _ticket(alert, healed)
    adv, repeat = analyse(alert)
    if tk and tk.get("did") == "opened":
        try:
            import zammad
            zammad.add_advice(alert, adv)
        except Exception:
            log.exception("ticket advice note failed")
    subject, html, text = render(alert, adv, repeat)
    html, text = _ticket_line(tk, html, text)
    if healed:
        box = (f'<div style="font-family:Segoe UI,Arial,sans-serif;max-width:680px;border:1px solid #abefc6;'
               f'background:#ecfdf3;padding:10px 14px;border-radius:8px;margin-bottom:12px">'
               f'<b>Auto-heal ran: {esc(healed[0])}</b><br>{esc(healed[1])}<br>'
               f'<span style="color:#667085;font-size:12px">If the alert doesn\'t clear, you\'ll be asked next time '
               f'instead of it running again.</span></div>')
        subject = "[AUTO-FIXED] " + subject
        html, text = box + html, f"Auto-heal ran: {healed[0]}\n{healed[1]}\n\n" + text
    if started_text(alert).startswith("Problem began"):    # the same problem, back after a short blink
        box = (f'<div style="font-family:Segoe UI,Arial,sans-serif;max-width:680px;border:1px solid #d0d5dd;'
               f'background:#f9fafb;padding:10px 14px;border-radius:8px;margin-bottom:12px">'
               f'<b>Not a new problem:</b> this alert cleared for under an hour (for example a hub or '
               f'Prometheus restart, or a missed reading) and is firing again. {esc(started_text(alert))}.</div>')
        html, text = box + html, f"Not a new problem: it cleared for under an hour and is firing again. {started_text(alert)}.\n\n" + text
    if note:
        box = (f'<div style="font-family:Segoe UI,Arial,sans-serif;max-width:680px;border:1px solid #d0d5dd;'
               f'background:#f9fafb;padding:10px 14px;border-radius:8px;margin-bottom:12px">{esc(note)}</div>')
        html, text = box + html, note + "\n\n" + text
    send_email(subject, html, text)
    log.info("email sent: %s", adv.headline)


def _send_incident(inc, over=False, new=None):
    """incidents.py: one email (and one push, one ticket) for alerts that started together at one office."""
    import incidents
    from fixes import HUB_URL
    subject, html, text = incidents.email(inc, over=over, hub_url=HUB_URL, new=new)
    ra = inc.get("root_alert")
    tk = None
    try:      # hub 2.67.1: one ticket for the whole incident, listing every alert (zammad.on_incident)
        import zammad
        tk = zammad.on_incident(inc, "over" if over else "joined" if new else "open", new)
    except Exception:
        log.exception("Zammad incident ticket failed")
    if not over:
        html, text = _ticket_line(tk, html, text)
        try:
            import push
            lab = dict((ra or {}).get("labels") or {"customer": inc["customer"], "severity": "critical"})
            lab.setdefault("severity", "critical")
            push.alert({**lab, "instance": ""}, {"summary": subject.split("] ", 1)[-1]})
        except Exception:
            log.exception("push failed")
    send_email(subject, html, text)
    log.info("incident email sent: %s", subject)


def handle(payload):
    try:
        import incidents
        incidents.setup(_fire, _send_incident)
    except Exception:
        log.exception("incidents module failed to load")
        incidents = None
    for alert in payload.get("alerts", []):
        STATS["processed"] += 1
        lab = alert.get("labels", {})
        try:
            try:
                noise.record(alert)
            except Exception:
                log.exception("couldn't record alert history")
            try:   # Start fresh: a problem from before it doesn't email again; one that happens again does
                import freshstart
                fv = freshstart.Fresh().verdict(lab, alert.get("startsAt", ""))
            except Exception:
                log.exception("fresh start check failed")
                fv = None
            if fv == "hide":
                if alert.get("status") == "resolved":
                    _ticket(alert)          # a ticket from before the Start fresh still closes when it clears
                log.info("email skipped (from before the Start fresh): %s %s", alert.get("status"), lab.get("alertname"))
                continue
            if fv in ("again", "new") and lab.get("alertname") in freshstart.CRASH_ALERTS:
                ann = alert.setdefault("annotations", {})
                ann["summary"] = freshstart.since_text(lab, ann.get("summary", ""),
                                                       freshstart.Fresh().since(lab.get("customer", ""), lab.get("instance", "")))
            if fv == "again":
                alert.setdefault("annotations", {})["summary"] = ("Again since the fresh start: "
                                                                  + alert.get("annotations", {}).get("summary", ""))
            if alert.get("status") == "resolved":
                try:   # hub 2.67.0: part of an incident (or cleared while waiting to be grouped): no email of its own
                    if incidents and incidents.on_resolved(alert):
                        _ticket(alert)
                        log.info("resolved email skipped (part of an incident): %s", lab.get("alertname"))
                        continue
                except Exception:
                    log.exception("incident clear failed")
                _ticket(alert)
                if noise.flap_count(alert) >= noise.FLAP_COUNT:
                    log.info("resolved email skipped (flapping): %s", lab.get("alertname"))
                    continue
                try:
                    import push
                    push.alert(lab, alert.get("annotations", {}), firing=False)
                except Exception:
                    log.exception("push failed")
                subject = f"[RESOLVED] {lab.get('customer', '')} · {lab.get('instance', '')} · {lab.get('alertname')}"
                summ = alert.get("annotations", {}).get("summary", "")
                send_email(subject, f"<p>Resolved: {esc(summ)}</p><p>Ended {esc(uk_time(alert.get('endsAt')))}. "
                                    f"{esc(started_text(alert))}.</p>", f"Resolved: {summ}\nEnded {uk_time(alert.get('endsAt'))}")
                continue
            log.info("alert received: %s %s %s", lab.get("customer"), lab.get("instance"), lab.get("alertname"))
            alert["_flap"] = noise.flapping_state(alert)     # has a side effect ("told"): ask once
            if alert["_flap"] == "quiet":
                _ticket(alert)
                log.info("email skipped (flapping): %s", lab.get("alertname"))
                continue
            # hub 2.67.0: held back (something in front of it is down), joined to an open incident, or waiting a
            # minute to see whether other alerts at the same office start with it (incidents.py)
            if incidents and incidents.intercept(alert):
                continue
            _fire(alert)
        except Exception:
            STATS["email_failed"] += 1
            log.exception("failed to process alert %s", lab)


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        try:
            payload = json.loads(body)
        except ValueError:
            self.send_response(400); self.end_headers(); return
        threading.Thread(target=handle, args=(payload,), daemon=True).start()
        self.send_response(200); self.end_headers()

    def do_GET(self):  # /metrics for Prometheus to watch this app
        lines = ["alert_assistant_up 1"] + [f"alert_assistant_{k}_total {v}" for k, v in STATS.items()]
        try:   # machines switched off on purpose, for the alert rules (expected_off.py)
            import expected_off
            lines += expected_off.metrics_lines()
        except Exception:
            log.exception("expected_off metrics failed")
        body = ("\n".join(lines) + "\n").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.end_headers(); self.wfile.write(body)

    def log_message(self, fmt, *args):
        log.debug(fmt, *args)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    model = CFG["GEMINI_MODEL"] if CFG["PROVIDER"] == "gemini" else CFG["MODEL"]
    log.info("alert assistant listening on 127.0.0.1:5001 (provider %s, model %s)", CFG["PROVIDER"], model)
    ThreadingHTTPServer(("127.0.0.1", 5001), Handler).serve_forever()
