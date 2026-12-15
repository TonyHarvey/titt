"""Monthly health report per customer, as a PDF you can send to the customer.

Runs on the 1st of each month at 08:00 (monthly-report.timer) for the previous
month, emails you the PDF (forward it to the customer), and keeps a copy that you
can download from the hub's Overview page.

  python monthly_report.py                    # last month, all customers, email it
  python monthly_report.py --month 2026-11    # a specific month
  python monthly_report.py --to-date          # this month so far (handy for a test)
  python monthly_report.py --no-email         # just write the PDF

Optional in config.env:
  CUSTOMER_NAMES=bwl=Brightwell Ltd              (how each customer's name is shown)
  REPORT_PROVIDER_NAME=Your IT support    (your business name on the report)
"""
import json
import logging
import os
import sys
import time
from datetime import datetime
from typing import List

from pydantic import BaseModel

from common import ask_claude, esc, prom, send_email

log = logging.getLogger("monthly-report")
STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/alert-assistant")
OUT_DIR = os.path.join(STATE_DIR, "reports")
PROVIDER = os.environ.get("REPORT_PROVIDER_NAME", "Your IT support")
NAMES = dict(x.split("=", 1) for x in os.environ.get("CUSTOMER_NAMES", "").split(",") if "=" in x)
HV = 'volume!~"HarddiskVolume.*"'


class Summary(BaseModel):
    headline: str
    overview: str
    highlights: List[str]
    recommendations: List[str]
    overall_status: str        # one of: Healthy, Mostly healthy, Needs attention


SYSTEM = """You write the monthly IT health report that a small managed IT provider sends to
its customer (a non-technical office manager or director). You get one month of
monitoring data for the customer's servers.
- headline: one reassuring-but-honest line about the month.
- overview: 3-5 plain-English sentences: availability (no_data_h is time a server sent
  nothing, which counts as down; site_no_data_hours is time the whole site sent nothing,
  e.g. an internet outage, so say so rather than blaming the servers; a server with
  switched_off_on_purpose is turned off by design, so its off time isn't downtime), patching, problems found
  and fixed, anything that still needs a decision. Use the real numbers.
- highlights: 3-6 short bullet points of what was done or achieved.
- recommendations: 0-4 short, practical next steps for the customer (budget,
  decisions, renewals); empty if none are needed.
- overall_status: exactly one of "Healthy", "Mostly healthy", "Needs attention".
No jargon (say "security updates" not "KBs"); never invent facts not in the data."""


def month_bounds(year, month):
    start = datetime(year, month, 1)
    end = datetime(year + (month == 12), month % 12 + 1, 1)
    return start.timestamp(), end.timestamp()


def _q(expr, at):
    try:
        return prom(expr, at=at)
    except Exception as e:
        log.warning("query failed (%s): %s", e, expr[:80])
        return []


STEP = 300      # availability is measured in 5-minute steps


def availability(sel, start, at):
    """Server availability that counts missing data as downtime (hub 2.49.0).

    avg_over_time(up[..]) only averages the samples that exist, so a server that sent nothing for a day (powered off,
    agent stopped, site offline) still scored 100%. Here every 5-minute step from the start of the month (or from when
    the hub first saw the server, if later) to the end counts: a step is up only if the server answered then.
    Returns ({instance: {availability_pct, down_h, no_data_h, monitored_from}}, hours the whole site sent nothing).
    """
    base = f'up{{{sel},job="windows",role!="workstation"}}'
    rng = f"{max(int((at - start) // STEP), 1) * STEP}s"
    sub = f"[{rng}:{STEP}s]"
    up_steps = {l["instance"]: v for l, v in _q(f"count_over_time(({base} == 1){sub})", at)}
    any_steps = {l["instance"]: v for l, v in _q(f"count_over_time({base}{sub})", at)}
    first = {l["instance"]: v for l, v in _q(f"min_over_time(timestamp({base}){sub})", at)}
    site = _q(f'count_over_time(count(up{{{sel}}}){sub})', at)
    total = max(int((at - start) // STEP), 1)
    dark_h = round(max(total - (site[0][1] if site else 0), 0) * STEP / 3600, 1)
    out = {}
    for inst, seen in any_steps.items():
        f0 = first.get(inst) or start
        exp = max(int((at - max(start, f0)) // STEP), 1)
        exp = max(exp, int(seen))
        up = min(up_steps.get(inst, 0), exp)
        out[inst] = {"availability_pct": round(100 * up / exp, 2),
                     "down_h": round((seen - up) * STEP / 3600, 1),           # answered "down" (up == 0)
                     "no_data_h": round((exp - seen) * STEP / 3600, 1),       # sent nothing at all
                     "monitored_from": f0 if f0 > start + 2 * STEP else None}
    return out, dark_h


def gather(customer, start, end):
    c = customer.replace('"', '\\"')
    at = min(end, time.time())
    days = max(int((at - start) // 86400), 1)
    rng = f"{days}d"
    sel = f'customer="{c}"'
    servers = {}
    for l, v in _q(f'last_over_time(up{{{sel},job="windows",role!="workstation"}}[{rng}])', at):
        servers[l["instance"]] = {"role": l.get("role", ""), "up_now": v == 1}
    avail, dark_h = availability(sel, start, at)
    import expected_off
    for inst, a in avail.items():
        if inst in servers:
            servers[inst].update(a)
    for inst, v in servers.items():   # off by design: its off time isn't downtime (hub 2.52.0)
        if expected_off.is_set(customer, inst) or expected_off.on_marked_host(customer, inst):
            v["switched_off_on_purpose"] = True
            v.pop("availability_pct", None)
    for l, v in _q(f'changes(windows_system_boot_time_timestamp{{{sel}}}[{rng}])', at):
        if l["instance"] in servers:
            servers[l["instance"]]["restarts"] = int(v)
    for l, v in _q(f'avg_over_time((100 - avg by (instance) (rate(windows_cpu_time_seconds_total{{{sel},mode="idle"}}[5m])))[{rng}:30m])', at):
        if l.get("instance") in servers:
            servers[l["instance"]]["cpu_avg_pct"] = round(v, 1)
    disk_now = _q(f'max by (instance) (100 - 100 * windows_logical_disk_free_bytes{{{sel},{HV}}} / windows_logical_disk_size_bytes{{{sel},{HV}}})', at)
    disk_then = {l["instance"]: v for l, v in _q(f'max by (instance) (100 - 100 * windows_logical_disk_free_bytes{{{sel},{HV}}} / windows_logical_disk_size_bytes{{{sel},{HV}}})', start + 3600)}
    for l, v in disk_now:
        if l["instance"] in servers:
            servers[l["instance"]]["fullest_disk_pct"] = round(v)
            if l["instance"] in disk_then:
                servers[l["instance"]]["fullest_disk_change_pts"] = round(v - disk_then[l["instance"]], 1)
    from investigate_web import REAL_UPDATES     # the same "real updates" as Overview and the PC page count
    real = REAL_UPDATES.replace("windows_update_pending_info", f"windows_update_pending_info{{{sel}}}", 1)
    real = f'({real} unless on (customer, instance, title) windows_update_pending_info{{title=~"(?i).*(security intelligence|definition) update.*"}})'
    for l, v in _q(f'count by (instance) ({real})', at):
        if l["instance"] in servers:
            servers[l["instance"]]["updates_pending_at_end"] = int(v)
    for l, v in _q(f'(time() - max by (instance, product) (monitoring_backup_last_success_timestamp_seconds{{{sel}}} > 0)) / 3600', at):
        if l["instance"] in servers:
            servers[l["instance"]][f"last_{l.get('product')}_backup_hours_ago"] = round(v, 1)

    # what we did: update jobs, fixes, patch nights (from the hub's own records)
    patched, fixes = {}, []
    try:
        import actions as A
        for j in A._jobs():
            if j.get("customer") == customer and start <= j.get("started", 0) < end and j.get("mode") == "Install":
                ok = [u.get("title") for u in j.get("updates") or [] if str(u.get("result", "")).lower().startswith("succe")]
                patched.setdefault(j["machine"], []).extend(ok)
        for e in A.audit_tail(5000):
            t = datetime.fromisoformat(e["time"]).timestamp()
            if e.get("customer") == customer and start <= t < end and e.get("action") == "fix" and e.get("stage") == "done":
                try:
                    from fixes import title
                    what = title(e.get("fix"), e.get("params") or {})
                except Exception:
                    what = e.get("fix")
                fixes.append({"machine": e.get("machine"), "fix": what, "when": e["time"][:10]})
    except Exception as e:
        log.warning("couldn't read action records: %s", e)

    # problems: from the alert history
    problems = {}
    try:
        import noise          # separate problems (episodes): a restart re-firing an alert isn't another time
        sev = {}
        for r in noise.history(start - 7 * 86400, end):
            lab = r.get("labels", {})
            k = (lab.get("customer", ""), lab.get("alertname", ""), (lab.get("instance") or "").split(":")[0].upper())
            if lab.get("severity") == "critical" or k not in sev:
                sev[k] = lab.get("severity")
        for (c, a, m), v in noise.episode_counts(start, end, customer=customer).items():
            problems[(a, m)] = {"problem": v["summary"] or a, "machine": m, "severity": sev.get((c, a, m)),
                                "starts": range(v["n"])}
    except Exception as e:
        log.warning("couldn't read alert history: %s", e)
    issues = sorted(({"problem": p["problem"], "machine": p["machine"], "severity": p["severity"],
                      "times": len(p["starts"])} for p in problems.values()),
                    key=lambda x: (x["severity"] != "critical", -x["times"]))

    try:
        from vuln_watch import recent_findings
        security = [f for f in recent_findings(customer, days=62) if start <= f.get("updated", 0) < end]
    except Exception:
        security = []
    try:
        import power
        energy = power.report_line(customer, start, end)
    except Exception as e:
        log.warning("energy line failed: %s", e)
        energy = ""
    return {"customer": NAMES.get(customer, customer), "period_days": days, "servers": servers, "energy": energy,
            "availability_note": "Availability counts every 5 minutes of the month: time with no data from a server counts as down.",
            "site_no_data_hours": dark_h,
            "updates_installed": {m: len(v) for m, v in patched.items()},
            "update_titles": {m: v[:15] for m, v in patched.items()},
            "fixes_applied": fixes, "issues": issues[:25], "security_findings": security}


def fallback(d):
    av = [s.get("availability_pct") for s in d["servers"].values() if s.get("availability_pct") is not None]
    n_upd = sum(d["updates_installed"].values())
    crit = sum(1 for i in d["issues"] if i["severity"] == "critical")
    return Summary(
        headline=f"{len(d['servers'])} servers monitored around the clock",
        overview=(f"Average server availability was {sum(av) / len(av):.2f}%. " if av else "")
                 + f"{n_upd} updates were installed through the monitoring system and "
                 f"{len(d['issues'])} kinds of issue were detected ({crit} critical).",
        highlights=[], recommendations=[],
        overall_status="Needs attention" if crit else "Healthy")


def _gap(v):
    bits = []
    if v.get("no_data_h", 0) >= 0.1:
        bits.append(f"{v['no_data_h']:g} h no data")
    if v.get("monitored_from"):
        bits.append("from " + datetime.fromtimestamp(v["monitored_from"]).strftime("%d %b"))
    return f"<br><span style='font-size:8pt;color:#667085'>{esc(', '.join(bits))}</span>" if bits else ""


def render(customer, label, d, s: Summary):
    colour = {"Healthy": "#067647", "Mostly healthy": "#b54708"}.get(s.overall_status, "#b42318")
    rows = "".join(
        f"<tr><td><b>{esc(m)}</b></td><td>{'switched off on purpose' if v.get('switched_off_on_purpose') else esc(v.get('availability_pct', '-')) + '%' + _gap(v)}</td><td>{esc(v.get('restarts', '-'))}</td>"
        f"<td>{esc(v.get('cpu_avg_pct', '-'))}%</td><td>{esc(v.get('fullest_disk_pct', '-'))}%"
        f"{(' (' + ('+' if v['fullest_disk_change_pts'] >= 0 else '') + str(v['fullest_disk_change_pts']) + ')') if 'fullest_disk_change_pts' in v else ''}</td>"
        f"<td>{esc(d['updates_installed'].get(m, 0))}</td><td>{esc(v.get('updates_pending_at_end', 0))}</td></tr>"
        for m, v in sorted(d["servers"].items()))
    issues = "".join(f"<tr><td>{esc(i['machine'])}</td><td>{esc(i['problem'])}</td><td>{esc(i['times'])}</td></tr>"
                     for i in d["issues"][:12]) or "<tr><td colspan=3>No problems detected this month.</td></tr>"
    fixes = "".join(f"<li>{datetime.fromisoformat(f['when']):%d %b}: {esc(f['machine'])}, {esc(f['fix'])}</li>"
                    for f in d["fixes_applied"])
    sec = "".join(f"<li><b>{esc(f.get('cve'))}</b> ({esc(f.get('urgency'))}): {esc(', '.join(f.get('affected_machines') or []))}, "
                  f"{esc(f.get('status'))}</li>" for f in d["security_findings"])
    li = lambda xs: "".join(f"<li>{esc(x)}</li>" for x in xs)
    try:
        import security
        score_line = security.report_line(customer)
    except Exception:
        score_line = ""
    score_html = f"<p><b>{esc(score_line)}</b></p>" if score_line else ""
    energy_line = d.get("energy", "")
    energy_html = f"<h2>Energy</h2><p>{esc(energy_line)}</p>" if energy_line else ""
    return f"""<!doctype html><html><head><meta charset=utf-8><style>
@page {{ size: A4; margin: 16mm 14mm 18mm; @bottom-center {{ content: "{esc(PROVIDER)} · page " counter(page); font-family: "DejaVu Sans", Arial, sans-serif; font-size: 8pt; color: #98a2b3 }} }}
body {{ font-family: "DejaVu Sans", Arial, sans-serif; color: #101828; font-size: 10pt; line-height: 1.45 }}
.top {{ border-bottom: 3px solid #14b8a6; padding-bottom: 8px; margin-bottom: 14px }}
.top .p {{ color: #667085; font-size: 9pt }} h1 {{ font-size: 20pt; margin: 2px 0 }} h2 {{ font-size: 13pt; margin: 18px 0 6px; color: #1d2939 }}
.status {{ display: inline-block; padding: 4px 12px; border-radius: 12px; color: #fff; background: {colour}; font-weight: bold }}
.box {{ background: #f4f6fa; border-radius: 8px; padding: 10px 14px }}
table {{ width: 100%; border-collapse: collapse; font-size: 9pt }} th {{ text-align: left; background: #eef2f6; padding: 5px }}
td {{ padding: 5px; border-bottom: 1px solid #e4e7ec }} ul {{ margin: 4px 0; padding-left: 18px }}
.muted {{ color: #667085; font-size: 8.5pt }}
</style></head><body>
<div class=top><div class=p>{esc(PROVIDER)} · Monthly IT health report</div>
<h1>{esc(NAMES.get(customer, customer))}: {esc(label)}</h1></div>
<p><span class=status>{esc(s.overall_status)}</span> &nbsp;<b>{esc(s.headline)}</b></p>
<div class=box><p>{esc(s.overview)}</p></div>
{('<h2>Highlights</h2><ul>' + li(s.highlights) + '</ul>') if s.highlights else ''}
{('<h2>Recommendations</h2><ul>' + li(s.recommendations) + '</ul>') if s.recommendations else ''}
<h2>Servers</h2>
<table><tr><th>Server</th><th>Availability</th><th>Restarts</th><th>Avg CPU</th><th>Fullest disk (change)</th><th>Updates installed</th><th>Updates waiting</th></tr>{rows}</table>
<h2>Issues detected</h2>
<table><tr><th>Server</th><th>Issue</th><th>Times</th></tr>{issues}</table>
{('<h2>Problems fixed</h2><ul>' + fixes + '</ul>') if fixes else ''}
{energy_html}
<h2>Security</h2>{score_html}
{('<ul>' + sec + '</ul>') if sec else '<p>No actively exploited vulnerabilities were found affecting these servers.</p>'}
<p class=muted>Monitored 24/7 by {esc(PROVIDER)}. Availability is checked every 5 minutes; time with no data from a server
counts as down{(f" (the whole site sent nothing for {d.get('site_no_data_hours'):g} hours this month, for example an internet outage, and that counts too)") if d.get("site_no_data_hours", 0) >= 1 else ""}.
Updates counted are those installed through the monitoring system. Generated {datetime.now():%d %B %Y}.</p>
</body></html>"""


def run(customer, year, month, to_date=False, email=True):
    start, end = month_bounds(year, month)
    label = datetime(year, month, 1).strftime("%B %Y") + (" (to date)" if to_date else "")
    d = gather(customer, start, end)
    try:
        s = ask_claude(SYSTEM, d, Summary) or fallback(d)
    except Exception as e:
        log.warning("AI summary failed: %s", e)
        s = fallback(d)
    html = render(customer, label, d, s)
    os.makedirs(OUT_DIR, exist_ok=True)
    base = os.path.join(OUT_DIR, f"{customer}-{year:04d}-{month:02d}")
    with open(base + ".html", "w") as f:
        f.write(html)
    from weasyprint import HTML
    pdf = HTML(string=html).write_pdf()
    with open(base + ".pdf", "wb") as f:
        f.write(pdf)
    log.info("wrote %s.pdf", base)
    if email:
        name = NAMES.get(customer, customer)
        send_email(f"[MONTHLY REPORT] {name} · {label}",
                   f"<p>The monthly health report for <b>{esc(name)}</b> ({esc(label)}) is attached, ready to forward to the customer.</p>"
                   f"<p><b>{esc(s.overall_status)}:</b> {esc(s.headline)}</p><p>{esc(s.overview)}</p>",
                   f"Monthly report for {name} ({label}) attached.\n\n{s.headline}\n{s.overview}",
                   attachments=[(f"{name} IT health report {label}.pdf".replace("/", "-"), pdf, "application/pdf")])
    return base + ".pdf"


def list_reports():
    try:
        return sorted((f for f in os.listdir(OUT_DIR) if f.endswith(".pdf")), reverse=True)
    except OSError:
        return []


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    now = datetime.now()
    to_date = "--to-date" in sys.argv
    if "--month" in sys.argv:
        y, m = map(int, sys.argv[sys.argv.index("--month") + 1].split("-"))
    elif to_date:
        y, m = now.year, now.month
    else:
        y, m = (now.year - 1, 12) if now.month == 1 else (now.year, now.month - 1)
    from weekly_report import customers
    for cust in customers():
        try:
            print(run(cust, y, m, to_date, email="--no-email" not in sys.argv))
        except Exception:
            log.exception("monthly report failed for %s", cust)
            sys.exit(1)
