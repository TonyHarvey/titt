"""Weekly health & preventative-actions report, one email per customer.

Run by a systemd timer (Monday 07:00). Run by hand with:
    python3 weekly_report.py            # all customers
    python3 weekly_report.py "Brightwell Ltd"  # one customer
"""
import logging
import sys
from datetime import datetime
from typing import List, Literal

from pydantic import BaseModel

from common import ask_claude, esc, machine_snapshot, prom, send_email, ul

log = logging.getLogger("weekly-report")


class Action(BaseModel):
    priority: Literal["high", "medium", "low"]
    machine: str
    action: str
    why: str


class MachineNote(BaseModel):
    machine: str
    status: Literal["healthy", "needs attention", "problem", "offline"]
    note: str


class Report(BaseModel):
    overall: Literal["healthy", "needs attention", "at risk"]
    summary: str
    actions: List[Action]
    machines: List[MachineNote]
    this_weeks_incidents: List[str]
    trends_to_watch: List[str]
    security: List[str]


SYSTEM = """You are a senior Windows/Hyper-V administrator at a small managed IT
provider writing the weekly health report for ONE customer. You get JSON with a
snapshot of every monitored machine and the alerts that fired in the last 7 days.

Focus on PREVENTION: disks trending towards full (use days_until_full), pending
or overdue Windows updates, machines not restarted for a long time, services
that should be running, low memory headroom, repeated alerts, stopped VMs.
- summary: 3-4 plain-English sentences a non-technical manager could read.
- actions: concrete, prioritised, each tied to a machine and a reason with the
  real numbers. Exact steps where useful. Fewest actions that matter; skip noise.
  Ignore auto-start services that normally stop (Google/Edge updaters, sppsvc,
  RemoteRegistry, etc.).
- machines: one line per machine. A machine with switched_off_on_purpose is turned off by
  design: being off is not a problem, so don't mark it offline or ask for it to be switched on.
- this_weeks_incidents: what alerted this week and for how long.
- trends_to_watch: things not urgent yet but heading the wrong way.
- security: open security exposure: vulnerability findings that are not yet
  patched (security_findings), pending security/cumulative updates, reboots
  pending, antivirus/firewall problems. Most urgent first, with the action.
Never invent data that isn't in the JSON.
CPU data notes: on Hyper-V hosts, cpu_pct_* is the host OS only;
host_physical_cpu_pct_incl_vms_* is the whole machine, and vm_cpu_cores_used_*
shows which VM uses the CPU (in cores, out of cpu_cores). top_processes_* (if
present) shows which processes on that machine use the CPU. If
hours_of_history_on_hub is under 24, say that 24h figures cover only that period."""


def customers():
    return sorted({l["customer"] for l, _ in prom('group by (customer) (up{job=~"windows|linux"})')})


def gather(customer):
    c = customer.replace('"', '\\"')
    machines = sorted({l["instance"] for l, _ in prom(f'up{{customer="{c}",job=~"windows|linux"}}')})
    snaps = []
    for m in machines:
        try:
            snaps.append(machine_snapshot(customer, m))
        except Exception as e:
            snaps.append({"machine": m, "error": str(e)})
    # ALERTS is evaluated every 30s on the hub: samples * 30s = time firing.
    # max (not sum) so copies of ALERTS forwarded from the customer site are not double-counted.
    # by app/volume/service too: two crashing apps or two full disks on one machine are two problems, not one
    hist = prom(f'max by (alertname, instance, app, volume, service, vm) (count_over_time(ALERTS{{customer="{c}",alertstate="firing"}}[7d])) * 30 / 3600')
    incidents = [{"alert": l.get("alertname"), "machine": l.get("instance"), "hours_firing": round(v, 1),
                  **{k: l[k] for k in ("app", "volume", "service", "vm") if l.get(k)}} for l, v in hist]
    try:
        from vuln_watch import recent_findings
        security = recent_findings(customer)
    except Exception as e:
        security = f"unavailable: {e}"
    out = {"customer": customer, "machines": snaps, "alerts_last_7_days": incidents,
           "security_findings": security}
    try:
        from common import network_snapshot
        net = network_snapshot(customer)
        if net["sites"] or net["routers"]:
            out["internet_and_routers"] = net  # internet tests, VPN and DrayTek routers
    except Exception as e:
        log.warning("network snapshot failed: %s", e)
    return out


def render(customer, r: Report):
    col = {"healthy": "#067647", "needs attention": "#b54708", "at risk": "#b42318"}[r.overall]
    pri = {"high": "#b42318", "medium": "#b54708", "low": "#475467"}
    actions = "".join(
        f"<tr><td style='color:{pri[a.priority]};font-weight:600'>{esc(a.priority)}</td>"
        f"<td>{esc(a.machine)}</td><td><b>{esc(a.action)}</b><br><span style='color:#667085'>{esc(a.why)}</span></td></tr>"
        for a in r.actions)
    scol = {"healthy": "#067647", "needs attention": "#b54708", "problem": "#b42318", "offline": "#475467"}
    machines = "".join(
        f"<tr><td>{esc(m.machine)}</td><td style='color:{scol[m.status]}'>{esc(m.status)}</td><td>{esc(m.note)}</td></tr>"
        for m in r.machines)
    td = "style='border-collapse:collapse;width:100%' cellpadding='6' border='0'"
    try:
        import autoheal
        runs = autoheal.recent_runs(7, customer)
        paused = [k.split("|", 1)[1] for k in autoheal.paused() if k.startswith(customer + "|")]
    except Exception:
        runs, paused = [], []
    fixrows = "".join(f"<tr><td>{datetime.fromtimestamp(x['t']):%a %d %b %H:%M}</td><td>{esc(x['machine'])}</td>"
                      f"<td>{esc(x.get('fix_title', x['fix']))} <span style='color:#667085'>({esc(x.get('alert', ''))})</span></td>"
                      f"<td>{'ok' if x.get('ok') else 'failed'}</td></tr>" for x in runs)
    autofix_html = ((f"<h3>Automatic fixes this week ({len(runs)})</h3><table {td}>{fixrows}</table>" if runs else
                     "<h3>Automatic fixes this week</h3><p>None.</p>")
                    + (f"<p style='color:#b54708'>Auto-heal is paused on: {esc(', '.join(paused))} (Settings &gt; Auto-heal).</p>" if paused else ""))
    html = f"""<div style="font-family:Segoe UI,Arial,sans-serif;max-width:760px">
<h2 style="margin-bottom:0">{esc(customer)}: weekly health report</h2>
<div style="color:{col};font-weight:600;font-size:16px">Overall: {esc(r.overall)}</div>
<p>{esc(r.summary)}</p>
<h3>Recommended actions</h3><table {td}>{actions or '<tr><td>Nothing needed this week.</td></tr>'}</table>
<h3>Machines</h3><table {td}>{machines}</table>
<h3>Security</h3>{ul(r.security)}
<h3>This week's incidents</h3>{ul(r.this_weeks_incidents)}
<h3>Trends to watch</h3>{ul(r.trends_to_watch)}
{autofix_html}
<p style="color:#98a2b3;font-size:11px">AI-generated from Prometheus data: review before acting.</p></div>"""
    text = f"{customer} weekly report - overall: {r.overall}\n\n{r.summary}\n\nActions:\n" + "\n".join(
        f"- [{a.priority}] {a.machine}: {a.action} ({a.why})" for a in r.actions) + (
        f"\n\nAutomatic fixes this week: {len(runs)}\n" + "\n".join(f"- {x['machine']}: {x.get('fix_title', x['fix'])}" for x in runs))
    return f"Weekly report · {customer} · {r.overall}", html, text


def run(customer):
    data = gather(customer)
    report = ask_claude(SYSTEM, data, Report)
    if report is None:
        raise RuntimeError("Claude declined or stopped early")
    send_email(*render(customer, report))
    log.info("sent weekly report for %s", customer)
    try:
        import ad
        ad.weekly_email(customer)
    except Exception:
        log.exception("AD housekeeping email failed for %s", customer)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    failed = False
    for cust in (sys.argv[1:] or customers()):
        try:
            run(cust)
        except Exception:
            failed = True
            log.exception("report failed for %s", cust)
    sys.exit(1 if failed else 0)
