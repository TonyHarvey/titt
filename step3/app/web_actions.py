"""Fixes, silences, reports, CVEs, live checks, quick fixes, patch-night cards and the actions page.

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


# ------------------------------------------------------- fixes / silences
def fix_page(token, result=None, error=None):
    import fixes
    d = fixes.verify(token)
    if "f" not in d:
        raise fixes.A.ActionError("This link is not a fix link.")
    cust, inst, fix, params = d["c"], d["m"], d["f"], d.get("p", {})
    name, desc, _ = fixes.FIXES[fix]
    h = [f"<h1>{esc(fixes.title(fix, params))}</h1><p class=sub>{esc(cust)} / {esc(inst)}</p>"]
    if result is not None:
        h.append(f"<div class=notice><b>Done.</b></div><div class=card><h2>Result</h2><pre style='white-space:pre-wrap'>{esc(result)}</pre></div>")
    elif error is not None:
        h.append(f"<div class='notice err'><b>It didn't work:</b> {esc(error)}</div>")
    else:
        h.append(f"""<div class=card><p>{esc(desc)}</p>
<details><summary class=muted>Exact commands that will run</summary><pre style='white-space:pre-wrap;font-size:12px'>{esc(fixes.preview(fix, params))}</pre></details>
<form method=post action=/fix style="margin-top:14px"><input type=hidden name=t value="{esc(token)}"><input type=hidden name=csrf value="{CSRF}">
<button>Approve and run</button></form>
<p class=muted>Runs once on {esc(inst)} as the monitoring service account. Logged and emailed.</p></div>""")
    h.append(f"<p><a href='/machine?m={esc(cust)}%7C{esc(inst)}'>Open {esc(inst)}</a> · <a href='/'>Overview</a></p>")
    return "".join(h)


def silence_page(token):
    import fixes
    d = fixes.verify(token)
    if "s" not in d:
        raise fixes.A.ActionError("This link is not an ignore link.")
    m = d["s"]
    rows = "".join(f"<tr><td>{esc(k)}</td><td><b>{esc(v)}</b></td></tr>" for k, v in m.items())
    opts = "".join(f"<option value={v}{' selected' if v == '168' else ''}>{t}</option>" for v, t in DURATIONS)
    return f"""<h1>Ignore an alert</h1><p class=sub>Stops emails and hides it from the Overview while it's ignored. You can undo this any time.</p>
<div class=card><h2>Alerts matching</h2><table>{rows}</table>
<form class=f method=post action=/silence style="margin-top:14px"><input type=hidden name=t value="{esc(token)}"><input type=hidden name=csrf value="{CSRF}">
<label class=fl>For<select name=hours>{opts}</select></label>
<label class=fl>Why (optional)<input name=comment placeholder="e.g. VM intentionally off"></label>
<button>Ignore</button></form></div>"""


def silences_page(msg=""):
    import noise
    h = ["<h1>Ignored alerts</h1><p class=sub>Alerts you've chosen to ignore (Alertmanager silences).</p>",
         f"<div class=notice>{esc(msg)}</div>" if msg else "", "<div class=card>"]
    try:
        sil = noise.active_silences()
    except Exception as e:
        return "".join(h) + f"<div class='notice err'>Couldn't reach Alertmanager: {esc(e)}</div></div>"
    if not sil:
        h.append("<div class=empty>Nothing is being ignored.</div>")
    for x in sil:
        what = " · ".join(f"{esc(m['name'])}={'~' if m.get('isRegex') else ''}{esc(m['value'])}" for m in x.get("matchers", []))
        ends = uk_text(x.get("endsAt"))
        h.append(f"""<div class=alert><div class=what><b>{what}</b><div class=muted>{esc(x.get('comment'))} · by {esc(x.get('createdBy'))}
 · until {esc('forever' if (x.get('endsAt') or '')[:4] > '2035' else ends)}</div></div>
<form method=post action=/silences/expire><input type=hidden name=id value="{esc(x.get('id'))}"><input type=hidden name=csrf value="{CSRF}">
<button class=sec>Stop ignoring</button></form></div>""")
    return "".join(h) + "</div>"


def reports_page():
    import monthly_report as R
    files = R.list_reports()
    items = "".join(f"<div class=alert><div class=what><b>{esc(f[:-4])}</b></div><a href='/reports/file?name={esc(f)}'>Download PDF</a></div>"
                    for f in files) or "<div class=empty>No reports yet. The first one is made on the 1st of next month.</div>"
    return ("<h1>Monthly reports</h1><p class=sub>Customer-ready PDF health reports, made on the 1st of each month "
            "and emailed to you.</p><div class=card>" + items + "</div>")


def cve_page(cve):
    import re
    from vuln_watch import assess, customers, kev_entries, nvd_entry, record
    cve = cve.strip().upper()
    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
        return "<p>Enter a CVE id like CVE-2026-142748.</p>"
    kev = {e["cveID"]: e for e in kev_entries()}
    entry = {**nvd_entry(cve), **kev.get(cve, {}), "in_cisa_kev": cve in kev}
    h = [f"<div class=card><h2>{esc(cve)} "
         + ("<span class='badge bad'>actively exploited</span>" if entry["in_cisa_kev"] else "<span class=badge>not in CISA exploited list</span>")
         + f"</h2><p>{esc(entry.get('shortDescription'))}</p><p class=muted>CVSS {esc(entry.get('cvss'))}</p></div><div class=card>"]
    for cust in customers():
        found = assess(cust, [entry])
        if not found:
            h.append(f"<h3>{esc(cust)} <span class='badge ok'>not affected</span></h3><p class=muted>Based on current inventory.</p>")
            continue
        record(cust, found, [entry])
        for f in found:
            h.append(f"<h3>{esc(cust)} <span class='badge bad'>{esc(f.urgency)}</span> <span class='badge warn'>{esc(f.status)}</span></h3>"
                     f"<p><b>Machines:</b> {esc(', '.join(f.affected_machines))}</p>"
                     f"<p>{esc(f.why_affected)}</p>{ul(f.action)}")
    h.append("<p class=muted>AI-generated assessment: verify before acting.</p></div>")
    return "".join(h)


def recent_security(cust):
    """Findings from the daily vulnerability watch (last 120 days) for one customer: fixed or not, exposure window,
    compromise check (exposure.py)."""
    try:
        import exposure
        from vuln_watch import recent_findings
        rows = recent_findings(cust, days=120)
    except Exception as e:
        return f"<div class='notice err'>Couldn't load recent findings: {esc(e)}</div>"
    h = ["<div class=card><h2>Exploited vulnerabilities found (last 120 days)</h2>"]
    if not rows:
        h.append("<div class=empty>No exploited vulnerabilities found on your machines. The check runs every morning.</div>")
    for f in sorted(rows, key=lambda r: -r.get("updated", 0)):
        try:
            h.append(exposure.render(cust, f, CSRF))
        except Exception:
            logging.exception("exposure render failed")
            h.append(f"<div class=alert><div class=what><b>{esc(f.get('cve'))}</b> · {esc(', '.join(f.get('affected_machines') or []))}"
                     f"<div class=muted>{esc(f.get('why_affected', ''))}</div></div><span class=when>{esc(f.get('status', ''))}</span></div>")
    h.append("<p class=muted>Fix dates come from the installed-update list on each machine. The exposure window runs from the day "
             "CISA listed it as actively exploited to the day the fix went on. AI-assisted assessment: verify before acting.</p>")
    return "".join(h) + "</div>"


def result_page(q):
    cust, inst = q["m"].split("|", 1)
    window = q.get("w", "1h")
    if window not in WINDOWS:
        window = "1h"
    from investigate import _window_secs
    start = parse_when(q["t"].replace("T", " "))
    end = start + _window_secs(window)
    data, f = investigate(cust, inst, end, window, use_ai=q.get("ai") == "1")
    cores = data.get("cpu_cores")
    split = ", ".join(f"{k} {v}%" for k, v in data.get("cpu_pct_by_mode", {}).items())
    h = [f"<h2>{esc(cust)} / {esc(inst)}</h2><div class=kpis>",
         kpi("CPU average", f"{data.get('cpu_pct_avg')}%", tone(data.get("cpu_pct_avg"), 70, 90)),
         kpi("CPU peak", f"{data.get('cpu_pct_peak')}%", tone(data.get("cpu_pct_peak"), 85, 98)),
         kpi("Cores", cores and int(cores))]
    if "host_cpu_pct_incl_vms_avg" in data:
        h.append(kpi("Host incl. VMs", f"{data['host_cpu_pct_incl_vms_avg']}%", tone(data["host_cpu_pct_incl_vms_avg"], 70, 90)))
    h.append(f"</div><div class=card>{chart(data['_cpu_series'], start, end)}<p class=muted>CPU split: {esc(split)}</p></div>")
    if f:
        h += ["<div class='card ai'><h3>What happened</h3>", f"<p>{esc(f.summary)}</p>",
              "<h3>Main culprits</h3>", ul(f.main_culprits),
              "<h3>Likely causes</h3>", ul(f.likely_causes),
              "<h3>How to confirm</h3>", ul(f.how_to_confirm),
              "<h3>Fix</h3>", ul(f.fixes), "<h3>Prevent</h3>", ul(f.prevent),
              "<p class=muted>AI-generated: review before acting.</p></div>"]
    elif data.get("ai_error"):
        h.append(f"<div class='notice err'>AI analysis failed: {esc(data['ai_error'])}</div>")
    h.append("<div class=card>")
    h.append("<h3 style='margin-top:0'>Top processes (average over window)</h3>")
    if "top_processes_cores_avg" in data:
        h.append(bars(data["top_processes_cores_avg"], cores))
        h.append("<h3>Top processes (peak)</h3>" + bars(data["top_processes_cores_peak"], cores))
    else:
        h.append("<p><b>Not collected.</b> Enable the windows_exporter <code>process</code> collector on this machine.</p>")
    if "vm_cpu_cores_avg" in data:
        h.append("<h3>CPU per VM (average)</h3>" + bars(data["vm_cpu_cores_avg"], cores))
        h.append("<h3>CPU per VM (peak)</h3>" + bars(data["vm_cpu_cores_peak"], cores))
    h.append(f"<h3>Memory</h3><p>Lowest free: {esc(data.get('memory_free_pct_min'))}% of "
             f"{esc(data.get('memory_total_gb'))} GB · commit used: {esc(data.get('memory_committed_pct_of_limit_avg'))}% "
             f"· hard page faults: {esc(data.get('hard_page_faults_reads_per_sec_avg'))}/s</p>")
    if data.get("top_processes_memory_gb_peak"):
        h.append("<table>" + "".join(f"<tr><td>{esc(k)}</td><td>{v} GB</td></tr>"
                                     for k, v in data["top_processes_memory_gb_peak"].items()) + "</table>")
    h.append("<h3>Disks</h3>" + table(data.get("disks"), ["busy_pct_avg", "busy_pct_peak", "read_latency_ms_avg",
             "write_latency_ms_avg", "read_mb_s_avg", "write_mb_s_avg", "queue_avg", "free_gb_end", "free_gb_change_in_window"]))
    if data.get("top_processes_io_mb_s_avg"):
        h.append("<p><b>Top processes by disk/network I/O (MB/s):</b> " + esc(", ".join(
            f"{k} {v}" for k, v in data["top_processes_io_mb_s_avg"].items())) + "</p>")
    h.append("<h3>Network</h3>" + table(data.get("network"), ["in_mbit_s_avg", "out_mbit_s_avg",
             "utilisation_pct_peak", "errors_and_discards"]))
    h.append("<h3>Services and restarts</h3>"
             f"<p><b>Restarted during window:</b> {'YES' if data.get('restarted_in_window') else 'no'}</p>"
             f"<p><b>Services that started/stopped:</b> {esc(', '.join(data.get('services_that_changed_state') or []) or 'none')}</p>"
             f"<p><b>Automatic services not running at end:</b> {esc(', '.join(data.get('auto_services_not_running_at_end') or []) or 'none')}</p>")
    ev = data.get("event_log_24h_before_end")
    h.append("<h3>Event log (24 hours up to the end of the window)</h3>")
    if isinstance(ev, dict):
        if ev.get("notable_event_counts"):
            h.append("<p><b>Notable:</b> " + esc(", ".join(f"{k.replace('_', ' ')} x{v}" for k, v in ev["notable_event_counts"].items())) + "</p>")
        if ev.get("failed_logons_by_account"):
            h.append("<p><b>Failed logons:</b> " + esc(", ".join(f"{x['account']} from {x['from'] or '?'} x{x['count']}" for x in ev["failed_logons_by_account"])) + "</p>")
        rows = "".join(f"<tr><td>{esc(e['count'])}</td><td>{esc(e['log'])}</td><td>{esc(e['source'])} {esc(e['event_id'])}</td><td>{esc(e['latest_message'])}</td></tr>"
                       for e in ev.get("errors_by_source", []))
        h.append(f"<table><tr><th>count</th><th>log</th><th>source / id</th><th>latest message</th></tr>{rows}</table>" if rows else "<p class=muted>No errors.</p>")
    else:
        h.append(f"<p class=muted>{esc(ev)}</p>")
    h.append("</div>")
    return "".join(h)


def live_result(job):
    """None = unknown job, "" = still running, else the finished HTML."""
    with LIVE_LOCK:
        j = LIVE_JOBS.get(job)
        return None if not j else (j["html"] if j["done"] else "")


def live_page(q):
    sel = q.get("m", "")
    job = q.get("job", "")
    with LIVE_LOCK:
        j = LIVE_JOBS.get(job) if re.fullmatch(r"[\w-]{8,40}", job) else None
        if j and j["sel"] != sel:
            j = None
        if j and j["done"]:
            return j["html"]
        if not j:
            now = time.time()
            for k in [k for k, v in LIVE_JOBS.items() if now - v["at"] > LIVE_KEEP]:
                LIVE_JOBS.pop(k, None)
            job = secrets.token_urlsafe(12)
            j = LIVE_JOBS[job] = {"at": now, "sel": sel, "done": False, "html": ""}
            threading.Thread(target=_live_job, args=(job, dict(q)), daemon=True, name="live-check").start()
    inst = sel.split("|", 1)[-1]
    took = "about 90 seconds" if q.get("s") == "60" else "about 30 seconds"
    return f"""<div class=card id=livejob><h2>Live check</h2><p><b>Checking {esc(inst)}…</b> This usually takes {took}
<span class=muted id=livesec></span>. The result appears here by itself; you can leave this page and come back.</p></div>
<script>(function(){{
  var job={json.dumps(job)},t0=Date.now()-{int((time.time() - j["at"]) * 1000)},tries=0;
  try{{var u=new URL(location.href);if(u.searchParams.get('job')!==job){{u.searchParams.set('job',job);history.replaceState(null,'',u.toString());}}}}catch(e){{}}
  function tick(){{var e=document.getElementById('livesec');if(e)e.textContent='('+Math.round((Date.now()-t0)/1000)+' s so far)';}}
  function poll(){{
    tick();
    fetch('/live-result?job='+encodeURIComponent(job),{{credentials:'same-origin',cache:'no-store'}}).then(function(r){{
      if(r.status===200)return r.text().then(function(h){{var d=document.getElementById('livejob');if(d)d.outerHTML=h;}});
      if(r.status===404){{location.reload();return;}}
      setTimeout(poll,3000);
    }}).catch(function(){{if(++tries<200)setTimeout(poll,5000);}});
  }}
  setInterval(tick,1000);setTimeout(poll,3000);
}})();</script>"""


def _live_html(q):
    import diagnostics as D
    sel = q.get("m", "")
    cust, inst = sel.split("|", 1)
    question = q.get("q", "").strip()[:500]
    hid = f"<input type=hidden name=m value='{esc(sel)}'><input type=hidden name=csrf value='{CSRF}'>"

    def stop_form(proc):
        import fixes
        if not proc or str(proc).lower() in ("idle", "_total") or str(proc).lower() in fixes.NEVER_STOP:
            return ""
        return (f"<form method=post action=/actions/fix onsubmit=\"return confirm('Stop every {esc(proc)} process on {esc(inst)}? Unsaved work in it is lost.')\">"
                f"{hid}<input type=hidden name=back value=health><input type=hidden name=fix value=stop-process><input type=hidden name=process value='{esc(proc)}'>"
                f"<button class=sec style='min-height:30px;padding:4px 10px;font-size:13px'>Stop</button></form>")
    sq = "60" if q.get("s") == "60" else "3"
    h = [f"<p class=muted>Collected {datetime.now(UK):%H:%M:%S}. <a href='/machine?m={esc(sel)}&tab=health&live=1&ai=1&s={sq}'>Run again</a></p>"]
    sample = 60 if q.get("s") == "60" else 3
    snap = D.live_check(cust, inst, sample)
    h.append(D.render_verdict(snap))
    if q.get("ai") == "1" or question:
        try:
            r = D.review(snap, question, D.hub_context(cust, inst))
            if r:
                import chat
                sugs = [chat.Suggestion(kind="fix", fix=a.task, customer=cust, machine=inst, alertname="",
                                        params=[chat.Param(name=p.name, value=p.value) for p in a.params], why=a.why)
                        for a in (r.actions or [])[:4]]
                try:
                    btns, notes = chat.checked(sugs, [cust])
                except Exception:
                    logging.exception("live check actions")
                    btns, notes = [], []
                h.append(D.render_review(r, question, btns, notes))
        except Exception as e:
            h.append(f"<div class='notice err'>AI review failed: {esc(e)}</div>")
    h.append(D.render(snap, stop_form))
    return "".join(h)


def quick_fixes(cust, inst, role, hid):
    try:
        vols = sorted({l["volume"] for l, _ in prom(f'windows_logical_disk_size_bytes{{customer="{cust}",instance="{inst}",{HV}}}')})
    except Exception:
        vols = []
    vols = vols or ["C:"]
    vm = ("<form class=f method=post action=/actions/fix>" + hid +
          "<input type=hidden name=fix value=start-vm><label class=fl>Start a VM<input name=vm placeholder='VM name'></label>"
          "<button class=sec>Start VM</button></form>") if role == "hyperv-host" else ""
    return f"""<h3>Quick fixes</h3>
<form class=f method=post action=/actions/fix>{hid}<input type=hidden name=fix value=restart-service>
<label class=fl>Restart a service<input name=service placeholder="e.g. Spooler"></label><button class=sec>Restart service</button></form>
<form class=f method=post action=/actions/fix style="margin-top:10px">{hid}<input type=hidden name=fix value=disk-cleanup>
<label class=fl>Free up disk space<select name=volume>{''.join(f'<option>{esc(v)}</option>' for v in vols)}</select></label><button class=sec>Clean up</button></form>
<form class=f method=post action=/actions/fix style="margin-top:10px">{hid}<input type=hidden name=fix value=repair-disk>
<label class=fl>Repair disk errors (chkdsk at 03:00 restart)<select name=volume>{''.join(f'<option>{esc(v)}</option>' for v in vols)}</select></label><button class=sec>Repair</button></form>
<div style="margin-top:10px">{vm}</div>
<form class=f method=post action=/actions/fix style="margin-top:10px">{hid}
<label class=fl>Install software (winget ID, or part of a name then Find)<input name=package list=wgpk placeholder="e.g. Google.Chrome"></label>
<datalist id=wgpk>{''.join(f"<option value='{i}'>{n}</option>" for i, n in __import__('software').COMMON)}</datalist>
<button class=sec name=fix value=find-software>Find</button><button class=sec name=fix value=install-software>Install</button></form>
<div style="display:flex;flex-wrap:wrap;gap:8px;margin-top:10px">
<form method=post action=/actions/fix>{hid}<input type=hidden name=fix value=update-apps><button class=sec>Update all apps</button></form>
<form method=post action=/actions/fix>{hid}<input type=hidden name=fix value=disk-health><button class=sec>Disk health check</button></form>
<form method=get action=/admins><input type=hidden name=m value='{esc(cust)}|{esc(inst)}'><button class=sec>Local administrators</button></form>
<form method=post action=/actions/fix>{hid}<input type=hidden name=fix value=av-signatures><button class=sec>Update antivirus definitions</button></form>
<form method=post action=/actions/fix>{hid}<input type=hidden name=fix value=repair-windows-update><button class=sec>Repair Windows Update</button></form>
<form method=post action=/actions/fix>{hid}<input type=hidden name=fix value=run-monitoring-tasks><button class=sec>Restart the monitoring scripts</button></form>
{''.join(f"<form method=post action=/actions/fix>{hid}<input type=hidden name=fix value={f}><button class=sec>{t}</button></form>" for f, t in (
    ("resync-time", "Resync the clock"), ("dns-refresh", "Flush and re-register DNS"), ("gpupdate", "Refresh Group Policy"),
    ("clear-print-queue", "Clear stuck print jobs"), ("repair-system-files", "Repair system files"), ("force-ad-sync", "Force AD replication (DCs)"),
    ("setup-wol", "Set up Wake-on-LAN"), ("update-agent", "Update the monitoring agent now"), ("disable-smb1-client", "Switch off SMBv1 client"), ("enable-bitlocker", "Turn on BitLocker"),
    ("repair-textfile", "Repair the monitoring data files")))}</div>
<p class=muted>Each fix runs once, straight away, and is logged and emailed.</p>"""


def patch_night_cards(only=None):
    import patch_night as P
    out = []
    try:
        with open(A_CONF()) as f:
            custs = sorted(__import__("json").load(f))
    except Exception:
        custs = []
    if only is not None:
        custs = [c for c in custs if c == only]
        if not custs:
            return "<div class='card empty'>Patch nights need this customer in remote.json (see REMOTE-UPDATES-GUIDE.md).</div>"
    for cust in custs:
        c = P.get_conf(cust)
        nxt = P.next_night(c) if c["enabled"] else None
        last = P.latest_run(cust)
        sel = lambda name, opts, cur: f"<select name={name}>" + "".join(
            f"<option value='{esc(v)}'{' selected' if v == cur else ''}>{esc(t)}</option>" for v, t in opts) + "</select>"
        status = (f"<span class='badge ok'>on</span> Next: <b>{nxt:%a %d %b at %H:%M}</b>" if nxt
                  else "<span class='badge mute'>off</span> Pick a night and tick <b>Enabled</b> to switch it on.")
        lastrun = ""
        if last:
            res = last.get("results", {})
            good = sum(1 for r in res.values() if r.get("state") == "done")
            lastrun = (f"<p class=muted>Last run {esc(last['date'])}: {esc(last['state'])}, {good} of {len(res)} servers OK"
                       + (f", skipped (offline): {esc(', '.join(last.get('offline') or []))}" if last.get("offline") else "") + "</p>")
        out.append(f"""<div class=card id=patch><h2>Patch night</h2><p>{status}</p>
<p class=muted>Installs updates on the servers first (restarting them if needed), then each Hyper-V host on its own.
Machines in the exclude list are never touched; PCs only get app updates (if ticked), never Windows updates or restarts. The two DCs are patched in separate waves. You get one summary email when it's finished.</p>
<form class=f method=post action=/actions/patchnight><input type=hidden name=back value=patch><input type=hidden name=c value="{esc(cust)}"><input type=hidden name=csrf value="{CSRF}">
<label class=fl>Week{sel('week', P.WEEKS.items(), c['week'])}</label>
<label class=fl>Day{sel('weekday', [(d, d) for d in P.DAYS], c['weekday'])}</label>
<label class=fl>Start at{sel('time', [(t, t) for t in P.TIMES], c['time'])}</label>
<label class=fl>Updates{sel('scope', [('Security', 'Security & critical'), ('All', 'All (no drivers)')], c['scope'])}</label>
<label class=chk><input type=checkbox name=apps value=1{' checked' if c.get('apps', True) else ''}> Also update apps on all machines, PCs included</label>
<label class=chk><input type=checkbox name=enabled value=1{' checked' if c['enabled'] else ''}> Enabled</label>
<button>Save</button></form>{lastrun}{fw_queue(cust)}</div>""")
    return "".join(out)


def fw_queue(cust):
    try:
        import firmware
        from urllib.parse import quote
        q = firmware.queued(cust)
    except Exception:
        return ""
    if not q:
        return ""
    return ("<p><b>Firmware queued for the next patch night:</b> " + ", ".join(
        f"<a href='/machine?m={quote(cust + '|' + m)}&tab=fix'>{esc(m)}</a>" for m in sorted(q)) + "</p>")


def actions_page(q, msg=""):
    import actions as A
    sel = q.get("m", "")
    opts = "".join(f'<option value="{esc(c)}|{esc(i)}" {"selected" if sel == f"{c}|{i}" else ""}>{esc(c)} / {esc(i)}</option>'
                   for c, i in machines())
    bad = msg and any(w in msg.lower() for w in ("fail", "block", "error", "denied", "expired", "can't", "cannot", "not ", "type the"))
    h = ["<h1>Updates &amp; restarts</h1><p class=sub>Install Windows updates and restart servers remotely. Every action is logged and emailed.</p>",
         f"<div class='notice{' err' if bad else ''}' style='white-space:pre-line'>{esc(msg)}</div>" if msg else "",
         f"<div class=card><form class=f method=get action=/actions style='grid-template-columns:1fr auto'><label class=fl>Machine<select name=m onchange='this.form.submit()'>{opts}</select></label> <button class=sec>Select</button></form></div>"]
    if sel:
        cust, inst = sel.split("|", 1)
        role = A.role(cust, inst)
        hid = f"<input type=hidden name=m value='{esc(sel)}'><input type=hidden name=csrf value='{CSRF}'>"
        try:
            rd = [l.get("id", "") for l, _ in prom(f'last_over_time(monitoring_remote_access_info{{customer="{cust.replace(chr(34), "")}",instance="{inst.replace(chr(34), "")}",tool="rustdesk"}}[90d])')]
        except Exception:
            rd = []
        rd = next((i for i in rd if re.fullmatch(r"\d{6,12}", i)), None)
        remote = (f" <a class=badge href='rustdesk://{rd}' title='Opens RustDesk on this computer (ID {rd})' style='margin-left:auto'>Remote control</a>"
                  if rd else " <span class=badge title='Appears once the machine runs agent 1.0.0+ with RustDesk installed' style='margin-left:auto'>Remote: no RustDesk ID yet</span>")
        h.append(f"<div class=card><h2 style='display:flex;align-items:center;gap:8px'>{esc(inst)} <span class=badge>{esc(role)}</span>{remote}</h2>")
        h.append(f"""<h3>Troubleshoot</h3><form class=f method=get action=/live><input type=hidden name=m value="{esc(sel)}">
<label class=fl>Question (optional)<input name=q placeholder="e.g. why are users saying it's slow?"></label>
<label class=chk><input type=checkbox name=ai value=1 checked> AI review</label><button>Live check</button></form>
<p class=muted>Looks at the machine right now: busiest processes, disk and memory pressure, services, errors, recent changes,
network and logons, and says in plain English what's wrong. Read-only. For "it's slow" complaints, watch it for 60 seconds
while it's being slow.</p>""")
        h.append(f"""<h3>Windows Update</h3><form class=f method=post action=/actions/update>{hid}
<label class=fl>Action<select name=mode><option value=Scan>Scan only (list what's missing)</option><option value=Install>Download and install</option></select></label>
<label class=fl>Which updates<select name=scope><option value=Security>Security &amp; critical updates</option><option value=All>All updates (no drivers)</option></select></label>
<label class=fl>Afterwards<select name=reboot><option value=Never>Don't restart</option><option value=IfRequired>Restart if required</option></select></label>
<button>Start</button></form>""")
        if role == "hyperv-host":
            if q.get("vms"):
                try:
                    vms = A.host_vms(cust, inst)
                    rows = "".join(f"<tr><td>{esc(v.get('Name'))}</td><td>{esc(v.get('State'))}</td><td>{esc(v.get('StopAction'))}</td><td>{esc(v.get('StartAction'))}</td></tr>" for v in vms)
                    h.append("<table><tr><th>VM</th><th>state</th><th>on host shutdown</th><th>on host start</th></tr>" + rows + "</table>"
                             "<p class=muted>Restarting the host stops these VMs using their 'on host shutdown' action and starts them again "
                             "if 'on host start' is Start/StartIfRunning.</p>")
                except Exception as e:
                    h.append(f"<p class=err>Couldn't list VMs: {esc(e)}</p>")
            else:
                h.append(f"<p><a href='/actions?m={esc(sel)}&vms=1'>Show this host's VMs and what happens to them on restart</a> <span class=muted>(check before restarting)</span></p>")
        h.append(quick_fixes(cust, inst, role, hid))
        blockers = A.restart_blockers(cust, inst)
        if blockers:
            h.append("<div class='notice err'><b>Restart currently blocked:</b> " + esc("; ".join(blockers)) + "</div>")
        h.append(f"""<h3>Restart</h3><form class=f method=post action=/actions/restart>{hid}
<label class=fl>When<select name=when><option value=now>Now (2-minute warning)</option>
{''.join(f'<option>{t}</option>' for t in ('19:00', '20:00', '21:00', '22:00', '23:00', '00:00', '01:00', '02:00', '03:00', '06:00'))}</select></label>
<label class=fl>Type {esc(inst.split(':')[0])} to confirm<input name=confirm autocomplete=off autocapitalize=characters></label>
<button class=danger>Restart</button></form>
<form method=post action=/actions/cancel style="margin-top:10px">{hid}<button class=sec>Cancel any pending restart</button></form></div>""")
    h.append(patch_night_cards())
    jobs = A.refresh_jobs()
    if jobs:
        rows = "".join(
            f"<tr><td>{esc(datetime.fromtimestamp(j['started'], UK).strftime('%d %b %H:%M'))}</td><td>{esc(j['machine'])}</td>"
            f"<td>{esc(j['mode'])} {esc(j['scope'])}</td><td><span class='badge {dict(done='ok', failed='bad').get(j.get('state'), '')}'>{esc(j.get('state'))}</span></td><td>{esc(j.get('step'))}"
            + (("<br><span class=muted>" + esc("; ".join(f"{u.get('title')}: {u.get('result')}" for u in j.get('updates') or [])) + "</span>") if j.get("updates") else "")
            + (f"<br><span class=err>{esc(j.get('error'))}</span>" if j.get("error") else "") + "</td></tr>"
            for j in jobs)
        h.append("<div class=card><h2>Update jobs</h2><table><tr><th>started</th><th>machine</th><th>job</th><th>state</th><th>progress</th></tr>" + rows + "</table>"
                 "<p class=muted>Refresh the page to update progress. You also get an email when each job finishes.</p></div>")
    log = A.audit_tail(25)
    if log:
        h.append("<div class=card><h2>Audit log</h2><table>" + "".join(
            f"<tr><td>{esc(e.get('time'))}</td><td>{esc(e.get('user', ''))}</td><td>{esc(e.get('machine'))}</td>"
            f"<td>{esc(e.get('action'))} {esc(e.get('stage'))}</td><td class=muted>{esc(e.get('when') or e.get('step') or e.get('result') or '')}</td></tr>"
            for e in log) + "</table></div>")
    return "".join(h)


# names from the other page modules, imported last so the modules can use each other's functions
from web_core import (  # noqa: E402
    A_CONF, CSRF, DURATIONS, HV, LIVE_JOBS, LIVE_KEEP,
    LIVE_LOCK, UK, WINDOWS, _live_job, bars, chart,
    customers, kpi, machines, table, tone, uk_text,
)
