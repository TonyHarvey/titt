"""Ask the hub (hub 2.26.0): a chat page that answers questions from the hub's own data and can line up
basic tasks.

How it stays safe:
* The AI only sees monitoring data: machines, alerts, alert history, hub actions, and (for machines named in
  the question) the same snapshot and event summary the investigate page already sends. Nothing from
  Microsoft 365, Sophos, staff self-help reports, passwords or AD user lists. Failed sign-ins are sent as counts
  only.
* The AI can't run anything. It can only *suggest* tasks from ALLOWED (existing hub fixes) or "ignore this alert".
  The hub checks each suggestion (known fix, real machine of that customer, the fix's own parameter checks)
  and turns it into a button that opens the normal confirm page (/fix or /silence), with the exact
  commands and "Approve and run". So nothing runs until you press that button.
* History: the last 20 exchanges in STATE_DIR/chat.json (600). The last 6 go with each question so follow-ups work.
"""
import logging
import re
import time
from datetime import datetime
from typing import List
from zoneinfo import ZoneInfo

from pydantic import BaseModel

import actions as A
import cloudwatch as CW
from common import esc, event_summary, machine_snapshot, prom

log = logging.getLogger("chat")
STATE = "chat.json"
UK = ZoneInfo("Europe/London")
KEEP = 20
CONTEXT_TURNS = 6
MAX_MACHINES = 3

# Basic, reversible or read-only tasks the chat may suggest (each still needs Approve and run).
ALLOWED = ["restart-service", "disk-cleanup", "start-vm", "av-signatures", "defender-realtime", "refresh-updates",
           "repair-windows-update", "install-updates", "scan-updates", "restart-tonight", "run-monitoring-tasks",
           "resync-time", "dns-refresh", "gpupdate", "clear-print-queue", "repair-system-files", "stop-process",
           "force-ad-sync", "wake", "repair-textfile", "install-software", "find-software", "update-apps",
           "unlock-account", "disk-health", "network-check", "update-agent", "uninstall-program",
           "disable-app-service", "update-driver", "memory-test", "clear-event-logs", "fresh-start"]
PARAMS = {"restart-service": ["service"], "disk-cleanup": ["volume"], "start-vm": ["vm"], "stop-process": ["process"],
          "install-software": ["package"], "find-software": ["package"], "unlock-account": ["account"],
          "uninstall-program": ["program"], "disable-app-service": ["process"],
          "update-driver": ["driver"]}

SYSTEM = """You are the assistant built into a small IT support company's monitoring hub. The engineer asks about
their customers' networks (Windows PCs and servers, Hyper-V, domain controllers, Linux, network kit).

Rules:
- Answer only from the JSON data provided. If the data doesn't show something, say so plainly and say where in the
  hub to look (Machines > <name> > Health, Customer > Security, etc.). Never invent machines, alerts or numbers.
- Plain British English, short. Lead with the answer. Times are UK time. Use "-" bullet lines for lists.
- If the engineer asks you to do something, or a task would clearly fix what you found, suggest it in "actions".
  Only use fixes from "available_tasks", only on machines listed for that customer, with every parameter the task
  needs. You can't run anything yourself: the engineer approves each task on the next page, so never say a task is
  done. Say "press the button below to review it" instead.
- To stop an alert emailing, suggest kind "ignore" with the alert name, customer and machine (they pick how long).
- Programs: "installed_programs" (for machines asked about) and "programs" (when the question is about software)
  list what is installed, with "suggest_removing" reasons. To remove one, suggest task "uninstall-program" with the
  program's exact name as listed. Mention programs flagged "suggest_removing" when they're relevant.
- Blue screens: "blue_screen_analysis" lists each crash with the driver the hub found in the crash dump (culprit,
  maker, version, date, device) and the hub's own verdict. Name the driver and the likely reason (known problem
  driver, old driver, same driver on other PCs, signs of failing RAM/disk/heat, two security products clashing).
  Suggest "update-driver" with the culprit file name for a non-Microsoft driver, "memory-test" when it points at RAM,
  "disk-health" when it points at the disk.
- Logs: "recent_log_lines" (for machines asked about, when the hub keeps logs) are that machine's event log / journal
  warnings and errors from the last 24 hours, grouped with a count. Names and addresses are replaced with [user], [ip]
  and so on; sign-in events are counts only. Quote the provider and event id when they explain the problem.
- If nothing needs doing, return no actions. Never suggest more than 5.
"""


class Param(BaseModel):
    name: str
    value: str


class Suggestion(BaseModel):
    kind: str            # "fix" or "ignore"
    fix: str
    customer: str
    machine: str
    alertname: str
    params: List[Param]
    why: str


class Reply(BaseModel):
    answer: str
    actions: List[Suggestion]


# ------------------------------------------------------------------ data
def _fleet():
    rows = prom('max by (customer, instance, job, role) (up)')
    out = {}
    for l, v in rows:
        c = l.get("customer", "")
        if not c:
            continue
        inst = l.get("instance", "")
        out.setdefault(c, []).append({"machine": inst, "type": l.get("job", ""), "role": l.get("role", ""),
                                      "online": v == 1})
    boot = {(l.get("customer"), l.get("instance")): round(v, 1)
            for l, v in prom('(time() - windows_system_boot_time_timestamp) / 86400')}
    for c, ms in out.items():
        for m in ms:
            if (c, m["machine"]) in boot:
                m["days_since_restart"] = boot[(c, m["machine"])]
        ms.sort(key=lambda m: m["machine"])
    return out


def _alerts():
    import investigate_web as W
    out = []
    for l, a, start in W._active_alerts():
        out.append({"alert": l.get("alertname"), "customer": l.get("customer"), "machine": (l.get("instance") or "").split(":")[0],
                    "severity": l.get("severity"), "since": _uk(W.since_of(a, start)), "summary": (a or {}).get("summary", "")[:200]})
    return out[:60]


def _uk(iso):
    try:
        return datetime.fromisoformat(str(iso).replace("Z", "+00:00")).astimezone(UK).strftime("%a %d %b %H:%M")
    except ValueError:
        return ""


def _history(days=7):
    """Separate problems in the last days (episodes, so re-sends and restart re-fires aren't counted as more times)."""
    import noise
    rows = [{"customer": c, "machine": m, "alert": a, "times": v["n"], "last": v["last"], "summary": (v["summary"] or "")[:150]}
            for (c, a, m), v in noise.episode_counts(time.time() - days * 86400).items()]
    rows = sorted(rows, key=lambda a: -a["last"])[:80]
    for a in rows:
        a["last_started"] = datetime.fromtimestamp(a.pop("last"), UK).strftime("%a %d %b %H:%M")
    return rows


def _hub_actions():
    out = []
    for e in A.audit_tail(30):
        out.append({k: e.get(k) for k in ("time", "customer", "machine", "action", "fix", "stage", "result") if e.get(k)})
        if out[-1].get("result"):
            out[-1]["result"] = str(out[-1]["result"])[:200]
    return out


def _safe_events(ev):
    if isinstance(ev, dict) and ev.get("failed_logons_by_account"):
        ev = dict(ev)
        ev["failed_logons_total"] = sum(x.get("count", 0) for x in ev.pop("failed_logons_by_account"))
    return ev


def _machine_detail(cust, inst):
    d = {"customer": cust, "machine": inst}
    try:
        d["snapshot"] = machine_snapshot(cust, inst)
    except Exception as e:
        d["snapshot"] = f"unavailable: {e}"
    try:
        d["events_last_24h"] = _safe_events(event_summary(cust, inst))
    except Exception:
        pass
    sel = f'customer="{cust}",instance="{inst}"'
    boot = prom(f"windows_system_boot_time_timestamp{{{sel}}}")
    if boot:
        bt = boot[0][1]
        d["last_restart"] = datetime.fromtimestamp(bt, UK).strftime("%a %d %b %Y %H:%M")
        if time.time() - bt < 30 * 86400:
            try:
                d["events_in_24h_before_last_restart"] = _safe_events(event_summary(cust, inst, at=bt + 1800))
            except Exception:
                pass
    d["restarts_last_30_days"] = int(sum(v for _, v in prom(f"changes(windows_system_boot_time_timestamp{{{sel}}}[30d])")) or 0)
    crashes = prom(f"monitoring_bugcheck_30d{{{sel}}} > 0")
    if crashes:
        d["blue_screens_30d"] = {l.get("code"): int(v) for l, v in crashes}
        try:
            import bsod
            b = bsod.ai_summary(cust, inst)
            if b:
                d["blue_screen_analysis"] = b   # culprit drivers read from the crash dumps + the hub's verdict
        except Exception:
            pass
    pend = prom(f"monitoring_reboot_pending_reason{{{sel}}} == 1")
    if pend:
        d["restart_pending_because"] = [l.get("reason") for l, _ in pend]
    try:
        d["installed_programs"] = _program_list(cust, inst)
    except Exception:
        pass
    try:   # hub 2.67.1: where it's plugged in, and its last network test from the PC
        import sitemap
        w = sitemap.where(cust, inst)
        if w:
            d["plugged_into"] = w
        import nettest
        r = nettest.results(cust, inst)
        if r:
            last = r[0]
            d["last_network_test"] = {"when": datetime.fromtimestamp(last.get("at", 0), UK).strftime("%a %d %b %H:%M"),
                                      "verdict": last.get("verdict") or last.get("error")}
    except Exception:
        pass
    try:   # hub 2.62.0
        import log_insight
        ll = log_insight.ai_lines(cust, inst, minutes=24 * 60, limit=30)
        if ll:
            d["recent_log_lines"] = ll
    except Exception:
        pass
    return d


def _program_list(cust, inst=None, limit=300):
    """Installed programs for the AI: names (exact, for uninstall-program), versions, where, and removal hints."""
    import docs
    import software
    out = []
    for n, e in sorted(software.programs(cust, inst).items(), key=lambda kv: kv[0].lower()):
        if n.startswith(docs.NOISE_SW):
            continue
        r = {"name": n, "version": ", ".join(sorted(e["versions"]))[:40]}
        if not inst:
            r["machines"] = sorted(m.split(":")[0] for m in e["machines"])[:30]
        if software.suggestion(n):
            r["suggest_removing"] = software.suggestion(n)
        if software.protected(n):
            r["hub_keeps_it"] = True
        out.append(r)
    return out[:limit]


SOFTWARE_WORDS = re.compile(r"(?i)\b(programs?|apps?|applications?|software|install(ed|s)?|uninstall\w*|remov\w*|antivirus|teamviewer|anydesk|bloat\w*)\b")


def _mentioned(text, fleet):
    t = text.upper()
    hits = []
    for c, ms in fleet.items():
        for m in ms:
            name = m["machine"].split(":")[0]
            if len(name) >= 3 and re.search(r"(?<![A-Z0-9-])" + re.escape(name.upper()) + r"(?![A-Z0-9-])", t):
                hits.append((c, name))
    return hits[:MAX_MACHINES]


def _tasks():
    import fixes
    return [{"task": f, "what": fixes.FIXES[f][0], "details": fixes.FIXES[f][1][:300], "parameters": PARAMS.get(f, [])}
            for f in ALLOWED if f in fixes.FIXES]


def _incidents():
    """hub 2.67.1: alerts that started together at one office, with the likely cause (incidents.py)."""
    try:
        import incidents
        return [{"office": f"{i['customer']} {incidents.site_title(i['site'])}",
                 "started": datetime.fromtimestamp(i["start"], UK).strftime("%a %d %b %H:%M"),
                 "ongoing": not i.get("end"),
                 "minutes": round(((i.get("end") or time.time()) - i["start"]) / 60),
                 "likely_cause": incidents.cause_text(i),
                 "alerts": [m["summary"] + (f" (held back: {m['held']})" if m.get("held") else "") for m in i["members"]][:15]}
                for i in incidents.recent(days=7)[:10]]
    except Exception:
        return []


def _network(fleet):
    """hub 2.67.1: internet, VPN, router, switch and phone system status per office (common.network_snapshot)."""
    try:
        from common import network_snapshot
        out = {}
        for c in fleet:
            snap = network_snapshot(c)
            if snap and (snap.get("sites") or snap.get("switches")):
                out[c] = snap
        return out
    except Exception:
        return {}


def gather(question, turns):
    fleet = _fleet()
    recent = " ".join(t["q"] + " " + t.get("a", "") for t in turns[-2:])
    named = _mentioned(question, fleet) or _mentioned(recent, fleet)
    data = {"now_uk": datetime.now(UK).strftime("%a %d %b %Y %H:%M"),
            "customers_and_machines": fleet,
            "alerts_firing_now": _alerts(),
            "alerts_last_7_days": _history(),
            "recent_hub_actions": _hub_actions(),
            "incidents_last_7_days": _incidents(),
            "network": _network(fleet),
            "available_tasks": _tasks()}
    if named:
        data["machine_details"] = [_machine_detail(c, m) for c, m in named]
    if SOFTWARE_WORDS.search(question) and not named:
        try:
            data["programs"] = {c: _program_list(c) for c in fleet}
        except Exception:
            pass
    if turns:
        data["earlier_in_this_chat"] = [{"engineer": t["q"], "you": t.get("a", "")[:1500]} for t in turns[-CONTEXT_TURNS:]]
    data["question"] = question
    return data


# ------------------------------------------------------------------ suggestions -> confirm links
def _machines_of(cust):
    return {l.get("instance", "").split(":")[0].upper(): l.get("instance", "")
            for l, _ in prom(f'group by (instance) (up{{customer="{cust}",job="windows"}})')}


def checked(sugs, customers):
    """Keep only suggestions the hub can actually offer; returns [{title, why, link}] and notes on dropped ones."""
    import fixes
    out, notes = [], []
    for s in sugs[:5]:
        cust = s.customer if s.customer in customers else ""
        if not cust:
            notes.append(f"skipped a suggestion for unknown customer '{s.customer}'")
            continue
        ms = _machines_of(cust)
        inst = ms.get((s.machine or "").split(":")[0].upper())
        if s.kind == "ignore":
            an = s.alertname.strip()
            if not re.fullmatch(r"[A-Za-z0-9_]{2,80}", an):
                notes.append("skipped an ignore suggestion without a valid alert name")
                continue
            m = {"alertname": an, "customer": cust}
            if s.machine:
                if not inst:
                    notes.append(f"skipped: {s.machine} isn't a machine of {cust}")
                    continue
                m["instance"] = inst
            out.append({"title": f"Ignore {an}" + (f" on {inst}" if inst else f" for {cust}"), "why": s.why,
                        "link": f"/silence?t={fixes.sign({'s': m}, days=1)}"})
            continue
        if s.fix not in ALLOWED or s.fix not in fixes.FIXES:
            notes.append(f"'{s.fix}' isn't a task the chat can offer (look on the machine's Fix tab)")
            continue
        if not inst:
            notes.append(f"skipped {s.fix}: {s.machine or '(no machine)'} isn't a Windows machine of {cust}")
            continue
        want = PARAMS.get(s.fix, [])
        params = {p.name: p.value.strip() for p in s.params if p.name in want and 0 < len(p.value.strip()) <= 200}
        if set(params) != set(want):
            notes.append(f"skipped {s.fix} on {inst}: missing {', '.join(set(want) - set(params))}")
            continue
        if s.fix == "uninstall-program":
            import software
            if params.get("program") not in software.programs(cust, inst):
                notes.append(f"skipped uninstalling '{params.get('program')}': {inst} doesn't list a program by exactly that name")
                continue
        try:
            fixes.preview(s.fix, params)     # the fix's own checks (names, volumes, protected processes...)
        except Exception as e:
            notes.append(f"skipped {s.fix} on {inst}: {e}")
            continue
        out.append({"title": f"{fixes.title(s.fix, params)} on {inst}", "why": s.why,
                    "link": f"/fix?t={fixes.sign({'c': cust, 'm': inst, 'f': s.fix, 'p': params}, days=1)}"})
    return out, notes


# ------------------------------------------------------------------ chat
def turns():
    return CW.load(STATE).get("turns", [])


def clear():
    CW.save(STATE, {"turns": []}, secret=True)


def ask(question, customers):
    from common import AIQuotaError, ask_claude
    question = " ".join(str(question).split())[:1000]
    if not question:
        raise A.ActionError("Type a question first.")
    hist = turns()
    t0 = time.time()
    entry = {"at": t0, "q": question}
    try:
        reply = ask_claude(SYSTEM, gather(question, hist), Reply)
    except AIQuotaError as e:
        entry["error"] = str(e)
        reply = None
    except Exception as e:
        log.exception("chat failed")
        entry["error"] = f"The AI didn't answer: {str(e)[:300]}"
        reply = None
    if reply is not None:
        acts, notes = checked(reply.actions or [], customers)
        entry.update(a=reply.answer.strip(), actions=acts, notes=notes)
    elif "error" not in entry:
        entry["error"] = "The AI declined to answer that."
    entry["secs"] = round(time.time() - t0, 1)
    hist.append(entry)
    CW.save(STATE, {"turns": hist[-KEEP:]}, secret=True)
    return entry


def _fmt(text):
    """Escape, then turn '- ' lines into a list and **bold** into <b>."""
    out, in_list = [], False
    for line in esc(text).splitlines():
        line = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", line)
        if re.match(r"^\s*[-*•] ", line):
            if not in_list:
                out.append("<ul>")
                in_list = True
            out.append("<li>" + re.sub(r"^\s*[-*•] ", "", line) + "</li>")
            continue
        if in_list:
            out.append("</ul>")
            in_list = False
        out.append(line + "<br>" if line.strip() else "<br>")
    if in_list:
        out.append("</ul>")
    return "".join(out)


def examples():
    """Example questions that name this hub's own customers and machines (not ones baked into the code)."""
    cust, server, pc = "", "", ""
    try:
        import investigate_web as W
        ms = W.machines_cached()
        cust = W.cust_label(ms[0][0]) if ms else ""
        names = [i.split(":")[0] for _, i in ms]
        server = next((n for n in names if any(k in n.upper() for k in ("DC", "SRV", "SERVER"))), names[0] if names else "")
        pc = next((n for n in names if n != server), "")
    except Exception:
        pass
    out = [f"What's wrong at {cust} this week?" if cust else "What's wrong this week?",
           f"Why did {server} restart?" if server else "Which machine restarted last?",
           "Which machines need a restart?",
           f"Clear the print queue on {pc}" if pc else "Which PCs are low on disk space?",
           "Which alerts keep coming back?"]
    return out


def page(csrf, msg=""):
    from common import CFG
    hs = []
    for t in turns():
        when = datetime.fromtimestamp(t["at"], UK).strftime("%d %b %H:%M")
        body = (f"<div class='notice err'>{esc(t['error'])}</div>" if t.get("error") else f"<div>{_fmt(t.get('a', ''))}</div>")
        acts = "".join(f"<div style='margin:6px 0'><a class=btn href='{esc(a['link'])}'>{esc(a['title'])}</a>"
                       f" <span class=muted>{esc(a.get('why', ''))}</span></div>" for a in t.get("actions", []))
        notes = "".join(f"<div class=muted style='font-size:12px'>({esc(n)})</div>" for n in t.get("notes", []))
        hs.append(f"<div class=card><div class=muted style='font-size:12px'>{when}</div><p><b>{esc(t['q'])}</b></p>{body}"
                  + (f"<div style='margin-top:8px'>{acts}<div class=muted style='font-size:12px'>Each button opens the "
                     f"usual confirm page with the exact commands. Links last 24 hours.</div></div>" if acts else "")
                  + notes + "</div>")
    ex = "".join(f"<button type=button class=sec style='margin:2px' onclick=\"var q=document.getElementById('q');q.value=this.textContent;q.focus()\">{esc(e)}</button>"
                 for e in examples())
    prov = "Gemini" if CFG["PROVIDER"] == "gemini" else "Claude"
    form = (f"<div class=card><form method=post action=/actions/chat onsubmit=\"this.querySelector('button[type=submit]').disabled=true;"
            f"this.querySelector('button[type=submit]').textContent='Thinking (up to a minute)...'\">"
            f"<input type=hidden name=csrf value='{csrf}'><input type=hidden name=op value=ask>"
            f"<textarea id=q name=q rows=2 style='width:100%' placeholder='Ask about any customer or machine, or ask for a task' autofocus></textarea>"
            f"<div style='margin-top:6px'><button type=submit>Ask</button></div></form>"
            f"<div style='margin-top:8px'>{ex}</div>"
            f"<p class=muted style='font-size:12px'>Answers come from {prov} using the hub's monitoring data only (no Microsoft 365, "
            f"Sophos, staff reports or passwords). It can suggest tasks but never runs them: you approve each one.</p></div>")
    clear_btn = (f"<form method=post action=/actions/chat style='margin-top:8px'><input type=hidden name=csrf value='{csrf}'>"
                 f"<input type=hidden name=op value=clear><button class=sec>Clear the conversation</button></form>") if hs else ""
    note = f"<div class=notice>{esc(msg)}</div>" if msg else ""
    return ("<h1>Ask the hub</h1><p class=sub>Questions about your customers' networks, and basic tasks.</p>" + note
            + "".join(hs) + form + clear_btn
            + ("<script>window.scrollTo(0, document.body.scrollHeight)</script>" if hs else ""))
