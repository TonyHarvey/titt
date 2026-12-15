"""Vulnerability watch: new actively-exploited flaws vs what each customer runs.

Daily (systemd timer):   python vuln_watch.py
Check one CVE now:       python vuln_watch.py --cve CVE-2026-142748 [--email]

Sources: CISA Known Exploited Vulnerabilities (KEV) catalogue, NVD for CVE details.
Inventory: hub Prometheus (windows_exporter + nightly Write-Inventory.ps1 data).
Findings are saved for the weekly report and emailed when something is relevant.
"""
import argparse
import json
import logging
import os
import time
from collections import defaultdict
from typing import List, Literal

import requests
from pydantic import BaseModel

from common import AIQuotaError, ask_claude, esc, os_name, prom, send_email, ul

log = logging.getLogger("vuln-watch")
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/alert-assistant")
SEEN = os.path.join(STATE_DIR, "kev_seen.json")
FINDINGS = os.path.join(STATE_DIR, "vuln_findings.json")
DEFERRED = os.path.join(STATE_DIR, "vuln_deferred.json")
FIRST_RUN_DAYS = 45


class Finding(BaseModel):
    cve: str
    title: str
    affected_machines: List[str]
    why_affected: str
    status: Literal["exposed", "likely exposed", "patched or mitigated", "check needed"]
    action: List[str]
    urgency: Literal["act now", "this week", "next maintenance", "info"]
    fix_kbs: List[str]


class Assessment(BaseModel):
    findings: List[Finding]


SYSTEM = """You are a security analyst for a small managed IT provider. You get
(1) newly published, actively exploited vulnerabilities and (2) the inventory of
one customer's Windows machines: OS and build, roles (e.g. IIS), IIS sites,
.NET Framework, installed software and versions, installed KBs, PENDING
Windows updates and reboot-pending state.

Return a finding ONLY for vulnerabilities that plausibly affect this customer.
Skip products they don't run. For each:
- affected_machines: exact machine names.
- why_affected: the evidence (role/software/version/missing update).
- status: "patched or mitigated" if the fixing update is clearly installed and no
  reboot is pending; "exposed" if the product is present and the fix is pending or
  absent; "check needed" if the data can't tell.
- action: concrete steps (which update/KB, reboot, temporary mitigations such as
  restricting access, disabling a feature).
- urgency: internet-facing or server roles with remote code execution = act now.
- fix_kbs: the Windows update KB numbers (like "KB5034441") that fix it for these machines' OS builds, if you
  know them. Cumulative updates replace each other, so ALSO list any later cumulative update KB that appears in a
  machine's installed KBs and includes the fix. Empty for non-Windows software or if unsure.
Be precise; never claim a KB is installed unless it is in the data."""


def _load(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def _save(path, data):
    os.makedirs(STATE_DIR, exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=1)
    os.replace(tmp, path)


# ------------------------------------------------------------------ sources
def kev_entries():
    r = requests.get(KEV_URL, timeout=60)
    r.raise_for_status()
    return r.json()["vulnerabilities"]


def nvd_entry(cve):
    r = requests.get(NVD_URL, params={"cveId": cve}, timeout=60)
    r.raise_for_status()
    vulns = r.json().get("vulnerabilities", [])
    if not vulns:
        return {"cveID": cve, "shortDescription": "Not found in NVD yet."}
    c = vulns[0]["cve"]
    desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
    score = None
    for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        if c.get("metrics", {}).get(k):
            score = c["metrics"][k][0]["cvssData"].get("baseScore")
            break
    return {"cveID": cve, "shortDescription": desc, "cvss": score, "published": (c.get("published") or "")[:10],
            "references": [x["url"] for x in c.get("references", [])][:8]}


# ---------------------------------------------------------------- inventory
def inventory(customer):
    c = customer.replace('"', '\\"')
    sel = f'customer="{c}"'
    machines = defaultdict(dict)
    for l, _ in prom(f'up{{{sel},job="windows"}}'):
        machines[l["instance"]]["role"] = l.get("role")
    for l, _ in prom(f"windows_os_info{{{sel}}}"):
        machines[l["instance"]]["os"] = os_name(l)
    for l, _ in prom(f"monitoring_os_build_info{{{sel}}}"):
        machines[l["instance"]]["build"] = l.get("full_build")
    for l, _ in prom(f'windows_service_info{{{sel},service="W3SVC"}}'):
        machines[l["instance"]]["iis_installed"] = True
    for name, metric, key in (("roles", "monitoring_windows_role_info", "name"),
                              ("iis_sites", "monitoring_iis_site_info", "bindings"),
                              ("dotnet_framework", "monitoring_dotnet_framework_info", "version"),
                              ("pending_updates", "windows_update_pending_info", "title")):
        for l, _ in prom(f"{metric}{{{sel}}}"):
            machines[l["instance"]].setdefault(name, []).append(l.get(key))
    for l, v in prom(f"monitoring_reboot_pending{{{sel}}}"):
        machines[l["instance"]]["reboot_pending"] = bool(v)
    for l, _ in prom(f"monitoring_reboot_pending_reason{{{sel}}}"):
        machines[l["instance"]].setdefault("reboot_pending_why", []).append(l.get("reason"))
    for l, v in prom(f"(time() - windows_update_last_installation_success_timestamp_seconds{{{sel}}}) / 86400"):
        machines[l["instance"]]["days_since_updates_installed"] = round(v)
    kbs = defaultdict(list)
    for l, _ in prom(f"monitoring_hotfix_installed_timestamp_seconds{{{sel}}}"):
        kbs[l["instance"]].append(l.get("kb"))
    for m, k in kbs.items():
        machines[m]["installed_kbs"] = sorted(k)
    # software: "name version" -> machines, to keep the prompt small
    sw = defaultdict(list)
    for l, _ in prom(f"monitoring_software_info{{{sel}}}"):
        sw[f'{l.get("name")} {l.get("version")}'.strip()].append(l["instance"])
    have_inventory = bool(sw)
    return {"customer": customer, "machines": dict(machines),
            "software": {k: sorted(v) for k, v in sorted(sw.items())},
            "note": None if have_inventory else
            "Detailed software inventory not collected yet (agent step 4a not rolled out); judge from OS, IIS and pending updates."}


def customers():
    return sorted({l["customer"] for l, _ in prom('group by (customer) (up{job="windows"})')})


# ------------------------------------------------------------------ assess
def assess(customer, vulns):
    payload = {"vulnerabilities": [{k: v.get(k) for k in (
        "cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded", "shortDescription",
        "requiredAction", "knownRansomwareCampaignUse", "cvss", "references")} for v in vulns],
        "inventory": inventory(customer)}
    res = ask_claude(SYSTEM, payload, Assessment)
    if res is None:
        raise RuntimeError("AI declined or stopped early")
    return [f for f in res.findings if f.affected_machines]


def email_findings(customer, findings, source):
    order = {"act now": 0, "this week": 1, "next maintenance": 2, "info": 3}
    findings = sorted(findings, key=lambda f: order[f.urgency])
    colour = {"act now": "#b42318", "this week": "#c4320a", "next maintenance": "#b54708", "info": "#475467"}
    parts = [f"<div style='font-family:Segoe UI,Arial,sans-serif;max-width:760px'>"
             f"<h2>{esc(customer)}: security exposure ({esc(source)})</h2>"]
    for f in findings:
        parts.append(
            f"<div style='border-left:6px solid {colour[f.urgency]};padding:6px 12px;margin:14px 0;background:#f9fafb'>"
            f"<b>{esc(f.cve)}: {esc(f.title)}</b><br>"
            f"<span style='color:{colour[f.urgency]};font-weight:600'>{esc(f.urgency)}</span> · {esc(f.status)} · "
            f"machines: {esc(', '.join(f.affected_machines))}"
            f"<p>{esc(f.why_affected)}</p>{ul(f.action)}</div>")
    parts.append("<p style='color:#98a2b3;font-size:11px'>Sources: CISA KEV, NVD, your inventory. "
                 "AI-generated assessment: verify before acting.</p></div>")
    top = findings[0]
    subject = f"[SECURITY] {customer}: {top.cve} {top.urgency} ({len(findings)} finding{'s' if len(findings) > 1 else ''})"
    text = "\n\n".join(f"{f.cve} {f.title} [{f.urgency}, {f.status}] {', '.join(f.affected_machines)}\n{f.why_affected}\n"
                       + "\n".join("- " + a for a in f.action) for f in findings)
    send_email(subject, "".join(parts), text)


def record(customer, findings, vulns=None):
    """Keep the latest assessment per CVE, plus when it became public / actively exploited (for the exposure window)."""
    allf = _load(FINDINGS, {})
    cur = {f["cve"]: f for f in allf.get(customer, [])}
    meta = {v.get("cveID"): v for v in (vulns or [])}
    for f in findings:
        old = cur.get(f.cve, {})
        v = meta.get(f.cve, {})
        cur[f.cve] = {**old, **f.model_dump(), "updated": int(time.time()),
                      "first_found": old.get("first_found", int(time.time())),
                      "kev_date": v.get("dateAdded") or old.get("kev_date", ""),
                      "published": v.get("published") or old.get("published", ""),
                      "ransomware": v.get("knownRansomwareCampaignUse") or old.get("ransomware", "")}
    allf[customer] = list(cur.values())
    _save(FINDINGS, allf)


def recent_findings(customer, days=60):
    cutoff = time.time() - days * 86400
    return [f for f in _load(FINDINGS, {}).get(customer, []) if f.get("updated", 0) >= cutoff]


# -------------------------------------------------------------------- main
def daily():
    seen = set(_load(SEEN, []))
    entries = kev_entries()
    if not seen:  # first run: only look back a few weeks, mark the rest as seen
        cutoff = time.strftime("%Y-%m-%d", time.gmtime(time.time() - FIRST_RUN_DAYS * 86400))
        new = [e for e in entries if e.get("dateAdded", "") >= cutoff]
    else:
        new = [e for e in entries if e["cveID"] not in seen]
    log.info("KEV: %d entries, %d new", len(entries), len(new))
    ok, deferred = True, False
    if new:
        for cust in customers():
            try:
                findings = assess(cust, new)
                log.info("%s: %d relevant", cust, len(findings))
                if findings:
                    record(cust, findings, new)
                    email_findings(cust, findings, "newly exploited vulnerabilities")
            except AIQuotaError as e:
                deferred = True
                log.warning("%s: postponed, %s", cust, e)
            except Exception:
                ok = False
                log.exception("assessment failed for %s", cust)
    try:   # exposure windows: look for signs of compromise on machines that were exposed (hub 2.30.0)
        import exposure
        for cust in customers():
            for line in exposure.run_checks(cust):
                log.info("%s: %s", cust, line)
    except Exception:
        log.exception("compromise checks failed")
    if ok and not deferred:  # only mark as seen when every customer was assessed
        _save(SEEN, sorted(seen | {e["cveID"] for e in entries}))
        _save(DEFERRED, {})
    elif deferred:
        # not a failure: the new entries are kept and checked on the next run (every 6 hours)
        d = _load(DEFERRED, {})
        d.setdefault("since", time.time())
        if time.time() - d["since"] > 2 * 86400 and not d.get("warned"):
            send_email("[SECURITY] Vulnerability check postponed for 2 days (AI limit)",
                       f"<p>{len(new)} newly exploited vulnerabilities haven't been checked against your machines yet, "
                       "because the AI provider's free limit keeps running out. They'll be checked as soon as it allows. "
                       "To stop this happening, switch to a paid Gemini key or to Claude (AI_PROVIDER in "
                       "/etc/alert-assistant/config.env). You can still check one CVE by hand on the hub's Security page.</p>",
                       f"{len(new)} new KEV entries not yet checked: AI limit reached. Use a paid key or Claude.")
            d["warned"] = True
        _save(DEFERRED, d)
    return ok


def check_cve(cve, send):
    kev = {e["cveID"]: e for e in kev_entries()}
    entry = kev.get(cve) or {}
    entry = {**nvd_entry(cve), **entry, "in_cisa_kev": cve in kev}
    for cust in customers():
        findings = assess(cust, [entry])
        if not findings:
            print(f"{cust}: not affected (based on current inventory)")
            continue
        record(cust, findings, [entry])
        for f in findings:
            print(f"\n{cust}: {f.cve} {f.title}\n  {f.urgency} / {f.status} / {', '.join(f.affected_machines)}\n"
                  f"  {f.why_affected}\n" + "\n".join("  - " + a for a in f.action))
        if send:
            email_findings(cust, findings, f"check of {cve}")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    ap = argparse.ArgumentParser()
    ap.add_argument("--cve")
    ap.add_argument("--email", action="store_true")
    a = ap.parse_args()
    if a.cve:
        check_cve(a.cve.upper(), a.email)
    else:
        raise SystemExit(0 if daily() else 1)
