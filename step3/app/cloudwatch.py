"""Shared helpers for the cloud checks (Microsoft 365, Sophos Central, new devices): per-customer secret
settings files and "tell me once" notifications. Hub 2.15.0."""
import json
import logging
import os
import time

from common import esc, send_email

STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/alert-assistant")
log = logging.getLogger("cloudwatch")


def load(name, default=None):
    try:
        with open(os.path.join(STATE_DIR, name)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {} if default is None else default


def save(name, data, secret=False):
    os.makedirs(STATE_DIR, exist_ok=True)
    p = os.path.join(STATE_DIR, name)
    old = os.umask(0o077 if secret else 0o022)
    try:
        with open(p + ".tmp", "w") as f:
            json.dump(data, f, indent=1, default=str)
        os.chmod(p + ".tmp", 0o600 if secret else 0o644)
        os.replace(p + ".tmp", p)
    finally:
        os.umask(old)


def notify_new(source, cust, findings, state_name):
    """findings: [{key, severity (critical|warning|info), title, detail}]. Emails (and pushes critical ones) only
    findings that weren't open last time; forgets findings that went away so they're reported again if they return.
    Returns the list of new findings."""
    st = load(state_name)
    seen = st.get(cust, {})
    now = {f["key"]: f for f in findings if f.get("severity") in ("critical", "warning")}
    new = [f for k, f in now.items() if k not in seen]
    gone = [seen[k] for k in seen if k not in now]
    st[cust] = {k: {"title": f["title"], "at": seen.get(k, {}).get("at", time.time())} for k, f in now.items()}
    save(state_name, st)
    if new:
        crit = [f for f in new if f["severity"] == "critical"]
        rows = "".join(f"<li><b>{esc(f['title'])}</b><br><span style='color:#475467'>{esc(f.get('detail', ''))}</span></li>" for f in new)
        okrows = "".join(f"<li>{esc(g['title'])}</li>" for g in gone)
        subj = f"[{'CRITICAL' if crit else 'WARNING'}] {cust} · {source}: " + (new[0]["title"] if len(new) == 1 else f"{len(new)} new findings")
        hub = os.environ.get("HUB_URL", "").rstrip("/")
        html = (f"<div style='font-family:Segoe UI,Arial;max-width:680px'><h3>{esc(source)} — {esc(cust)}</h3><ul>{rows}</ul>"
                + (f"<p>No longer a problem:</p><ul>{okrows}</ul>" if okrows else "")
                + (f"<p><a href='{esc(hub)}/customer?c={esc(cust)}&tab=security'>Open in the hub</a></p>" if hub else "") + "</div>")
        try:
            send_email(subj, html, "\n".join(f"- {f['title']}: {f.get('detail', '')}" for f in new))
        except Exception:
            log.exception("couldn't email %s findings", source)
        try:
            import push
            for f in crit[:3]:
                push.send(f"{source}: {f['title']}", f"{cust}: {f.get('detail', '')}"[:500], "urgent",
                          f"{hub}/customer?c={cust}&tab=security" if hub else None, "rotating_light")
        except Exception:
            log.exception("push failed")
    return new
