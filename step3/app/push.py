"""Phone push notifications through ntfy (https://ntfy.sh or a self-hosted ntfy server). Hub 2.14.0.

Settings > Hub upkeep > Email and phone alerts (hub 2.49.0), or config.env:
  NTFY_URL=https://ntfy.sh/<long-random-topic>   (the topic name acts as the password on ntfy.sh: keep it long and random)
  NTFY_TOKEN=                                     (optional access token, for a protected/self-hosted topic)
  PUSH_SEVERITIES=critical                        (which alert severities are pushed)

Only short, non-secret text is sent: customer, machine and alert name, plus a link to the hub.
"""
import logging
import os

import requests

log = logging.getLogger("push")


def configured():
    _apply()
    return bool(os.environ.get("NTFY_URL", "").startswith(("https://", "http://")))


def _apply():
    try:
        import notify_settings
        notify_settings.apply()      # values saved on Settings > Hub upkeep win over config.env
    except Exception:
        pass


def severities():
    _apply()
    return [s.strip() for s in os.environ.get("PUSH_SEVERITIES", "critical").split(",") if s.strip()]


def _hdr(v):
    # HTTP headers must be latin-1; ntfy also accepts RFC 2047, but plain ASCII keeps it simple
    return str(v).encode("ascii", "replace").decode()[:250]


def send(title, text, priority="high", click=None, tags=""):
    """Send one notification. Returns True when ntfy accepted it. Never raises."""
    if not configured():
        return False
    h = {"Title": _hdr(title), "Priority": priority}
    if tags:
        h["Tags"] = _hdr(tags)
    if click:
        h["Click"] = _hdr(click)
    tok = os.environ.get("NTFY_TOKEN", "")
    if tok:
        h["Authorization"] = f"Bearer {tok}"
    try:
        r = requests.post(os.environ["NTFY_URL"], data=str(text)[:3000].encode("utf-8"), headers=h, timeout=10)
        if r.status_code >= 300:
            log.warning("ntfy refused the notification: HTTP %s", r.status_code)
            return False
        return True
    except requests.RequestException as e:
        log.warning("ntfy notification failed: %s", e)
        return False


def alert(lab, ann, firing=True):
    """Push for an alert if its severity is in PUSH_SEVERITIES."""
    if lab.get("severity", "warning") not in severities():
        return False
    from urllib.parse import quote
    hub = os.environ.get("HUB_URL", "").rstrip("/")
    cust, inst = lab.get("customer", ""), lab.get("instance", "")
    click = (f"{hub}/machine?m={quote(cust + '|' + inst)}&tab=health" if hub and inst else (hub + "/" if hub else None))
    name = lab.get("alertname", "alert")
    where = " - ".join(x for x in (cust, inst.split(":")[0] if inst else lab.get("site", "")) if x)
    if firing:
        return send(f"{name}: {where}", ann.get("summary") or name, "urgent" if lab.get("severity") == "critical" else "high",
                    click, "rotating_light")
    return send(f"Resolved: {name} - {where}", ann.get("summary") or "", "default", click, "white_check_mark")
