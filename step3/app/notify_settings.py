"""Email and phone alert settings from the web page (hub 2.49.0): Settings > Hub upkeep > Email and phone alerts.

Before 2.49.0 these were only in /etc/alert-assistant/config.env, which the web page can't write (it's root's file).
Now the page saves them to STATE_DIR/notify.json (600, the hub's own user). Every value saved here wins over config.env
(an empty one turns that setting off); "Go back to config.env" uses config.env again. Every process that sends email or pushes calls
apply() first, which re-reads the file when it changes, so a change works straight away with no restart.

The Alertmanager fallback email (only used when the alert assistant itself is down) lives in
/etc/alertmanager/alertmanager.yml, also root's. Saving asks the root helper (onboard.py --root, onboard.path)
to copy the email settings there and reload Alertmanager.
"""
import json
import logging
import os
import re
import time

STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/alert-assistant")
FILE = os.path.join(STATE_DIR, "notify.json")
REQUEST = os.path.join(STATE_DIR, "onboard", "notify-request.json")
AM_STATUS = os.path.join(STATE_DIR, "onboard", "notify-status.json")
AM_CONF = os.environ.get("AM_CONF", "/etc/alertmanager/alertmanager.yml")
KEYS = ("SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASS", "MAIL_FROM", "MAIL_TO", "NTFY_URL", "NTFY_TOKEN", "PUSH_SEVERITIES")
SECRET = ("SMTP_PASS", "NTFY_TOKEN")
DEFAULTS = {"SMTP_HOST": "smtp.gmail.com", "SMTP_PORT": "587", "PUSH_SEVERITIES": "critical"}
SEVERITIES = ("critical", "warning", "info")
EMAIL_RE = re.compile(r"^[^@\s,;<>\"']{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,}$")
HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,200}$")
URL_RE = re.compile(r"^https?://[A-Za-z0-9.-]+(:\d{1,5})?/[A-Za-z0-9_-]{1,64}$")
# config.env's values, as the process started with them: "Go back to config.env" returns to these
_ENV0 = {k: os.environ.get(k) for k in KEYS}
_SEEN = {"mtime": None}
CFG_REF = {}          # common.CFG, registered by common.py so apply() keeps it in step

log = logging.getLogger("notify")


def saved():
    try:
        with open(FILE) as f:
            d = json.load(f)
        # a key saved empty still counts: it turns that setting off even if config.env has one
        return {k: "" if v is None else str(v) for k, v in d.items() if k in KEYS} if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def meta():
    try:
        with open(FILE) as f:
            d = json.load(f)
        return {"by": d.get("_by", ""), "at": d.get("_at", 0)}
    except (OSError, ValueError):
        return {}


def source(key):
    """'page' when the value comes from this page, 'config.env' when from config.env, '' when unset."""
    if key in saved():
        return "page"
    return "config.env" if _ENV0.get(key) else ""


def apply(force=False):
    """Overlay the page's values on os.environ and common.CFG. Cheap: only re-reads the file when it changed."""
    try:
        m = os.stat(FILE).st_mtime
    except OSError:
        m = 0
    if m == _SEEN["mtime"] and not force:
        return
    _SEEN["mtime"] = m
    s = saved()
    for k in KEYS:
        v = s.get(k) if k in s else _ENV0.get(k)
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
    c = CFG_REF.get("cfg")
    if c is not None:
        for k in ("SMTP_HOST", "SMTP_USER", "SMTP_PASS", "MAIL_FROM", "MAIL_TO"):
            c[k] = os.environ.get(k) or DEFAULTS.get(k, "")
        try:
            c["SMTP_PORT"] = int(os.environ.get("SMTP_PORT") or 587)
        except ValueError:
            c["SMTP_PORT"] = 587


def current():
    apply()
    return {k: os.environ.get(k) or DEFAULTS.get(k, "") for k in KEYS}


def _clean(v):
    return (v or "").strip()


def _emails(v, what):
    parts = [p.strip() for p in re.split(r"[,;]", v or "") if p.strip()]
    if not parts:
        return ""
    bad = [p for p in parts if not EMAIL_RE.match(p)]
    if bad:
        raise ValueError(f"{what}: {bad[0]} doesn't look like an email address.")
    if len(parts) > 10:
        raise ValueError(f"{what}: at most 10 addresses.")
    return ", ".join(parts)


def validate(form):
    """The form's values, checked. An empty password/token box keeps the saved one."""
    cur = current()
    new = {}
    host = _clean(form.get("smtp_host")) or "smtp.gmail.com"
    if not HOST_RE.match(host):
        raise ValueError("Mail server: a name like smtp.gmail.com.")
    new["SMTP_HOST"] = host
    port = _clean(form.get("smtp_port")) or "587"
    if not port.isdigit() or int(port) not in (25, 465, 587, 2525):
        raise ValueError("Port: 587 (STARTTLS, Gmail and most providers), 465 (SSL) or 25/2525.")
    new["SMTP_PORT"] = port
    user = _clean(form.get("smtp_user"))
    if user and (len(user) > 200 or any(ch in user for ch in "\r\n ")):
        raise ValueError("Sign-in name: no spaces (usually the sending email address).")
    new["SMTP_USER"] = user
    pw = form.get("smtp_pass") or ""
    if pw:
        if "\n" in pw or "\r" in pw or len(pw) > 256:
            raise ValueError("Password: one line.")
        if host.endswith("gmail.com") and re.fullmatch(r"[a-z]{4}( [a-z]{4}){3}", pw.strip()):
            pw = pw.replace(" ", "")      # Google shows app passwords in groups of 4: the spaces aren't part of it
        new["SMTP_PASS"] = pw.strip() if host.endswith("gmail.com") else pw
    elif cur.get("SMTP_PASS"):
        new["SMTP_PASS"] = cur["SMTP_PASS"]
    new["MAIL_TO"] = _emails(form.get("mail_to"), "Send alerts to")
    new["MAIL_FROM"] = _emails(form.get("mail_from"), "From address") or user
    if new["MAIL_FROM"] and "," in new["MAIL_FROM"]:
        raise ValueError("From address: just one.")
    url = _clean(form.get("ntfy_url"))
    if url.endswith("/(hidden)"):        # the box shows the server only; unchanged means keep the saved topic
        url = cur.get("NTFY_URL", "")
    if url and not URL_RE.match(url):
        raise ValueError("ntfy topic: the full address, like https://ntfy.sh/a-long-random-topic-name.")
    if url.startswith("https://ntfy.sh/") and len(url.rsplit("/", 1)[1]) < 16:
        raise ValueError("ntfy topic: on ntfy.sh anyone who guesses the topic name sees your alerts, so use at least 16 random characters.")
    new["NTFY_URL"] = url
    tok = _clean(form.get("ntfy_token"))
    if tok and (len(tok) > 200 or " " in tok):
        raise ValueError("ntfy access token: one word, from the ntfy server's account page.")
    new["NTFY_TOKEN"] = tok or (cur.get("NTFY_TOKEN", "") if url else "")
    sev = [s for s in SEVERITIES if form.get("sev_" + s)]
    new["PUSH_SEVERITIES"] = ",".join(sev) if sev else "critical"
    return new


def smtp_login(v, timeout=20):
    """Connect and sign in with these settings (dict with SMTP_*). Returns the open connection's class name. Raises."""
    import smtplib
    import ssl
    port = int(v.get("SMTP_PORT") or 587)
    ctx = ssl.create_default_context()
    if port == 465:
        s = smtplib.SMTP_SSL(v["SMTP_HOST"], port, timeout=timeout, context=ctx)
    else:
        s = smtplib.SMTP(v["SMTP_HOST"], port, timeout=timeout)
        s.starttls(context=ctx)
    try:
        if v.get("SMTP_USER"):
            s.login(v["SMTP_USER"], v.get("SMTP_PASS", ""))
    except Exception:
        s.close()
        raise
    return s


def _write(d):
    os.makedirs(STATE_DIR, exist_ok=True)
    tmp = FILE + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(d, f, indent=1)
    os.chmod(tmp, 0o600)
    os.replace(tmp, FILE)
    apply(force=True)


def _ask_root(v):
    """Ask the root helper to copy the email settings into Alertmanager's fallback receiver. Returns a sentence."""
    if not os.path.isdir(os.path.dirname(REQUEST)) or not os.path.exists(AM_CONF):
        return ""
    if not (v.get("MAIL_TO") and v.get("SMTP_USER")):
        return ""
    try:
        d = {k: v.get(k, "") for k in ("SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASS", "MAIL_FROM", "MAIL_TO")}
        d["at"] = time.time()
        fd = os.open(REQUEST + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(d, f)
        os.replace(REQUEST + ".tmp", REQUEST)
    except OSError as e:
        return f" The backup email route in Alertmanager wasn't updated ({e})."
    for _ in range(20):
        time.sleep(1)
        if not os.path.exists(REQUEST):
            break
    else:
        try:
            os.remove(REQUEST)
        except OSError:
            pass
        return (" The backup email route in Alertmanager (used only if the alert assistant is down) wasn't updated: the hub's "
                "helper didn't answer (systemctl status onboard.path).")
    try:
        with open(AM_STATUS) as f:
            st = json.load(f)
    except (OSError, ValueError):
        st = {}
    if st.get("ok"):
        return " Alertmanager's backup email route was updated too." + (f" ({st['error']})" if st.get("error") else "")
    return f" Alertmanager's backup email route wasn't updated: {st.get('error') or 'see journalctl -u onboard.service'}."


def action(form, user):
    """POST /actions/notify. Returns the message to show."""
    op = form.get("op", "save")
    if op == "reset":
        try:
            os.remove(FILE)
        except OSError:
            pass
        apply(force=True)
        return "Back to the values in config.env." + _ask_root(current())
    if op == "test-email":
        v = current()
        if not (v.get("SMTP_USER") and v.get("MAIL_TO")):
            raise ValueError("Fill in and save the email settings first.")
        import common
        common.send_email("Test from the monitoring hub", "<p>Alert emails work.</p>", "Alert emails work.")
        return f"Test email sent to {v['MAIL_TO']}. If it hasn't arrived in a few minutes, look in spam."
    if op == "test-push":
        import push
        if not push.configured():
            raise ValueError("Fill in and save the ntfy topic first.")
        ok = push.send("Test from the monitoring hub", "Phone notifications work.", "default",
                       os.environ.get("HUB_URL") or None, "white_check_mark")
        if not ok:
            raise ValueError("ntfy didn't accept it: check the topic address (and the access token for a protected topic).")
        return "Test notification sent."
    new = validate(form)
    note = ""
    old = current()
    mail_changed = any(new.get(k, "") != old.get(k, "") for k in ("SMTP_HOST", "SMTP_PORT", "SMTP_USER", "SMTP_PASS"))
    if new.get("SMTP_USER") and mail_changed:
        import smtplib
        try:
            smtp_login(new).quit()
            note = f" Signed in to {new['SMTP_HOST']} as {new['SMTP_USER']}."
        except smtplib.SMTPAuthenticationError as e:
            raise ValueError(f"Not saved: {new['SMTP_HOST']} refused the sign-in ({e.smtp_code}). For Gmail use an app password "
                             "(myaccount.google.com/apppasswords), not your normal password.")
        except (OSError, smtplib.SMTPException) as e:
            note = f" Saved, but the hub couldn't reach {new['SMTP_HOST']}:{new['SMTP_PORT']} to check the sign-in ({type(e).__name__}: {e})."
    d = dict(new)
    d["_by"], d["_at"] = user or "", time.time()
    _write(d)
    try:
        import actions as A
        A.audit({"customer": "", "machine": "", "action": "notify-settings", "stage": "done", "user": user,
                 "result": f"email to {new.get('MAIL_TO') or '-'}, push {'on' if new.get('NTFY_URL') else 'off'}"})
    except Exception:
        pass
    root = _ask_root(new) if mail_changed or new.get("MAIL_TO") != old.get("MAIL_TO") or new.get("MAIL_FROM") != old.get("MAIL_FROM") else ""
    return "Saved: alerts use these settings now." + note + root


def card(csrf, esc):
    """The Settings > Hub upkeep card."""
    v = current()
    s = saved()
    m = meta()
    hid = f"<input type=hidden name=csrf value='{csrf}'><input type=hidden name=back value=hub>"

    def src(k):
        w = "page" if k in s else ("config.env" if _ENV0.get(k) else "")
        return "" if not w else (" <span class=muted style='font-size:12px'>(from config.env)</span>" if w == "config.env" else "")

    email_on = bool(v.get("SMTP_USER") and v.get("SMTP_PASS") and v.get("MAIL_TO"))
    push_on = v.get("NTFY_URL", "").startswith(("http://", "https://"))
    badge = (lambda on, opt=False: "<span class='badge ok'>on</span>" if on else
             (f"<span class='badge {'' if opt else 'warn'}'>off</span>"))
    sev = set(x.strip() for x in v.get("PUSH_SEVERITIES", "critical").split(","))
    topic = v.get("NTFY_URL", "")
    shown_topic = (topic.split("://", 1)[0] + "://" + topic.split("://", 1)[1].split("/", 1)[0] + "/(hidden)") if push_on else ""
    who = (f"<p class=muted>Last changed here by {esc(m.get('by') or 'someone')} on "
           f"{time.strftime('%d %b %H:%M', time.localtime(m['at']))}.</p>") if m.get("at") else ""
    pw_note = "set, leave empty to keep it" if v.get("SMTP_PASS") else "not set"
    tok_note = "set, leave empty to keep it" if v.get("NTFY_TOKEN") else "only for a protected or self-hosted topic"
    sevs = " ".join(f"<label style='display:inline'><input type=checkbox name=sev_{x}{' checked' if x in sev else ''}> {x}</label>"
                    for x in SEVERITIES)
    tests = ""
    if email_on:
        tests += f"<form method=post action=/actions/notify style='display:inline'>{hid}<input type=hidden name=op value=test-email><button class=sec>Send a test email</button></form> "
    if push_on:
        tests += f"<form method=post action=/actions/notify style='display:inline'>{hid}<input type=hidden name=op value=test-push><button class=sec>Send a test notification</button></form> "
    reset = (f"<form method=post action=/actions/notify style='display:inline' onsubmit=\"return confirm('Forget the values saved on this page and use config.env again?')\">"
             f"{hid}<input type=hidden name=op value=reset><button class=sec>Go back to config.env</button></form>") if s else ""
    return f"""<div class=card id=notify><h2>Email and phone alerts</h2>
<p>{badge(email_on)} Email{(' to <b>' + esc(v['MAIL_TO']) + '</b>') if email_on else ': needs the sign-in, password and who to send to'}
&nbsp; {badge(push_on, True)} Phone{(' (' + esc(', '.join(sorted(sev))) + ' alerts)') if push_on else ' (optional)'}</p>
<form method=post action=/actions/notify>{hid}<input type=hidden name=op value=save>
<details{' open' if not email_on else ''}><summary><b>Email</b></summary>
<p class=muted>For Gmail: the sending address, and an <a href="https://myaccount.google.com/apppasswords" target=_blank rel=noopener>app password</a>
(not your normal password). Saving signs in once to check it.</p>
<label>Send alerts to (comma between several){src('MAIL_TO')}<br><input name=mail_to value="{esc(v.get('MAIL_TO', ''))}" style="width:100%" placeholder="you@example.com"></label>
<label>Sign-in (the sending address){src('SMTP_USER')}<br><input name=smtp_user value="{esc(v.get('SMTP_USER', ''))}" style="width:100%" autocomplete=off></label>
<label>Password or app password <span class=muted>({pw_note})</span>{src('SMTP_PASS')}<br><input type=password name=smtp_pass value="" style="width:100%" autocomplete=new-password></label>
<details><summary class=muted>Mail server (Gmail by default)</summary>
<label>Server{src('SMTP_HOST')}<br><input name=smtp_host value="{esc(v.get('SMTP_HOST') or 'smtp.gmail.com')}"></label>
<label>Port<br><input name=smtp_port value="{esc(v.get('SMTP_PORT') or '587')}" size=5></label>
<label>From address <span class=muted>(empty = the sign-in)</span><br><input name=mail_from value="{esc(v.get('MAIL_FROM', '') if v.get('MAIL_FROM') != v.get('SMTP_USER') else '')}" style="width:100%"></label>
</details></details>
<details{' open' if not push_on and email_on else ''}><summary><b>Phone notifications</b> <span class=muted>(optional)</span></summary>
<p class=muted>Install the free <b>ntfy</b> app, subscribe to a long random topic name, and put its address here (INSTALL-GUIDE Part R).
Only the customer, machine and alert name are sent.</p>
<label>Topic address{src('NTFY_URL')}<br><input name=ntfy_url value="{esc(shown_topic)}" style="width:100%" placeholder="https://ntfy.sh/a-long-random-topic-name" autocomplete=off></label>
<label>Access token <span class=muted>({tok_note})</span><br><input type=password name=ntfy_token value="" style="width:100%" autocomplete=new-password></label>
<p>Push these alerts: {sevs}</p>
<p class=muted>Empty the topic box to turn phone notifications off.</p>
</details>
<p><button>Save</button></p></form>
<p>{tests}{reset}</p>{who}</div>"""
