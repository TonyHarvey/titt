"""Sign-in for the hub's web page (hub 2.33.0): a login screen instead of the browser's password pop-up.

* Same admin user and password as before (WEB_USER/WEB_PASS, else PROM_USER/PROM_PASS in config.env).
* Session cookie: random, HttpOnly, SameSite=Lax, Secure on https. 12 hours, or 30 days with "Remember me".
  Only a hash of each session is stored (STATE_DIR/web-sessions.json, 600), so they survive a hub restart.
* Lock-out: 5 wrong tries from one address in 15 minutes locks that address out for 15 minutes; you get one email.
* Optional two-factor codes from an authenticator app (TOTP, RFC 6238), plus 8 single-use recovery codes.
  Lost the phone and the codes: on the hub, `sudo -u alert-assistant /opt/alert-assistant/venv/bin/python
  /opt/alert-assistant/app/webauth.py --disable-2fa`.
* The old user:password header (Basic) still works from the hub itself (upgrade checks, scripts). From other
  computers it only works while two-factor is off, so a password alone can never get past two-factor.
"""
import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import struct
import sys
import threading
import time
from urllib.parse import quote

STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/alert-assistant")
SESS_FILE = os.path.join(STATE_DIR, "web-sessions.json")
CONF_FILE = os.path.join(STATE_DIR, "webauth.json")
COOKIE = "hub_session"
SHORT, LONG = 12 * 3600, 30 * 86400
MAX_FAILS, WINDOW, LOCK = 5, 15 * 60, 15 * 60
LOCAL = ("127.0.0.1", "::1")
log = logging.getLogger("webauth")
_lock = threading.RLock()
_fails = {}          # ip -> [timestamps]
_locked = {}         # ip -> until
_mailed = {}         # ip -> last email
FRESH_CODES = []     # recovery codes just made: shown once on the next Hub upkeep page, never stored


def _load(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def _save(path, data):
    os.makedirs(STATE_DIR, exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f)
    os.replace(tmp, path)


def _h(token):
    return hashlib.sha256(token.encode()).hexdigest()


# ------------------------------------------------------------------ password
def check_password(user, pw, want_user, want_pw):
    if not want_pw:
        return False
    ok_u = hmac.compare_digest((user or "").encode(), (want_user or "").encode())
    ok_p = hmac.compare_digest((pw or "").encode(), want_pw.encode())
    return ok_u and ok_p


# ------------------------------------------------------------------ lock-out
def locked(ip):
    with _lock:
        until = _locked.get(ip, 0)
        if until and until > time.time():
            return int(until - time.time())
        _locked.pop(ip, None)
        return 0


def failed(ip, user=""):
    now = time.time()
    with _lock:
        lst = [t for t in _fails.get(ip, []) if now - t < WINDOW] + [now]
        _fails[ip] = lst
        if len(lst) >= MAX_FAILS:
            _locked[ip] = now + LOCK
            _fails[ip] = []
            if now - _mailed.get(ip, 0) > 3600:
                _mailed[ip] = now
                threading.Thread(target=_mail_lock, args=(ip, user), daemon=True).start()
            _audit({"action": "web-login", "stage": "locked", "result": f"{ip} locked out for 15 minutes", "user": user[:40]})


def succeeded(ip):
    with _lock:
        _fails.pop(ip, None)


def _mail_lock(ip, user):
    try:
        from common import esc, send_email
        send_email(f"[HUB] Sign-in locked for {ip} after {MAX_FAILS} wrong passwords",
                   f"<p>The hub's sign-in page had {MAX_FAILS} wrong attempts from <b>{esc(ip)}</b> (user name tried: "
                   f"{esc(user[:40] or '-')}) within 15 minutes, so that address is locked out for 15 minutes.</p>"
                   "<p>If it wasn't you, nothing more is needed; if it keeps happening from an outside address, make "
                   "sure port 8080/8443 isn't open to the internet on the router.</p>",
                   f"Hub sign-in locked for {ip} after {MAX_FAILS} wrong passwords.")
    except Exception:
        log.exception("couldn't send the lock-out email")


def _audit(e):
    try:
        import actions as A
        A.audit(e)
    except Exception:
        pass


# ------------------------------------------------------------------ sessions
def create_session(user, remember, ip, agent):
    token = secrets.token_urlsafe(32)
    now = time.time()
    with _lock:
        s = {k: v for k, v in _load(SESS_FILE, {}).items() if v.get("exp", 0) > now}
        s[_h(token)] = {"user": user, "at": now, "exp": now + (LONG if remember else SHORT), "remember": bool(remember),
                        "ip": ip, "agent": (agent or "")[:120], "seen": now}
        _save(SESS_FILE, s)
    return token, (LONG if remember else SHORT)


def session_user(token):
    if not token:
        return None
    now = time.time()
    with _lock:
        s = _load(SESS_FILE, {})
        e = s.get(_h(token))
        if not e or e.get("exp", 0) <= now:
            return None
        if now - e.get("seen", 0) > 300:   # note activity now and then (not on every request)
            e["seen"] = now
            if not e.get("remember"):
                e["exp"] = max(e["exp"], now + SHORT)   # a working day keeps you signed in
            _save(SESS_FILE, s)
        return e.get("user")


def end_session(token):
    with _lock:
        s = _load(SESS_FILE, {})
        if s.pop(_h(token or ""), None) is not None:
            _save(SESS_FILE, s)


def end_all_sessions():
    with _lock:
        _save(SESS_FILE, {})


def sessions():
    now = time.time()
    return sorted((v for v in _load(SESS_FILE, {}).values() if v.get("exp", 0) > now), key=lambda v: -v.get("seen", 0))


def cookie_token(header):
    for part in (header or "").split(";"):
        k, _, v = part.strip().partition("=")
        if k == COOKIE:
            return v
    return ""


def set_cookie(token, max_age, secure):
    return (f"{COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}" + ("; Secure" if secure else ""))


def clear_cookie(secure):
    return f"{COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0" + ("; Secure" if secure else "")


def safe_next(n):
    n = n or "/"
    if not n.startswith("/") or n.startswith("//") or "\\" in n or n.startswith("/login") or n.startswith("/logout"):
        return "/"
    return n


# ------------------------------------------------------------------ two-factor (TOTP)
def conf():
    return _load(CONF_FILE, {})


def twofa_on():
    return bool(conf().get("totp"))


def _totp(secret, counter):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    d = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = d[-1] & 0x0F
    return "%06d" % ((struct.unpack(">I", d[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


def _verify_totp(secret, code, last=-1, at=None):
    """Returns the time step that matched (to stop the same code being used twice), or None."""
    code = "".join(ch for ch in str(code or "") if ch.isdigit())
    if len(code) != 6:
        return None
    now = int((at or time.time()) // 30)
    for step in (now - 1, now, now + 1):
        if step > last and hmac.compare_digest(_totp(secret, step), code):
            return step
    return None


def check_code(code):
    """True if the 6-digit code (or a recovery code) is right. Used codes can't be used again."""
    with _lock:
        c = conf()
        if not c.get("totp"):
            return True
        step = _verify_totp(c["totp"], code, c.get("last_step", -1))
        if step is not None:
            c["last_step"] = step
            _save(CONF_FILE, c)
            return True
        rc = (code or "").strip().lower().replace(" ", "").replace("-", "")
        if len(rc) >= 10:
            for i, h in enumerate(c.get("recovery", [])):
                if h and hmac.compare_digest(h, _h(rc)):
                    c["recovery"][i] = ""
                    _save(CONF_FILE, c)
                    _audit({"action": "web-login", "stage": "recovery-code", "result": f"{sum(1 for x in c['recovery'] if x)} left"})
                    return True
        return False


def start_setup():
    """New secret, kept as 'pending' until a code from the app confirms it."""
    with _lock:
        c = conf()
        c["pending"] = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
        _save(CONF_FILE, c)
        return c["pending"]


def otpauth_uri(secret, user, issuer="Monitoring hub"):
    return f"otpauth://totp/{quote(issuer)}:{quote(user)}?secret={secret}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"


def qr_svg(text):
    try:
        import qrcode
        import qrcode.image.svg
        img = qrcode.make(text, image_factory=qrcode.image.svg.SvgPathImage, box_size=8, border=2)
        import io
        b = io.BytesIO()
        img.save(b)
        return b.getvalue().decode()
    except Exception:
        return ""


def confirm_setup(code, user):
    with _lock:
        c = conf()
        sec = c.get("pending")
        if not sec:
            raise ValueError("Start again: press 'Set up two-factor'.")
        step = _verify_totp(sec, code)
        if step is None:
            raise ValueError("That code didn't match. Check the phone's clock is right and try the newest code.")
        codes = ["-".join(secrets.token_hex(3) for _ in range(2)) + secrets.token_hex(1) for _ in range(8)]
        c.update(totp=sec, last_step=step, recovery=[_h(x.replace("-", "")) for x in codes], since=time.time())
        c.pop("pending", None)
        _save(CONF_FILE, c)
    _audit({"action": "web-2fa", "stage": "on", "user": user})
    return codes


def disable(user="command line"):
    with _lock:
        c = conf()
        for k in ("totp", "pending", "recovery", "last_step", "since"):
            c.pop(k, None)
        _save(CONF_FILE, c)
    _audit({"action": "web-2fa", "stage": "off", "user": user})


# ------------------------------------------------------------------ pages
LOGIN_CSS = """@font-face{font-family:"Inter";font-style:normal;font-weight:400 700;font-display:swap;src:url(/fonts/inter.woff2?v=4) format("woff2")}@font-face{font-family:"Space Grotesk";font-style:normal;font-weight:500 700;font-display:swap;src:url(/fonts/spacegrotesk.woff2?v=22) format("woff2")}*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f4f6fa;
font:16px/1.5 Inter,-apple-system,'Segoe UI',Roboto,sans-serif;color:#101828}
@media (prefers-color-scheme:dark){body{background:#0b1220;color:#e6e9f0}.box{background:#131c2e!important;border-color:#24304a!important}
input{background:#0b1220!important;color:#e6e9f0!important;border-color:#24304a!important}}
.box{width:min(380px,92vw);background:#fff;border:1px solid #e4e7ec;border-radius:16px;padding:30px 28px;box-shadow:0 10px 30px rgba(16,24,40,.08)}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;font-size:19px;margin-bottom:4px}
.logo{width:36px;height:36px;display:block;flex:none}.brand span.t{font-family:'Space Grotesk','Segoe UI Variable Display','Segoe UI',system-ui,sans-serif;letter-spacing:.04em;font-size:24px}.tag{font-size:11px;font-weight:600;letter-spacing:.16em;color:#667085;margin:0 0 14px 46px}
.sub{color:#667085;font-size:14px;margin:0 0 20px}label{display:block;font-size:13px;font-weight:600;margin:12px 0 4px}
input[type=text],input[type=password]{width:100%;padding:11px 12px;border:1px solid #d0d5dd;border-radius:10px;font:inherit}
input:focus{outline:2px solid #14b8a6;outline-offset:-1px}.rem{display:flex;align-items:center;gap:8px;font-weight:400;font-size:14px;margin-top:14px}
button{width:100%;margin-top:18px;padding:11px;border:0;border-radius:10px;background:#101828;color:#fff;font:inherit;font-weight:600;cursor:pointer}
button:hover{background:#1d2939}@media (prefers-color-scheme:dark){.tag{color:#98a2b3}button{background:#2dd4bf;color:#101828}button:hover{background:#5eead4}}.err{background:#fef3f2;color:#b42318;border-radius:10px;padding:10px 12px;font-size:14px;margin-bottom:6px}
.ok{background:#ecfdf3;color:#067647;border-radius:10px;padding:10px 12px;font-size:14px;margin-bottom:6px}.foot{color:#98a2b3;font-size:12px;margin-top:18px;text-align:center}"""


def login_page(nxt="/", error="", info="", version="", user=""):
    from common import esc
    code = ("<label for=code>Code from your authenticator app</label><input id=code name=code type=text inputmode=numeric "
            "autocomplete=one-time-code placeholder='123 456' required>") if twofa_on() else ""
    msg = (f"<div class=err role=alert>{esc(error)}</div>" if error else "") + (f"<div class=ok>{esc(info)}</div>" if info else "")
    return f"""<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<meta name=robots content=noindex><title>Sign in · TITT - Tony's IT Tool</title><style>{LOGIN_CSS}</style></head><body>
<form class=box method=post action=/login><div class=brand><svg class=logo viewBox="0 0 64 64" aria-hidden=true><rect width="64" height="64" rx="16" fill="#101828"/><path d="M12 22H25L28.5 13 33 31 36.5 22H52" fill="none" stroke="#2dd4bf" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/><path d="M32 31V52" stroke="#fff" stroke-width="6.5" stroke-linecap="round"/></svg><span class=t>TITT</span></div><div class=tag>TONY&#39;S IT TOOL</div>
<p class=sub>Sign in to continue</p>{msg}
<input type=hidden name=next value="{esc(safe_next(nxt))}">
<label for=user>User name</label><input id=user name=user type=text autocomplete=username value="{esc(user)}" required {'' if user else 'autofocus'}>
<label for=pw>Password</label><input id=pw name=password type=password autocomplete=current-password required {'autofocus' if user else ''}>
{code}<label class=rem><input type=checkbox name=remember value=1> Keep me signed in on this device for 30 days</label>
<button>Sign in</button><div class=foot>{esc(version)}</div></form></body></html>"""


def browser_name(ua):
    ua = ua or ""
    b = next((n for k, n in (("Edg/", "Edge"), ("OPR/", "Opera"), ("Firefox/", "Firefox"), ("Chrome/", "Chrome"),
                             ("Safari/", "Safari")) if k in ua), "Browser")
    o = next((n for k, n in (("Windows", "Windows"), ("iPhone", "iPhone"), ("iPad", "iPad"), ("Android", "Android"),
                             ("Mac OS", "Mac"), ("Linux", "Linux")) if k in ua), "")
    return f"{b} on {o}" if o else b


def settings_card(csrf, user, msg_codes=None):
    """Settings > Hub upkeep: two-factor and signed-in devices."""
    from common import esc
    hid = f"<input type=hidden name=csrf value='{csrf}'>"
    c = conf()
    if msg_codes:
        two = ("<div class=notice><b>Two-factor is on.</b> Save these recovery codes somewhere safe (each works once, instead "
               "of a code, if you lose your phone). They won't be shown again:<pre style='font-size:15px'>"
               + "\n".join(esc(x) for x in msg_codes) + "</pre></div>")
    elif c.get("totp"):
        left = sum(1 for x in c.get("recovery", []) if x)
        two = (f"<p><span class='badge ok'>on</span> Sign-in asks for a code from your authenticator app. {left} recovery code"
               f"{'s' if left != 1 else ''} left.</p><form method=post action=/actions/webauth class=f>{hid}<input type=hidden name=op value=off>"
               "<label class=fl>Code from the app, to turn it off<input name=code inputmode=numeric autocomplete=one-time-code required style='max-width:160px'></label>"
               "<button class=sec>Turn off two-factor</button></form>")
    elif c.get("pending"):
        uri = otpauth_uri(c["pending"], user)
        svg = qr_svg(uri)
        two = ("<p>1. In your authenticator app (Microsoft Authenticator, Google Authenticator, 1Password...) add an account by "
               "scanning this code" + (":" if svg else " (or typing the key):") + "</p>"
               + (f"<div style='width:200px;background:#fff;padding:6px;border-radius:8px'>{svg}</div>" if svg else "")
               + f"<p class=muted>Or type this key: <code style='user-select:all'>{esc(' '.join(c['pending'][i:i + 4] for i in range(0, len(c['pending']), 4)))}</code></p>"
               f"<form method=post action=/actions/webauth class=f>{hid}<input type=hidden name=op value=confirm>"
               "<label class=fl>2. Type the 6-digit code it shows<input name=code inputmode=numeric autocomplete=one-time-code required style='max-width:160px'></label>"
               "<button>Turn on two-factor</button></form>")
    else:
        two = ("<p><span class='badge warn'>off</span> Add a code from an authenticator app to the password, so a stolen or "
               "guessed password isn't enough.</p>"
               f"<form method=post action=/actions/webauth>{hid}<input type=hidden name=op value=setup><button class=sec>Set up two-factor</button></form>")
    rows = "".join(f"<tr><td>{esc(browser_name(s.get('agent', '')))}</td><td>{esc(s.get('ip', ''))}</td>"
                   f"<td>{time.strftime('%d %b %H:%M', time.localtime(s.get('seen', 0)))}</td>"
                   f"<td>{'30 days' if s.get('remember') else 'today'}</td></tr>" for s in sessions()[:15])
    devs = (f"<h3>Signed in</h3><table><tr><th>browser</th><th>address</th><th>last seen</th><th>kept</th></tr>{rows}</table>"
            f"<form method=post action=/actions/webauth>{hid}<input type=hidden name=op value=logout-all>"
            "<button class=sec>Sign out everywhere</button></form>") if rows else ""
    return (f"<div class=card id=signin><h2>Sign-in</h2><p class=muted>{MAX_FAILS} wrong passwords from one address in 15 minutes lock "
            "it out for 15 minutes (and you get an email). The password is the hub admin password in /etc/alert-assistant/config.env.</p>"
            f"<h3>Two-factor codes</h3>{two}{devs}</div>")


if __name__ == "__main__":
    if sys.argv[1:] == ["--disable-2fa"]:
        disable()
        print("Two-factor sign-in is off. Sign in with the password, then set it up again on Settings > Hub upkeep.")
    elif sys.argv[1:] == ["--logout-all"]:
        end_all_sessions()
        print("Everyone is signed out.")
    else:
        sys.exit("Usage: webauth.py --disable-2fa | --logout-all")
