"""Zammad link test (hub 2.54.0): runs zammad.py and the alert assistant against a fake Zammad on 127.0.0.1.

The fake speaks the parts of Zammad's REST API the hub uses (users/me, groups, organizations, users, tickets,
ticket_articles) and checks the token, so the real HTTP code runs. Covers: one ticket per problem, severity setting,
re-sends, "happened again", closing with "fixed at" (auto-heal and Fix it named), re-opening within a day, a new
ticket after that, a ticket a person closed or deleted, flapping (closes after an hour clear), the retry queue when
Zammad is down, Ignore, switched off on purpose, staff reports with the Live check attached, the machine page line,
the settings card and the alert email's ticket line.

Run: python3 step3/tests/test_zammad.py   (no network needed; exits 1 on any failure)
"""
import json
import os
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(HERE, "..", "app")
STATE = tempfile.mkdtemp(prefix="hub-zammad-")
os.environ["STATE_DIR"] = STATE
os.environ.setdefault("CONFIG_DIR", STATE)
os.environ["HUB_URL"] = "http://hub.test:8080"
os.environ["AM_URL"] = "http://am.test"
os.environ["PROM_URL"] = "http://prom.test"
for v in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"):
    os.environ.pop(v, None)
os.environ["NO_PROXY"] = os.environ["no_proxy"] = "127.0.0.1,localhost"
sys.path.insert(0, APP)

TOKEN = "abcdefghijklmnop1234567890_-XYZ"
FAILS = []


def check(cond, what):
    print(("ok   " if cond else "FAIL ") + what)
    if not cond:
        FAILS.append(what)


# ------------------------------------------------------------------ fake Zammad
class Z:
    orgs, users, tickets, articles, calls = {}, {}, {}, [], []
    down = False
    unindexed = set()       # users Zammad's search doesn't find (yet)
    next_id = [100]

    @classmethod
    def nid(cls):
        cls.next_id[0] += 1
        return cls.next_id[0]


Z.users[1] = {"id": 1, "login": "monitoring-hub", "firstname": "Monitoring", "lastname": "Hub", "organization_id": None}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body=None):
        b = json.dumps(body if body is not None else {}).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}")

    def _go(self, method):
        Z.calls.append((method, self.path))
        if Z.down:
            return self._send(503, {"error": "maintenance"})
        if self.headers.get("Authorization") != f"Token token={TOKEN}":
            return self._send(401, {"error": "authentication failed"})
        p, _, qs = self.path.partition("?")
        if not p.startswith("/api/v1/"):
            return self._send(404, {"error": "not found"})
        parts = p[len("/api/v1/"):].split("/")
        body = self._body() if method in ("POST", "PUT") else {}
        if parts == ["users", "me"]:
            return self._send(200, Z.users[1])
        if parts == ["groups"]:
            return self._send(200, [{"id": 1, "name": "Users", "active": True}, {"id": 2, "name": "IT", "active": True}])
        if parts == ["organizations"]:
            if method == "GET":
                page = int(dict(x.split("=") for x in qs.split("&") if "=" in x).get("page", 1))
                return self._send(200, list(Z.orgs.values()) if page == 1 else [])
            o = {"id": Z.nid(), "name": body["name"]}
            Z.orgs[o["id"]] = o
            return self._send(201, o)
        if len(parts) == 2 and parts[0] == "organizations" and method == "GET":
            o = Z.orgs.get(int(parts[1]))
            if not o:
                return self._send(404, {"error": "no org"})
            return self._send(200, dict(o, member_ids=[u["id"] for u in Z.users.values() if u.get("organization_id") == o["id"]]))
        if len(parts) == 2 and parts[0] == "users" and method == "GET" and parts[1].isdigit():
            return self._send(200, Z.users[int(parts[1])])
        if parts == ["users", "search"]:
            q = dict(x.split("=") for x in qs.split("&") if "=" in x).get("query", "")
            return self._send(200, [u for u in Z.users.values() if q and q in (u.get("login") or "")
                                    and u["id"] not in Z.unindexed])
        if parts == ["users"] and method == "GET":
            page = int(dict(x.split("=") for x in qs.split("&") if "=" in x).get("page", 1))
            return self._send(200, list(Z.users.values()) if page == 1 else [])
        if parts == ["users"] and method == "POST":
            if any((u.get("login") or "").lower() == body.get("login", "").lower() for u in Z.users.values()):
                return self._send(422, {"error": "Login has already been taken"})
            u = dict(body, id=Z.nid())
            Z.users[u["id"]] = u
            return self._send(201, u)
        if len(parts) == 2 and parts[0] == "users" and method == "PUT":
            Z.users[int(parts[1])].update(body)
            return self._send(200, Z.users[int(parts[1])])
        if parts == ["tickets"] and method == "POST":
            for f in ("title", "group", "customer_id", "article"):
                if f not in body:
                    return self._send(422, {"error": f"missing {f}"})
            if Z.users[body["customer_id"]].get("organization_id") != body.get("organization_id"):
                return self._send(422, {"error": "organization not one of the customer's"})
            t = {"id": Z.nid(), "number": str(31000 + len(Z.tickets)), "title": body["title"], "group": body["group"],
                 "customer_id": body["customer_id"], "organization_id": body.get("organization_id"),
                 "priority": body.get("priority"), "state": body.get("state", "new"), "tags": body.get("tags", ""),
                 "updated_at": "2026-12-15T09:00:00Z"}
            Z.tickets[t["id"]] = t
            Z.articles.append(dict(body["article"], ticket_id=t["id"]))
            return self._send(201, t)
        if len(parts) == 2 and parts[0] == "tickets":
            t = Z.tickets.get(int(parts[1]))
            if not t:
                return self._send(404, {"error": "Couldn't find Ticket"})
            if method == "PUT":
                art = body.pop("article", None)
                t.update(body)
                if art:
                    Z.articles.append(dict(art, ticket_id=t["id"]))
            return self._send(200, t)
        if parts == ["ticket_articles"] and method == "POST":
            if int(body["ticket_id"]) not in Z.tickets:
                return self._send(404, {"error": "no ticket"})
            Z.articles.append(body)
            return self._send(201, dict(body, id=Z.nid()))
        return self._send(404, {"error": f"fake has no {method} {p}"})

    def do_GET(self):
        self._go("GET")

    def do_POST(self):
        self._go("POST")

    def do_PUT(self):
        self._go("PUT")


srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
ZURL = f"http://127.0.0.1:{srv.server_address[1]}"

# ------------------------------------------------------------------ the hub side
import zammad as Zm  # noqa: E402
import noise  # noqa: E402
import expected_off  # noqa: E402

NOW = time.time()


def iso(t):
    from datetime import datetime, timezone
    return datetime.fromtimestamp(t, timezone.utc).isoformat().replace("+00:00", "Z")


def alert(lab, start, status="firing", end=None, summary="C: is 95% full"):
    a = {"status": status, "labels": dict(lab), "annotations": {"summary": summary, "description": "Free space is low."},
         "startsAt": iso(start), "endsAt": iso(end) if end else "0001-01-01T00:00:00Z",
         "fingerprint": "fp-" + lab["alertname"] + lab.get("instance", "")}
    noise.record(a)
    return a


def notes(tid):
    return [a for a in Z.articles if int(a["ticket_id"]) == tid]


def entry(lab):
    return Zm.state()["open"].get(Zm._key(lab))


DISK = {"customer": "acme", "instance": "PC1:9182", "alertname": "DiskSpaceLow", "severity": "critical", "volume": "C:"}
WARN = {"customer": "acme", "instance": "PC2", "alertname": "HighCpuUsage", "severity": "warning"}
INFO = {"customer": "acme", "instance": "PC2", "alertname": "MachineRebooted", "severity": "info"}

# 1. not set up: nothing happens, nothing raises
check(Zm.on_alert(alert(DISK, NOW - 600)) is None, "not set up: no ticket, no error")
check(not Z.calls, "not set up: Zammad not called")

# 2. settings: wrong token refused, right one saved; unknown group refused
try:
    Zm.action({"op": "save", "url": ZURL + "/", "token": "wrongtoken1234567890", "group": "Users", "sev_critical": "on",
               "enabled": "on", "staff": "on"}, "admin")
    check(False, "a wrong token isn't saved")
except ValueError as e:
    check("401" in str(e) and not os.path.exists(Zm.FILE), "a wrong token isn't saved (401 explained)")
try:
    Zm.action({"op": "save", "url": ZURL, "token": TOKEN, "group": "Nope", "sev_critical": "on", "enabled": "on"}, "admin")
    check(False, "an unknown group isn't saved")
except ValueError as e:
    check("no group 'Nope'" in str(e), "an unknown group isn't saved, and the groups are listed")
msg = Zm.action({"op": "save", "url": ZURL + "/#dashboard", "token": TOKEN, "group": "IT", "sev_critical": "on",
                 "enabled": "on", "staff": "on", "close": "close", "org_acme": "Acme Ltd"}, "admin")
check("signed in to Zammad as Monitoring Hub" in msg, f"saved: {msg}")
import store  # noqa: E402
check(oct(os.stat(store.db_path()).st_mode & 0o777) == "0o600", "the hub database (with the token) is 600")
check(Zm.conf()["url"] == ZURL, "address cleaned (no /#dashboard)")
msg2 = Zm.action({"op": "save", "url": ZURL, "token": "", "group": "IT", "sev_critical": "on", "enabled": "on",
                  "staff": "on", "org_acme": "Acme Ltd"}, "admin")
check(Zm.conf()["token"] == TOKEN, "an empty token box keeps the saved token")

# 3. a critical alert opens one ticket under the customer's organisation
a1 = alert(DISK, NOW - 600)
r = Zm.on_alert(a1, ("Clean up disk", "Done: freed 4 GB"))
t = Z.tickets.get(entry(DISK)["id"]) if entry(DISK) else None
check(r and r["did"] == "opened" and t, "critical alert opens a ticket")
org = Z.orgs.get(t["organization_id"]) if t else None
check(org and org["name"] == "Acme Ltd", "ticket is under the mapped organisation (made in Zammad)")
cu = Z.users.get(t["customer_id"]) if t else {}
check(cu.get("login") == "monitoring-hub-acme" and not cu.get("email"), "customer is the hub's user for acme, with no email")
check(t and t["group"] == "IT" and t["priority"] == "3 high", "group and priority from the settings and severity")
check(t and t["title"].startswith("PC1: C: is 95% full"), f"title names machine and problem: {t and t['title']}")
check(t and "DiskSpaceLow" in t["tags"] and "PC1" in t["tags"], "tags: alert and machine")
first = notes(t["id"])[0]["body"] if t else ""
check("http://hub.test:8080/machine?tab=health&amp;m=acme%7CPC1%3A9182" in first, "first article links to the machine page")
check("Auto-heal ran: <b>Clean up disk</b>" in first, "first article names the auto-heal that ran")
check(r["url"] == f"{ZURL}/#ticket/zoom/{t['id']}", "ticket link")
tid = t["id"]

# 4. severity setting, info never
check(Zm.on_alert(alert(WARN, NOW - 600)) is None, "warning alert: no ticket with 'critical only'")
check(Zm.on_alert(alert(INFO, NOW - 600)) is None, "info alert: never a ticket")
check(Zm.on_alert(alert({"customer": "acme", "alertname": "SwitchedOffLongerThanUsual", "severity": "critical",
                         "instance": "PC9"}, NOW)) is None, "switched-off reminder: never a ticket")
_orig_is_set = expected_off.is_set
expected_off.is_set = lambda c, i: i.split(":")[0].upper() == "SRV9"
check(Zm.on_alert(alert({"customer": "acme", "alertname": "MachineDown", "severity": "critical", "instance": "SRV9"}, NOW)) is None,
      "machine switched off on purpose: no ticket")
expected_off.is_set = _orig_is_set

# 5. Alertmanager re-sends: no note; a day later one internal "still happening" note
n0 = len(notes(tid))
r = Zm.on_alert(a1)
check(r["did"] == "none" and len(notes(tid)) == n0, "re-send of the same firing adds nothing")
with Zm._locked():
    s = Zm.state(); s["open"][Zm._key(DISK)]["last_note"] = NOW - 25 * 3600; Zm._save(s)
r = Zm.on_alert(a1)
check(r["did"] == "noted" and notes(tid)[-1]["internal"] and "Still happening" in notes(tid)[-1]["body"],
      "a day of re-sends: one internal 'still happening' note")

# 6. same problem firing again (new start) while open: a note, same ticket
a2 = alert(DISK, NOW - 300)
r = Zm.on_alert(a2)
check(r["did"] == "noted" and "Happened again" in notes(tid)[-1]["body"] and len(Z.tickets) == 1,
      "fires again while open: 'happened again' note on the same ticket")

# 7. clears: fixed-at note naming auto-heal and a Fix it button, ticket closed
import actions as A  # noqa: E402
A.audit({"customer": "acme", "machine": "PC1:9182", "action": "fix", "fix": "restart-service",
         "params": {"service": "Spooler"}, "stage": "done", "user": "admin"})
r = Zm.on_alert(alert(DISK, NOW - 300, "resolved", NOW - 60))
body = notes(tid)[-1]["body"]
check(r["did"] == "closed" and Z.tickets[tid]["state"] == "closed", "alert clears: ticket closed")
check("Fixed at" in body and "auto-heal ran &#x27;Clean up disk&#x27;" in body and "admin ran &#x27;Restart service Spooler&#x27;" in body,
      f"fixed-at note names auto-heal and the Fix it: {body[:160]}")

# 8. back within a day: same ticket re-opened
r = Zm.on_alert(alert(DISK, NOW - 30))
check(r["did"] == "reopened" and Z.tickets[tid]["state"] == "open" and "It's back" in notes(tid)[-1]["body"],
      "back within a day: ticket re-opened with a note")
Zm.on_alert(alert(DISK, NOW - 30, "resolved", NOW - 20))
check(Z.tickets[tid]["state"] == "open" and entry(DISK)["state"] == "clearing",
      "third come-and-go in 6 hours (flapping): the clear waits an hour")
with Zm._locked():
    s = Zm.state(); s["open"][Zm._key(DISK)]["cleared_at"] = NOW - 3700; Zm._save(s)
Zm.tick()
check(Z.tickets[tid]["state"] == "closed", "clear for an hour: closed again")

# 9. back after more than a day: a new ticket
with Zm._locked():
    s = Zm.state(); s["open"][Zm._key(DISK)]["cleared_at"] = NOW - 2 * 86400; Zm._save(s)
r = Zm.on_alert(alert(DISK, NOW - 10))
check(r["did"] == "opened" and entry(DISK)["id"] != tid and len(Z.tickets) == 2, "back after a day: a new ticket")
tid2 = entry(DISK)["id"]

# 10. a person closed it in Zammad: re-sends leave it alone, a new firing re-opens it (closed recently)
Z.tickets[tid2]["state"] = "closed"
Z.tickets[tid2]["close_at"] = iso(time.time() - 600)
n0 = len(notes(tid2))
r = Zm.on_alert(alert(DISK, NOW - 10))
check(r["did"] == "none" and len(notes(tid2)) == n0, "closed by a person: re-sends add nothing")
r = Zm.on_alert(alert(DISK, NOW - 5))
check(r["did"] == "reopened" and Z.tickets[tid2]["state"] == "open", "closed by a person, fires again: re-opened")
# deleted in Zammad: a new ticket
del Z.tickets[tid2]
r = Zm.on_alert(alert(DISK, NOW - 2))
check(r["did"] == "opened" and entry(DISK)["id"] != tid2, "ticket deleted in Zammad: a new one")
tid3 = entry(DISK)["id"]

# 11. Zammad down: queued, then sent by watchers' tick
CPU = {"customer": "acme", "instance": "SRV1", "alertname": "HighCpuUsage", "severity": "critical"}
Z.down = True
check(Zm.on_alert(alert(CPU, NOW - 100)) is None, "Zammad down: no ticket, no error")
check(len(Zm.state()["queue"]) == 1 and "503" in Zm.state()["last_error"]["error"], "Zammad down: queued, error kept")
check("waiting to be sent" in Zm.card("x", Zm._esc, ["acme"]), "settings card shows the queue")
print("     tick while down:", Zm.tick())
check(len(Zm.state()["queue"]) == 1, "still down: stays queued")
Z.down = False
print("     tick:", Zm.tick())
check(not Zm.state()["queue"] and entry(CPU) and "last_error" not in Zm.state(), "back up: tick sends the queued ticket")

# 12. flapping: a clear doesn't close until it has stayed clear for an hour
FL = {"customer": "acme", "instance": "PC4", "alertname": "ServiceStopped", "severity": "critical", "service": "Spooler"}
for i in range(3):
    fa = alert(FL, NOW - 3000 + i * 600)
    Zm.on_alert(fa)
    Zm.on_alert(alert(FL, NOW - 3000 + i * 600, "resolved", NOW - 2900 + i * 600))
e = entry(FL)
check(e and e["state"] == "clearing" and Z.tickets[e["id"]]["state"] != "closed", "flapping: clear waits, ticket stays open")
check(len([x for x in Z.tickets.values() if "Spooler" in x["tags"] or x["title"].startswith("PC4")]) == 1,
      "flapping: still one ticket")
with Zm._locked():
    s = Zm.state(); s["open"][Zm._key(FL)]["cleared_at"] = NOW - 4000; Zm._save(s)
Zm.tick()
check(Z.tickets[e["id"]]["state"] == "closed", "flapping: closed by tick after an hour clear")

# 13. Ignore closes the ticket
Zm.on_ignored({"customer": "acme", "alertname": "HighCpuUsage", "instance": "SRV1"}, 168, "admin")
ct = Z.tickets[entry(CPU)["id"]]
check(ct["state"] == "closed" and "ignored in the hub by admin" in notes(ct["id"])[-1]["body"], "Ignore closes its ticket")

# 14. pending close / note-only modes
Zm.action({"op": "save", "url": ZURL, "token": TOKEN, "group": "IT", "sev_critical": "on", "sev_warning": "on",
           "enabled": "on", "staff": "on", "close": "pending", "org_acme": "Acme Ltd"}, "admin")
Zm.on_alert(alert(WARN, NOW - 50))
check(entry(WARN) and Z.tickets[entry(WARN)["id"]]["priority"] == "2 normal", "warnings ticked: warning opens a normal ticket")
Zm.on_alert(alert(WARN, NOW - 50, "resolved", NOW - 5))
wt = Z.tickets[entry(WARN)["id"]]
check(wt["state"] == "pending close" and wt.get("pending_time"), "pending close mode")

# 15. staff report: ticket with the Live check attached, under the member of staff when their sign-in matches
acme_org = next(o["id"] for o in Z.orgs.values() if o["name"] == "Acme Ltd")
Z.users[900] = {"id": 900, "login": "jane.doe@acme.test", "email": "jane.doe@acme.test", "firstname": "Jane",
                "lastname": "Doe", "organization_id": acme_org}
Z.users[901] = {"id": 901, "login": "john.smith@acme.test", "email": "john.smith@acme.test", "firstname": "John",
                "lastname": "Smith", "organization_id": acme_org}
r = Zm.staff_report("acme", "PC5", "ACME\\jdoe", "Slow", "", "<p>x</p>", NOW)
check(r and r["staff"] and Z.tickets[int(r["url"].rsplit("/", 1)[1])]["customer_id"] == 900,
      "staff report from ACME\\jdoe is filed under Jane Doe")
r = Zm.staff_report("acme", "PC5", "ACME\\someone", "Slow", "", "<p>x</p>", NOW)
check(r and not r["staff"], "an unknown sign-in goes under the hub's user")
r = Zm.staff_report("acme", "PC3:9182", "jsmith", "Printer won't print", "since lunch", "<h3>Live check</h3><ul><li>ok</li></ul>", NOW)
st = Z.tickets.get(int(r["url"].rsplit("/", 1)[1])) if r else None
att = (notes(st["id"])[0].get("attachments") or [{}])[0] if st else {}
import base64  # noqa: E402
check(st and st["title"] == "PC3: Printer won't print (jsmith)" and "staff-report" in st["tags"], "staff report opens a ticket")
check(att.get("mime-type") == "text/html" and b"Live check" in base64.b64decode(att.get("data", "")),
      "staff report: Live check attached")

# 16. machine page line and settings card
line = Zm.machine_line("acme", "PC1:9182", Zm._esc)
check(f"#{Z.tickets[tid3]['number']}" in line and "1 open ticket" in line, f"machine page Tickets line: {line[:120]}")
check("search Zammad for PC3" in Zm.machine_line("acme", "PC3", Zm._esc) and "Printer" in Zm.machine_line("acme", "PC3", Zm._esc),
      "machine page lists the staff report ticket")
Zm._ORGS.clear()     # the earlier card was drawn while Zammad was down
card = Zm.card("x", Zm._esc, ["acme", "home"])
check("Acme Ltd" in card and "<datalist id=zorgs><option value='Acme Ltd'>" in card and "org_home" in card and "Recent tickets from the hub" in card and TOKEN not in card,
      "settings card: organisations, recent tickets, token never shown")

# 17. test ticket button
m = Zm.action({"op": "test", "c": "home"}, "admin")
check("made under 'home'" in m and any(o["name"] == "home" for o in Z.orgs.values()), f"test ticket: {m}")

# 17b. a hub user made on an earlier, failed try that Zammad's search can't find (seen live: 422 Login has already
# been taken): found and reused, also when it isn't in the organisation
Z.users[950] = {"id": 950, "login": "monitoring-hub-bwl", "firstname": "Monitoring hub", "lastname": "bwl",
                "organization_id": None}
Z.unindexed.add(950)
m = Zm.action({"op": "test", "c": "bwl"}, "admin")
bwl_t = [t for t in Z.tickets.values() if t["customer_id"] == 950]
check("Zammad works" in m and bwl_t and Z.users[950]["organization_id"] == bwl_t[0]["organization_id"],
      f"user from an earlier failed try is found and reused: {m}")
check(sum(1 for u in Z.users.values() if u.get("login") == "monitoring-hub-bwl") == 1, "no second bwl user")

# 18. the alert assistant: ticket number in the email, AI advice as an internal note
import alert_app  # noqa: E402
import incidents  # noqa: E402
_real_intercept = incidents.intercept
incidents.intercept = lambda a: False      # hub 2.67.0: this checks the one-alert path (test_incidents.py does grouping)
sent = []
alert_app.send_email = lambda subj, html, text, *a: sent.append((subj, html, text))
alert_app.ask_claude = lambda *a, **k: alert_app.Advice(headline="SRV2 disk nearly full", what_is_happening="x",
                                                        likely_causes=["logs"], fix_now=["clean"], prevent=[],
                                                        urgency="today", caveats="none")
alert_app.machine_snapshot = lambda *a: {}
import investigate  # noqa: E402
investigate.gather = lambda *a, **k: {}
import push  # noqa: E402
push.alert = lambda *a, **k: False
import autoheal  # noqa: E402
autoheal.maybe_run = lambda lab: (None, None, None)
D2 = {"customer": "acme", "instance": "SRV2", "alertname": "DiskSpaceLow", "severity": "critical", "volume": "D:"}
a = alert(D2, time.time() - 30)
noise_rows = len(noise.history())
alert_app.handle({"alerts": [a]})
e = entry(D2)
check(e and sent and f"#{e['number']}" in sent[-1][1] and "Ticket opened" in sent[-1][2], "alert email carries the ticket number")
check(e and any(n.get("internal") and "Hub's AI advice" in n["body"] for n in notes(e["id"])), "AI advice added as an internal note")
alert_app.handle({"alerts": [dict(a, status="resolved", endsAt=iso(time.time()))]})
check(e and Z.tickets[e["id"]]["state"] == "pending close", "alert assistant: resolved alert closes the ticket")

# 18b. hub 2.67.1: an incident (several alerts at one office) is ONE ticket listing every alert, with the timeline link;
# alerts that join are a note; the ticket closes when the incident is over
import incidents as INC  # noqa: E402
INC.intercept = _real_intercept
INC.HOLD_S = 3600
INC._am_alerts = lambda: []
INC._active = lambda: []
INC._sites = lambda cust: {}
import common as _cm  # noqa: E402
_cm.prom = lambda q, at=None: []
INC.timeline = lambda inc: []
INC.advice = lambda inc, ev=None: None
sent.clear()
n_t = len(Z.tickets)
SW = {"customer": "acme", "alertname": "SwitchUnreachable", "severity": "critical", "instance": "SW-1", "job": "snmp_switch"}
P1 = {"customer": "acme", "alertname": "MachineDown", "severity": "critical", "instance": "PC11:9182", "job": "windows"}
P2 = {"customer": "acme", "alertname": "MachineDown", "severity": "critical", "instance": "PC12:9182", "job": "windows"}
P3 = {"customer": "acme", "alertname": "MachineDown", "severity": "critical", "instance": "PC13:9182", "job": "windows"}
al = [dict(alert(x, time.time() - 20), fingerprint=f"fp{i}") for i, x in enumerate((SW, P1, P2))]
alert_app.handle({"alerts": al})
INC.flush(force=True)
inc_e = [e for e in Zm.state()["open"].values() if e.get("incident")]
it = Z.tickets.get(inc_e[0]["id"]) if inc_e else None
check(len(Z.tickets) == n_t + 1 and it, f"incident: one ticket, not three ({len(Z.tickets) - n_t} made)")
first = notes(it["id"])[0]["body"] if it else ""
check(it and "incident, 3 problems, likely a switch" in it["title"] and "incident" in it["tags"], f"incident ticket title and tag: {it and it['title']}")
check(all(x in first for x in ("SW-1", "PC11", "PC12")) and "/incident?id=" in first,
      "the ticket lists every alert and links the timeline")
check(sent and inc_e and f"#{inc_e[0]['number']}" in sent[-1][1], "the incident email carries the ticket number")
iid = inc_e[0]["incident"] if inc_e else ""
alert_app.handle({"alerts": [dict(alert(P3, time.time() - 5), fingerprint="fp9")]})
INC.flush(force=True)
INC._updates(force=True)
check(it and "1 more alert joined" in notes(it["id"])[-1]["body"] and "PC13" in notes(it["id"])[-1]["body"],
      "an alert that joins is added to the ticket as a note")
check(len(Z.tickets) == n_t + 1, "and doesn't open a ticket of its own")
for i, a in enumerate(al + [dict(alert(P3, time.time() - 5), fingerprint="fp9")]):
    alert_app.handle({"alerts": [dict(a, status="resolved", endsAt=iso(time.time()))]})
check(it and Z.tickets[it["id"]]["state"] in ("closed", "pending close") and "Incident over" in notes(it["id"])[-1]["body"],
      f"incident over: ticket closed with a summary ({it and Z.tickets[it['id']]['state']})")
check(it and f"ticket #{it['number']}" in INC.page(iid), "the incident page links its ticket")
INC.intercept = lambda a: False

# 19. paused: nothing new
Zm.action({"op": "save", "url": ZURL, "token": TOKEN, "group": "IT", "sev_critical": "on", "staff": "on"}, "admin")
check(Zm.on_alert(alert({"customer": "acme", "instance": "PC7", "alertname": "DiskSpaceLow", "severity": "critical"}, NOW)) is None,
      "paused: no tickets")
check(Zm.staff_report("acme", "PC3", "a", "b", "", "<p>x</p>", NOW) is None, "paused: no staff tickets")

print("\n" + ("All Zammad checks passed." if not FAILS else f"{len(FAILS)} FAILED: " + "; ".join(FAILS)))
srv.shutdown()
sys.exit(1 if FAILS else 0)
