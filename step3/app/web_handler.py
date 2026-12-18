"""HTTP request handler (routing, sign-in, POST actions) and serve().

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


class Handler(BaseHTTPRequestHandler):
    tls = False

    def _redirected(self):
        """On plain http with HUB_HTTP_REDIRECT=1, send browsers to https (the hub's own checks on 127.0.0.1 are left alone)."""
        if self.tls or not REDIRECT or self.client_address[0] in ("127.0.0.1", "::1"):
            return False
        host = (self.headers.get("Host") or "").split(":")[0] or "localhost"
        self.send_response(308)
        self.send_header("Location", f"https://{host}:{TLS_PORT}{self.path}")
        self.end_headers()
        return True

    def _authed(self):
        """Signed in with the session cookie (login page), or the old user:password header from the hub itself
        (or from anywhere while two-factor is off). Otherwise browsers go to the login page."""
        import webauth
        self.user = USER
        if webauth.session_user(webauth.cookie_token(self.headers.get("Cookie"))):
            return True
        ip = self.client_address[0]
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Basic ") and (ip in webauth.LOCAL or not webauth.twofa_on()):
            if not webauth.locked(ip):
                want = "Basic " + base64.b64encode(f"{USER}:{PASS}".encode()).decode()
                if PASS and hmac.compare_digest(auth, want):
                    return True
                try:
                    tried = base64.b64decode(auth[6:]).decode(errors="replace").split(":", 1)[0]
                except ValueError:
                    tried = ""
                webauth.failed(ip, tried)
            self.send_response(401)
            self.end_headers()
            return False
        self.send_response(303)
        nxt = self.path if self.command == "GET" else "/"
        self.send_header("Location", "/login" + ("" if nxt == "/" else "?next=" + __import__("urllib.parse").parse.quote(nxt, safe="")))
        self.end_headers()
        return False

    def _html(self, page, code=200, cookie=None):
        data = page.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _login(self):
        import webauth
        import time as _t
        ip = self.client_address[0]
        if self.command == "GET":
            q = {k: v[0] for k, v in parse_qs(urlparse(self.path).query).items()}
            if webauth.session_user(webauth.cookie_token(self.headers.get("Cookie"))):
                self.send_response(303)
                self.send_header("Location", webauth.safe_next(q.get("next")))
                self.end_headers()
                return
            info = "You're signed out." if q.get("out") == "1" else ""
            return self._html(webauth.login_page(q.get("next", "/"), "", info, f"v{HUB_VERSION}"))
        n = int(self.headers.get("Content-Length", 0) or 0)
        q = {k: v[0] for k, v in parse_qs(self.rfile.read(min(n, 4000)).decode(errors="replace")).items()}
        user, nxt = q.get("user", "")[:80], q.get("next", "/")
        wait = webauth.locked(ip)
        if wait:
            return self._html(webauth.login_page(nxt, f"Too many wrong tries from this address. Try again in {wait // 60 + 1} minutes.",
                                                 "", f"v{HUB_VERSION}", user), 429)
        if not webauth.check_password(user, q.get("password", ""), USER, PASS) or not webauth.check_code(q.get("code", "")):
            webauth.failed(ip, user)
            _t.sleep(0.8)
            webauth._audit({"action": "web-login", "stage": "failed", "result": ip, "user": user[:40]})
            err = ("Wrong user name, password or code." if webauth.twofa_on() else "Wrong user name or password.")
            return self._html(webauth.login_page(nxt, err, "", f"v{HUB_VERSION}", user), 401)
        webauth.succeeded(ip)
        token, age = webauth.create_session(user, q.get("remember") == "1", ip, self.headers.get("User-Agent", ""))
        webauth._audit({"action": "web-login", "stage": "done", "result": ip, "user": user[:40]})
        self.send_response(303)
        self.send_header("Set-Cookie", webauth.set_cookie(token, age, self.tls))
        self.send_header("Location", "/today" if webauth.safe_next(nxt) == "/" else webauth.safe_next(nxt))
        self.end_headers()

    def _logout(self):
        import webauth
        webauth.end_session(webauth.cookie_token(self.headers.get("Cookie")))
        self.send_response(303)
        self.send_header("Set-Cookie", webauth.clear_cookie(self.tls))
        self.send_header("Location", "/login?out=1")
        self.end_headers()

    def _grafana(self):
        import logs
        if self.path == "/grafana":
            self.send_response(301)
            self.send_header("Location", "/grafana/")
            self.end_headers()
            return
        logs.proxy(self, getattr(self, "user", USER) or USER)

    def _grafana_only(self):
        """PUT / DELETE / PATCH: only Grafana uses them (saving dashboards and the like)."""
        if self._redirected():
            return
        if not urlparse(self.path).path.startswith("/grafana/"):
            self.send_response(405)
            self.end_headers()
            return
        if not self._authed():
            return
        return self._grafana()

    do_PUT = do_DELETE = do_PATCH = _grafana_only

    FONTS = {"inter.woff2", "spacegrotesk.woff2"}

    def _font(self):
        """Bundled fonts (OFL, app/fonts/). Public like /login, which uses them; fixed names only."""
        name = urlparse(self.path).path[len("/fonts/"):]
        f = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fonts", name)
        if name not in self.FONTS or not os.path.isfile(f):
            self.send_response(404)
            self.end_headers()
            return
        with open(f, "rb") as fh:
            data = fh.read()
        self.send_response(200)
        self.send_header("Content-Type", "font/woff2")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "public, max-age=31536000, immutable")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.startswith("/agent/v1/"):      # hub 2.58.0: job channel (its own sign-in, HTTPS only)
            return __import__("agent_jobs").handle(self)
        if self.path.startswith("/logs/v1/"):       # hub 2.62.0: Linux log senders (customer log token, HTTPS only)
            return __import__("logs").handle_push(self)
        if self.path.startswith("/sd/"):
            return self._sd()
        if self.path.startswith("/site/v1/"):      # hub 2.69.0: the site helper (site's bearer token, like /sd)
            return __import__("site_setup").handle(self, "GET")
        if self._redirected():
            return
        if urlparse(self.path).path.startswith("/api/"):
            return __import__("api").handle(self, sys.modules["investigate_web"])
        if urlparse(self.path).path == "/login":
            return self._login()
        if urlparse(self.path).path.startswith("/fonts/"):
            return self._font()
        if not self._authed():
            return
        u = urlparse(self.path)
        if u.path == "/grafana" or u.path.startswith("/grafana/"):     # hub 2.62.0: Grafana behind the hub's sign-in
            return self._grafana()
        if u.path == "/hub.crt" and TLS_ON:
            with open(TLS_CERT, "rb") as f:
                data = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "application/x-x509-ca-cert")
            self.send_header("Content-Disposition", "attachment; filename=hub.crt")
            self.end_headers()
            self.wfile.write(data)
            return
        if u.path.startswith("/phone-vpn/") and u.path.endswith(".conf"):
            import phone_vpn
            txt = phone_vpn.conf_text(u.path[len("/phone-vpn/"):-len(".conf")])
            if txt is None:
                self.send_error(404, "Already set up (the hub forgot the key), or unknown phone")
                return
            data = txt.encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", "attachment; filename=titt-hub.conf")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)
            return
        if u.path == "/wifi-gpo.ps1":
            import wifi_gpo
            c = (parse_qs(u.query).get("c") or [""])[0]
            try:
                if c not in customers():
                    raise ValueError("unknown customer")
                body = wifi_gpo.script_file(c).encode("utf-8")
            except Exception as e:
                self.send_error(404, str(e)[:200])
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Disposition", "attachment; filename=Make-WifiAgentGpo.ps1")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if u.path == "/disk-scan-status":      # hub 2.59.0: the Disk space tab reloads itself when a scan finishes
            import diskspace
            qq = parse_qs(u.query)
            sel, vol = (qq.get("m") or [""])[0], (qq.get("vol") or [""])[0]
            body = b"0"
            if "|" in sel and re.fullmatch(r"[A-Za-z]:", vol or ""):
                body = b"1" if diskspace.get(*sel.split("|", 1), vol)["busy"] else b"0"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if u.path in ("/perf-data", "/perf-rec.csv"):      # hub 2.60.0: Machine > Performance
            return self._perf_get(u)
        if u.path == "/live-result":
            job = (parse_qs(u.query).get("job") or [""])[0]
            res = live_result(job)
            body = (res or "").encode()
            self.send_response(404 if res is None else 200 if res else 202)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if u.path in ("/docs.md", "/docs.html"):
            import docs
            c = (parse_qs(u.query).get("c") or [""])[0]
            if c not in customers():
                self.send_response(404)
                self.end_headers()
                return
            d = docs.build(c)
            md = u.path.endswith(".md")
            body = (docs.markdown(d) if md else docs.standalone(d)).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/markdown; charset=utf-8" if md else "text/html; charset=utf-8")
            if md:
                self.send_header("Content-Disposition", f"attachment; filename={c}-network-{datetime.now():%Y-%m-%d}.md")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        m_sj = re.fullmatch(r"/site-join/([a-z][a-z0-9-]{1,39})\.cmd", u.path)
        if m_sj and m_sj.group(1) in customers():         # hub 2.75.0: one set-up file for every PC at a site
            import site_ready
            try:
                got = site_ready.join_file(m_sj.group(1))
            except Exception as e:
                logging.exception("site set-up file failed")
                got, err = None, str(e)
            else:
                err = "There's no set-up file for this site now: press Put the agent on every PC on Customer > Agents."
            data = (got[1] if got else err.encode())
            self.send_response(200 if got else 404)
            self.send_header("Content-Type", "application/octet-stream" if got else "text/plain; charset=utf-8")
            if got:
                self.send_header("Content-Disposition", f"attachment; filename={got[0]}")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        m_pc = re.fullmatch(r"/pc-setup/([0-9a-f]{8})\.cmd", u.path)
        if m_pc:                                      # hub 2.74.0: one PC's set-up file (no site box)
            import pc_vpn
            try:
                got = pc_vpn.setup_file(m_pc.group(1))
            except Exception as e:
                logging.exception("PC set-up file failed")
                got = None
                err = str(e)
            else:
                err = "That PC's set-up file is gone (the PC is set up, or it was removed)."
            if not got:
                data = err.encode()
                self.send_response(404)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            fname, data = got
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition", f"attachment; filename={fname}")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        m_on = re.fullmatch(r"/onboard/([a-z][a-z0-9-]{1,29})\.(sh|ps1)", u.path)
        if m_on:
            import onboard
            data = onboard.installer(m_on.group(1))
            if data is not None and m_on.group(2) == "ps1":        # hub 2.72.0: Hyper-V or Windows services site box
                import site_install
                data = ("\ufeff" + site_install.ps_script(m_on.group(1), data.decode())).encode("utf-8")
            elif data is not None:                                   # hub 2.77.0: the Docker site box has its own script
                import site_install
                data = site_install.sh_script(m_on.group(1), data.decode()).encode()
            if data is None:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            ext = m_on.group(2)
            self.send_header("Content-Type", "text/x-shellscript" if ext == "sh" else "text/plain; charset=utf-8")
            self.send_header("Content-Disposition", f"attachment; filename={'site-install' if ext == 'sh' else 'TITT-Site'}-{m_on.group(1)}.{ext}")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if u.path.startswith("/snapshots/"):      # hub 2.66.0: Settings > Hub health > Test snapshot
            import snapshot
            name = u.path[len("/snapshots/"):]
            p_ = snapshot.path_of(name)
            if not p_:
                self.send_error(404, "Snapshot not found")
                return
            with open(p_, "rb") as f:
                data = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "application/gzip")
            self.send_header("Content-Disposition", f'attachment; filename="{name}"')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if u.path == "/github/agent.zip":
            import github_update as G
            try:
                name, data = G.agent_zip()
            except G.UpdateError as e:
                self.send_response(303)
                self.send_header("Location", "/settings?tab=hub&msg=" + __import__("urllib.parse").parse.quote(str(e)))
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/zip")
            self.send_header("Content-Disposition", f"attachment; filename={name}")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        active, refresh, code = "overview", False, 200
        try:
            host = (self.headers.get("Host") or "localhost").split(":")[0]
            prom_ui = os.environ.get("PROM_UI_URL", f"http://{host}:9090")
            if u.path in OLD_ROUTES:
                new, extra = OLD_ROUTES[u.path]
                self.send_response(301)
                self.send_header("Location", f"{new}?{extra}" + (f"&{u.query}" if u.query else ""))
                self.end_headers()
                return
            if u.path == "/":
                body, refresh = overview(q.get("msg", ""), q.get("c", "")), True
            elif u.path == "/today":
                active, body, refresh = "today", notice(q.get("msg", "")) + today_page(q), True
            elif u.path == "/machine":
                active, body = "machine", machine_page(q, q.get("msg", ""))
            elif u.path == "/incident":      # hub 2.67.0: one incident's timeline (incidents.py)
                import incidents
                active, body = "customer", incidents.page(q.get("id", ""))
            elif u.path == "/customer":
                active, body = "customer", customer_page(q, q.get("msg", ""))
            elif u.path == "/settings":
                active, body = "settings", settings_page(q, q.get("msg", ""), prom_ui)
            elif u.path == "/chat":
                import chat
                active, body = "chat", chat.page(CSRF, q.get("msg", ""))
            elif u.path == "/fix":
                body = fix_page(q.get("t", ""))
            elif u.path == "/silence":
                body = silence_page(q.get("t", ""))
            elif u.path == "/reports/file":
                return self._send_report(q.get("name", ""))
            else:
                body, code = "<div class='card empty'>Page not found.</div>", 404
        except __import__("actions").ActionError as e:
            body, code = f"<div class='notice err'>{esc(e)}</div>", 400
        except Exception as e:
            logging.exception("page failed")
            body, code = f"<div class='notice err'>Error: {esc(e)}</div>", 500
        page = shell(active, body, refresh)
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(page.encode())

    def _json(self, obj, code=200):
        data = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _perf_machine(self, sel):
        """cust, inst for a machine the hub knows, else None."""
        import actions as A
        if "|" not in (sel or ""):
            return None
        cust, inst = sel.split("|", 1)
        return (cust, inst) if cust in customers() and A.role(cust, inst) is not None else None

    def _perf_get(self, u):
        import perf
        qq = {k: v[0] for k, v in parse_qs(u.query).items()}
        if u.path == "/perf-rec.csv":
            rec = perf.get_recording(qq.get("id", ""))
            if not rec:
                self.send_error(404, "No such recording")
                return
            body = ("\ufeff" + perf.to_csv(rec)).encode("utf-8")     # the BOM makes Excel read it as UTF-8
            fn = re.sub(r"[^A-Za-z0-9._-]+", "-", f"{rec['machine'].split(':')[0]}-{rec['name']}")[:80].strip("-") or "recording"
            self.send_response(200)
            self.send_header("Content-Type", "text/csv; charset=utf-8")
            self.send_header("Content-Disposition", f"attachment; filename={fn}.csv")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        cm = self._perf_machine(qq.get("m"))
        if not cm:
            return self._json({"error": "unknown machine"}, 404)
        try:
            span = int(qq["span"]) if qq.get("span", "").isdigit() else None
            return self._json(perf.history(*cm, qq.get("r", "1h"), live=qq.get("r") == "live", span=span))
        except Exception as e:
            logging.exception("perf-data failed")
            return self._json({"error": str(e)[:300]}, 500)

    def _perf_post(self, path, n):
        import actions as A
        import perf
        from urllib.parse import quote
        if path == "/perf-save":
            if n > 4_000_000:
                return self._json({"error": "too much to save at once"}, 413)
            try:
                q = json.loads(self.rfile.read(n).decode("utf-8", "replace"))
            except ValueError:
                return self._json({"error": "bad request"}, 400)
        else:
            q = {k: v[0] for k, v in parse_qs(self.rfile.read(min(n, 4000)).decode()).items()}
        if not isinstance(q, dict) or q.get("csrf") != CSRF:
            return self._json({"error": "The page has expired. Reload it and try again."}, 403)
        cm = self._perf_machine(q.get("m"))
        if not cm:
            return self._json({"error": "unknown machine"}, 404)
        if path == "/perf-live":
            try:
                return self._json(perf.live(*cm))
            except A.ActionError as e:
                return self._json({"error": str(e)[:400]})
            except Exception as e:
                logging.exception("perf live failed")
                return self._json({"error": f"Couldn't sample the machine: {str(e)[:300]}"})
        if path == "/perf-save":
            try:
                rid = perf.save_recording(*cm, q.get("data"), q.get("name", ""), q.get("note", ""), self.user)
                return self._json({"id": rid, "name": perf.get_recording(rid)["name"]})
            except ValueError as e:
                return self._json({"error": str(e)})
        rec = perf.get_recording(q.get("id", ""))
        ok = bool(rec) and (rec["customer"], rec["machine"]) == cm and perf.delete_recording(q["id"], self.user)
        self.send_response(303)
        self.send_header("Location", f"/machine?m={quote(q['m'])}&tab=perf&msg=" + quote("Recording deleted." if ok else "Couldn't find that recording."))
        self.end_headers()

    def _sd(self):
        """Prometheus http_sd for the site (hub 2.25.0): machines the hub added. Bearer token, no web login, no https redirect.
        /sd/direct (hub 2.74.0, from this hub only): the hub's own Prometheus, for PCs of customers with no site box."""
        import discovery
        path = urlparse(self.path).path
        if path == "/sd/direct":
            body = __import__("pc_vpn").sd_direct() if self.client_address[0] == "127.0.0.1" else None
        else:
            m = re.fullmatch(r"/sd/([a-z0-9-]{1,40})/(windows|linux)", path)
            body = discovery.sd_targets(m.group(1), m.group(2), self.headers.get("Authorization", ""), self.client_address[0]) if m and m.group(1) in customers() else None
        if body is None:
            self.send_response(403)
            self.end_headers()
            return
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        if self.path.startswith("/agent/v1/"):      # hub 2.58.0: job channel (its own sign-in, HTTPS only)
            return __import__("agent_jobs").handle(self)
        if self.path.startswith("/logs/v1/"):       # hub 2.62.0: Linux log senders
            return __import__("logs").handle_push(self)
        if self.path.startswith("/site/v1/"):      # hub 2.69.0: the site helper's report
            return __import__("site_setup").handle(self, "POST")
        if self._redirected():
            return
        if urlparse(self.path).path.startswith("/api/"):
            return __import__("api").handle(self, sys.modules["investigate_web"])
        if urlparse(self.path).path == "/login":
            return self._login()
        if urlparse(self.path).path == "/logout":
            return self._logout()
        if not self._authed():
            return
        if urlparse(self.path).path.startswith("/grafana/"):
            return self._grafana()
        import actions as A
        from urllib.parse import quote
        n = int(self.headers.get("Content-Length", 0) or 0)
        if urlparse(self.path).path in ("/perf-live", "/perf-save", "/perf-delete"):
            return self._perf_post(urlparse(self.path).path, n)
        if urlparse(self.path).path == "/actions/hub-upgrade":
            return self._upload_upgrade(n)
        qa = parse_qs(self.rfile.read(min(n, 20000)).decode())
        q = {k: v[0] for k, v in qa.items()}
        path = urlparse(self.path).path
        user = USER
        msg = ""
        if path in ("/fix", "/silence", "/silences/expire"):
            return self._post_link(path, q, user)
        try:
            if q.get("csrf") != CSRF:
                raise A.ActionError("Form expired; reload the page and try again.")
            if path == "/actions/webauth":
                import webauth
                op = q.get("op", "")
                if op == "setup":
                    webauth.start_setup()
                    res = "Scan the code with your authenticator app, then type the code it shows."
                elif op == "confirm":
                    try:
                        webauth.FRESH_CODES[:] = webauth.confirm_setup(q.get("code", ""), user)
                        res = "Two-factor is on. Save the recovery codes below."
                    except ValueError as e:
                        res = str(e)
                elif op == "off":
                    if not webauth.check_code(q.get("code", "")):
                        res = "That code didn't match, so two-factor is still on."
                    else:
                        webauth.disable(user)
                        res = "Two-factor is off."
                elif op == "logout-all":
                    webauth.end_all_sessions()
                    return self._logout()
                else:
                    res = "Unknown request."
                self.send_response(303)
                self.send_header("Location", "/settings?tab=hub&msg=" + quote(res) + "#signin")
                self.end_headers()
                return
            if path == "/actions/autoheal":
                import autoheal
                op = q.get("op", "")
                if op == "limit":
                    res = autoheal.set_limit(q.get("limit", ""), user)
                elif op == "resume":
                    res = autoheal.resume(q.get("key", ""), user)
                elif op == "bulk":
                    import fixes
                    changed, bad = 0, []
                    for k, v in q.items():
                        if not k.startswith("mode:") or k[5:] not in fixes.FIXES or autoheal.mode(k[5:]) == v:
                            continue
                        try:
                            autoheal.set_mode(k[5:], v, user)
                            changed += 1
                        except A.ActionError:
                            bad.append(fixes.FIXES[k[5:]][0])
                    res = (f"Saved ({changed} change{'s' if changed != 1 else ''})." if changed else "Nothing changed.") + (
                        f" Not allowed: {', '.join(bad)}." if bad else "")
                else:
                    autoheal.set_mode(q.get("fix", ""), q.get("mode", ""), user)
                    res = "Saved."
                self.send_response(303)
                self.send_header("Location", "/settings?tab=autoheal&msg=" + quote(res))
                self.end_headers()
                return
            if path == "/actions/adclean":
                import ad_cleanup as AC
                cust_ = q.get("c", "")
                if cust_ not in customers():
                    raise A.ActionError("Unknown customer.")
                names = [v for v in qa.get("n", []) if v]
                op = q.get("op")
                if op == "settings":
                    AC.set_conf(cust_, q.get("users", ""), q.get("computers", ""), q.get("keep", ""), user)
                    raise A.ActionError("Clean-up settings saved.")
                if not names:
                    raise A.ActionError("Nothing ticked.")
                fn = {"users": (AC.disable_users, "Users disabled"), "computers": (AC.disable_computers, "Computers disabled"),
                      "delete": (AC.delete_computers, "Computers deleted")}.get(op)
                if not fn:
                    raise A.ActionError("Unknown action.")
                raise A.ActionError("Done: " + AC.summarize(fn[1], fn[0](cust_, names, user)))
            if path == "/actions/agent-all":
                import agent_update
                res = agent_update.update_all(user, q.get("c") or None)
                q["m"] = ""
                raise A.ActionError("Agent update: " + "; ".join(r.rstrip(".") for r in res) + "."
                                    + (" Badges clear within a few minutes." if any(": started" in r for r in res) else ""))
            if path == "/actions/wol-all":
                import wol
                res = wol.setup_all_workstations(q.get("c", ""), user)
                q["m"] = ""
                raise A.ActionError("Wake-on-LAN set-up: " + "; ".join(res))
            if path == "/actions/wgvpn":
                import wgvpn
                cust_ = q.get("c", "")
                if cust_ not in customers():
                    raise A.ActionError("Unknown customer.")
                op, mm = q.get("op"), q.get("m", "")
                q["m"] = ""
                if op == "settings":
                    raise A.ActionError(wgvpn.save_settings(cust_, q, user))
                if op == "learn":
                    found, notes = wgvpn.learn_gateways(cust_, user)
                    raise A.ActionError("Office routers: " + ("; ".join(notes) or "no machines online to ask."))
                if op == "all":
                    raise A.ActionError("Laptop VPN: " + "; ".join(wgvpn.setup_all(cust_, user)))
                if op in ("mark", "unmark") and "|" in mm:
                    raise A.ActionError(wgvpn.mark_router(cust_, mm.split("|", 1)[1], op == "mark", user))
                raise A.ActionError("Unknown action.")
            if path in ("/actions/m365", "/actions/sophos", "/actions/device"):
                cust_ = q.get("c", "")
                if cust_ not in customers():
                    raise A.ActionError("Unknown customer.")
                q["m"] = ""
                op = q.get("op", "")
                try:
                    if path == "/actions/m365":
                        import m365
                        if op == "settings":
                            raise A.ActionError(m365.save_settings(cust_, q.get("tenant", ""), q.get("client_id", ""),
                                                                   q.get("secret", ""), q.get("expiry", ""), user))
                        r = m365.check(cust_)
                        raise A.ActionError("Microsoft 365: " + (f"{len(r['findings'])} finding(s)." if r["ok"] else r.get("error", "failed")))
                    if path == "/actions/sophos":
                        import sophos
                        if op == "settings":
                            raise A.ActionError(sophos.save_settings(cust_, q.get("client_id", ""), q.get("secret", ""), user))
                        r = sophos.check(cust_)
                        raise A.ActionError("Sophos: " + (f"{len(r['machines'])} devices, {len(r['alerts'])} open alerts." if r["ok"] else r.get("error", "failed")))
                    import newdevices
                    if op == "allknown":
                        raise A.ActionError(newdevices.mark_all_known(cust_, user))
                    raise A.ActionError(newdevices.mark(cust_, q.get("mac", ""), {"known": True, "unknown": False}.get(op, "forget"),
                                                        q.get("name", ""), user))
                except (ValueError, __import__("m365").M365Error, __import__("sophos").SophosError) as e:
                    raise A.ActionError(str(e))
            if path in ("/actions/github-settings", "/actions/github-check", "/actions/github-update"):
                import github_update as G
                try:
                    if path == "/actions/github-settings":
                        G.save_conf(q.get("repo", ""), q.get("token", ""))
                        info = G.check(force=True)
                        raise A.ActionError(f"Saved. GitHub answered: latest release v{info.get('version') or '?'}.")
                    if path == "/actions/github-check":
                        info = G.check(force=True)
                        n = G.newer_available(HUB_VERSION)
                        raise A.ActionError(f"Update available: v{n}." if n else f"Up to date (latest release v{info.get('version') or '?'}).")
                    ver = G.install(user)
                    raise A.ActionError(f"Downloading done; upgrade to {ver} started. The page restarts in about 20 seconds; refresh it to see the result.")
                except G.UpdateError as e:
                    raise A.ActionError(str(e))
            if path == "/actions/test-snapshot":
                import snapshot
                q["back"] = "settings"
                ok = snapshot.start(sys.modules["investigate_web"], user, q.get("anon") == "1")
                raise A.ActionError("Recording a test snapshot. It takes a minute or two: this page refreshes by itself."
                                    if ok else "A snapshot is already being recorded.")
            if path == "/actions/healthtest":
                import healthtest
                ok = healthtest.start(sys.modules["investigate_web"], user, q.get("machines") == "1")
                raise A.ActionError("Health test started. It takes about a minute: this page refreshes by itself."
                                    if ok else "A health test is already running.")
            if path == "/actions/extras":         # hub 2.76.0: site extras as forms (the site helper applies them)
                import extras
                cust_ = q.get("c", "")
                if cust_ not in customers():
                    raise A.ActionError("Unknown customer.")
                q["back"] = "agents"
                try:
                    raise A.ActionError(extras.action(cust_, q, user))
                except ValueError as e:
                    raise A.ActionError(str(e))
            if path == "/actions/site-ready":     # hub 2.75.0: Getting this site ready, Put the agent on every PC
                import site_ready
                cust_ = q.get("c", "")
                if cust_ not in customers():
                    raise A.ActionError("Unknown customer.")
                q["back"] = "agents"
                try:
                    raise A.ActionError(site_ready.action(cust_, q, user))
                except ValueError as e:
                    raise A.ActionError(str(e))
            if path == "/actions/pc-vpn":        # hub 2.74.0: PCs with their own VPN (no site box)
                import pc_vpn
                if q.get("c", "") not in customers():
                    raise A.ActionError("Unknown customer.")
                try:
                    raise A.ActionError(pc_vpn.action(q, user))
                except (ValueError, RuntimeError, OSError) as e:
                    raise A.ActionError(str(e))
            if path == "/actions/phone-vpn":
                import phone_vpn
                try:
                    pid, m_ = phone_vpn.action(q, user)
                except (ValueError, RuntimeError, OSError) as e:
                    raise A.ActionError(str(e))
                q["back"], q["m"] = ("phone", pid) if pid else ("hub", "")
                raise A.ActionError(m_)
            if path == "/actions/hub-backup":
                import hub_backup
                hub_backup.request_backup()
                raise A.ActionError("Backup started; it takes a few seconds. Refresh to see it.")
            if path == "/actions/offsite":
                import offsite
                q["back"] = "hub"
                try:
                    m_ = offsite.action(q, user)
                except (ValueError, offsite.OffsiteError) as e:
                    raise A.ActionError(str(e))
                raise A.ActionError(m_)
            if path == "/actions/logs":      # hub 2.62.0
                import logs
                q["back"] = "logs"
                try:
                    m_ = logs.action(q, user)
                except (ValueError, logs.LogsError) as e:
                    raise A.ActionError(str(e))
                raise A.ActionError(m_)
            if path == "/actions/zammad":
                import zammad
                q["back"] = "hub"
                try:
                    m_ = zammad.action(q, user)
                except (ValueError, zammad.ZammadError) as e:
                    raise A.ActionError(str(e))
                raise A.ActionError(m_)
            if path in ("/actions/push-test", "/actions/notify"):
                import notify_settings
                if path == "/actions/push-test":
                    q["op"] = "test-push"
                q["back"] = "hub"
                try:
                    m_ = notify_settings.action(q, user)
                except ValueError as e:
                    raise A.ActionError(str(e))
                except Exception as e:      # a test email that the mail server refused
                    raise A.ActionError(f"Didn't work: {type(e).__name__}: {e}")
                raise A.ActionError(m_)
            if path == "/actions/slim-all":
                import slim
                cust_ = q.get("c", "")
                if cust_ not in customers():
                    raise A.ActionError("Unknown customer.")
                q["m"] = ""
                raise A.ActionError("Slim down Windows: " + "; ".join(slim.slim_all(cust_, user)))
            if path in ("/actions/agent-jobs", "/actions/agent-jobs-connect"):     # hub 2.58.0
                import agent_jobs
                cust_ = q.get("c", "")
                if cust_ not in customers():
                    raise A.ActionError("Unknown customer.")
                q["m"], q["back"] = "", "agents"
                try:
                    if path == "/actions/agent-jobs":
                        raise A.ActionError(agent_jobs.action(q, user))
                    ms = [i for c, i in machines_cached() if c == cust_]
                    up = _by_machine(f'up{{customer="{cust_}",job="windows"}}')
                    ms = [i for i in ms if up.get((cust_, i)) == 1]
                    raise A.ActionError(agent_jobs.connect_all(cust_, user, ms, _cert_fp()))
                except (ValueError, agent_jobs.AgentUnavailable) as e:
                    raise A.ActionError(str(e))
            if path in ("/actions/agent-share", "/actions/agent-publish"):
                import agent_publish
                cust_ = q.get("c", "")
                if cust_ not in customers():
                    raise A.ActionError("Unknown customer.")
                q["m"] = ""
                if path == "/actions/agent-share":
                    agent_publish.configure(cust_, q.get("host", ""), q.get("path", ""), q.get("auto") == "1", user)
                    raise A.ActionError("Saved.")
                raise A.ActionError(agent_publish.publish_and_update(cust_, user))
            if path == "/actions/chat":
                import chat
                q["back"], q["m"] = "chat", ""
                if q.get("op") == "clear":
                    chat.clear()
                    raise A.ActionError("Conversation cleared.")
                chat.ask(q.get("q", ""), customers())
                raise A.ActionError("")
            if path == "/actions/onboard":
                import onboard
                q["m"] = ""
                raise A.ActionError(onboard.action(q, user, customers()))
            if path == "/actions/site-setup":      # hub 2.69.0
                import site_setup
                cust_ = q.get("c", "")
                if cust_ not in customers():
                    raise A.ActionError("Unknown customer.")
                q["m"] = ""
                raise A.ActionError(site_setup.action(cust_, q, user))
            if path == "/actions/discovery":
                import discovery
                cust_ = q.get("c", "")
                if cust_ not in customers():
                    raise A.ActionError("Unknown customer.")
                q["m"] = ""
                raise A.ActionError(discovery.action(cust_, q, user))
            if path == "/actions/exposure":
                import exposure
                cust_ = q.get("c", "")
                if cust_ not in customers():
                    raise A.ActionError("Unknown customer.")
                cve_ = q.get("cve", "").strip().upper()
                if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_):
                    raise A.ActionError("Unknown vulnerability.")
                q["m"], q["back"] = "", "security"
                A.audit({"customer": cust_, "machine": "", "action": "compromise-check", "stage": "requested", "by": user, "detail": cve_})
                lines = exposure.run_checks(cust_, only_cve=cve_, force=True)
                raise A.ActionError("Compromise check: " + ("; ".join(lines) if lines else "no exposed machines to check."))
            if path == "/actions/selfhelp":
                import selfhelp
                cust_ = q.get("c", "")
                if cust_ not in customers():
                    raise A.ActionError("Unknown customer.")
                q["m"] = ""
                on = q.get("on") == "1"
                raise A.ActionError(f"Report a PC problem {'on' if on else 'off'}: " + "; ".join(selfhelp.switch(cust_, on, user)))
            if path == "/actions/firewall-all":
                import firewall
                cust_ = q.get("c", "")
                if cust_ not in customers():
                    raise A.ActionError("Unknown customer.")
                q["m"] = ""
                params = {k: q.get(k, "").strip() for k in ("op", "rule", "kind", "exe", "ports", "protocol", "remote", "addresses",
                                                             "profiles", "direction", "why") if q.get(k)}
                verb = "Remove" if params.get("op") == "remove" else "Add"
                raise A.ActionError(f"{verb} firewall exception {params.get('rule', '')}: "
                                    + "; ".join(firewall.run_all(cust_, params, user, servers=q.get("servers") == "1")))
            if path == "/actions/uninstall-all":
                import fixes
                cust_ = q.get("c", "")
                if cust_ not in customers():
                    raise A.ActionError("Unknown customer.")
                q["m"] = ""
                prog = q.get("program", "").strip()
                raise A.ActionError(f"Uninstall {prog}: " + "; ".join(fixes.uninstall_all(cust_, prog, user)))
            if path == "/actions/power-price":
                import power
                cust_ = q.get("c", "")
                if cust_ not in customers():
                    raise A.ActionError("Unknown customer.")
                q["m"] = ""
                try:
                    raise A.ActionError(power.set_price(cust_, q.get("pence", ""), user))
                except ValueError as e:
                    raise A.ActionError(str(e))
            if path == "/actions/drift-normal":
                import pcdiag
                cust_ = q.get("c", "")
                if cust_ not in customers():
                    raise A.ActionError("Unknown customer.")
                q["m"] = f"{cust_}|{q.get('machine', '')}" if q.get("back") == "health" else ""
                try:
                    raise A.ActionError(pcdiag.mark_normal(cust_, q.get("machine", ""), q.get("kind", ""), q.get("item", ""), user))
                except ValueError as e:
                    raise A.ActionError(str(e))
            if path == "/actions/cputemp-all":
                import fixes
                cust_ = q.get("c", "")
                if cust_ not in customers():
                    raise A.ActionError("Unknown customer.")
                q["m"] = ""
                raise A.ActionError("CPU temperature: " + "; ".join(fixes.cpu_temp_all(cust_, user)))
            if path == "/actions/pve-updates":
                import pve_updates as PU
                cust_, host_, op = q.get("c", ""), q.get("host", "")[:120], q.get("op", "")
                if cust_ not in customers():
                    raise A.ActionError("Unknown customer.")
                try:
                    if op == "setup":
                        res = PU.setup(cust_, host_, q.get("addr", ""), q.get("port", "22"), user)
                        PU.check_async(cust_, host_)
                    elif op == "check":
                        res = ("Checking the containers on " + host_ + " for updates; refresh in a minute or two."
                               if PU.check_async(cust_, host_) else "A check is already running.")
                    elif op == "install":
                        res = PU.install(cust_, host_, q.get("ids", ""), user)
                    elif op == "host-install":
                        res = PU.host_install(cust_, host_, user)
                    elif op == "host-unqueue":
                        res = PU.host_unqueue(cust_, host_, user)
                    elif op == "unqueue":
                        res = PU.unqueue(cust_, host_, q.get("ids", ""), user)
                    elif op == "forget":
                        res = PU.forget(cust_, host_, user)
                    elif op == "vm-agent":
                        import pve_vm_agent
                        res = pve_vm_agent.install(cust_, host_, q.get("ids", ""), q.get("pip", ""), user)
                    else:
                        res = "Unknown request."
                except (PU.PveError, A.ActionError) as e:
                    res = str(e)
                gid = "fold-" + re.sub(r"[^a-z0-9]+", "-", f"{cust_} guests {host_}".lower()).strip("-")
                self.send_response(303)
                self.send_header("Location", f"/?c={quote(cust_)}&msg={quote(res)}#{gid}")
                self.end_headers()
                return
            if path == "/actions/eventlogs-all":
                import fixes
                cust_ = q.get("c", "")
                if cust_ not in customers():
                    raise A.ActionError("Unknown customer.")
                q["m"] = ""
                raise A.ActionError("Clear event logs: " + "; ".join(fixes.clear_event_logs_all(cust_, user)))
            if path == "/actions/power-all":
                import fixes
                cust_ = q.get("c", "")
                if cust_ not in customers():
                    raise A.ActionError("Unknown customer.")
                q["m"] = ""
                raise A.ActionError("High performance: " + "; ".join(fixes.power_all(cust_, user)))
            if path == "/actions/rustdesk":
                import rustdesk
                cust_ = q.get("c", "")
                if cust_ not in customers():
                    raise A.ActionError("Unknown customer.")
                q["m"] = ""
                if q.get("op") == "settings":
                    raise A.ActionError(rustdesk.save_settings(cust_, q.get("config", ""), q.get("pw", ""), q.get("pw2", ""), user))
                if q.get("op") == "all":
                    raise A.ActionError("RustDesk set-up: " + "; ".join(rustdesk.setup_all(cust_, q.get("scope", "pcs"), user)))
                raise A.ActionError("Unknown action.")
            if path == "/actions/patchnight":
                import patch_night as P
                c = P.set_conf(q.get("c", ""), q.get("enabled") == "1", q.get("week", ""), q.get("weekday", ""),
                               q.get("time", ""), q.get("scope", ""), user, apps=q.get("apps") == "1")
                msg = (f"Patch night for {q.get('c')} saved: " + (f"next on {P.next_night(c):%a %d %b at %H:%M}." if c["enabled"] else "off."))
                q["m"] = ""
                raise A.ActionError(msg)
            cust, inst = q["m"].split("|", 1)
            if path == "/actions/update":
                job = A.start_update_job(cust, inst, q.get("mode", ""), q.get("scope", ""), q.get("reboot", ""), user)
                msg = f"Started job {job} on {inst}."
            elif path == "/actions/restart":
                msg = A.restart(cust, inst, q.get("when", ""), user, q.get("confirm", ""))
            elif path == "/actions/cancel":
                msg = A.cancel_restart(cust, inst, user)
            elif path == "/actions/expected-off":
                try:
                    msg = expected_off.set_(cust, inst, q.get("on") == "1", q.get("days", ""), user)
                except ValueError as e:
                    msg = str(e)
            elif path == "/actions/nettest":      # hub 2.67.0: Machine > Health > Test the network from this PC
                import nettest
                try:
                    started = nettest.start(cust, inst, user, q.get("extra", ""))
                except ValueError as e:
                    raise A.ActionError(str(e))
                msg = ("Network test started on " + inst.split(":")[0] + ": about a minute." if started
                       else "A network test is already running on " + inst.split(":")[0] + ".")
            elif path == "/actions/diskscan":
                import diskspace
                msg = diskspace.start(cust, inst, q.get("volume", ""), user)
            elif path == "/actions/firmware":
                import firmware
                msg = (firmware.approve if q.get("op") == "approve" else firmware.cancel)(cust, inst, user)
            elif path == "/actions/fix":
                import fixes
                params = {k: q.get(k, "").strip() for k in ("service", "volume", "vm", "process", "member", "package", "account", "nic", "fresh", "program", "confirm", "logs", "days",
                                                             "rule", "kind", "exe", "ports", "protocol", "remote", "addresses",
                                                             "profiles", "direction", "why") if q.get(k)}
                out = fixes.run(cust, inst, q.get("fix", ""), params, user)
                msg = "Done: " + out.strip()
            else:
                raise A.ActionError("Unknown action.")
        except A.ActionError as e:
            msg = str(e)
        except Exception as e:
            logging.exception("action failed")
            msg = f"Failed: {e}"
        self.send_response(303)
        self.send_header("Location", back_url(q, msg))
        self.end_headers()

    def _upload_upgrade(self, n):
        import hub_upgrade
        from urllib.parse import quote
        from email.parser import BytesParser
        from email.policy import HTTP
        msg = ""
        try:
            if n <= 0 or n > hub_upgrade.MAX_BYTES + 100000:
                raise ValueError("no file, or the file is too big")
            raw = self.rfile.read(n)
            ctype = self.headers.get("Content-Type", "")
            if not ctype.startswith("multipart/form-data"):
                raise ValueError("expected a file upload")
            m = BytesParser(policy=HTTP).parsebytes(b"Content-Type: " + ctype.encode() + b"\r\n\r\n" + raw)
            fields, data = {}, None
            for part in m.iter_parts():
                name = part.get_param("name", header="content-disposition")
                if name == "bundle":
                    data = part.get_payload(decode=True)
                elif name:
                    fields[name] = part.get_content().strip() if part.get_content_maintype() == "text" else ""
            if fields.get("csrf") != CSRF:
                raise ValueError("form expired; reload the page and try again")
            if not data:
                raise ValueError("no file chosen")
            ver = hub_upgrade.save_upload(data, USER)
            msg = f"Upgrade to {ver} started. The page restarts in about 20 seconds; refresh it to see the result."
        except ValueError as e:
            msg = f"Upgrade not started: {e}"
        except Exception as e:
            logging.exception("upgrade upload failed")
            msg = f"Upgrade not started: {e}"
        self.send_response(303)
        self.send_header("Location", "/settings?tab=hub&msg=" + quote(msg))
        self.end_headers()

    def _page(self, body, code=200):
        page = shell("", body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(page)

    def _send_report(self, name):
        import re
        import monthly_report as R
        if not re.fullmatch(r"[A-Za-z0-9_.-]+\.pdf", name) or name not in R.list_reports():
            return self._page("<div class='notice err'>Report not found.</div>", 404)
        with open(os.path.join(R.OUT_DIR, name), "rb") as f:
            data = f.read()
        self.send_response(200)
        self.send_header("Content-Type", "application/pdf")
        self.send_header("Content-Disposition", f'attachment; filename="{name}"')
        self.end_headers()
        self.wfile.write(data)

    def _post_link(self, path, q, user):
        import actions as A
        import fixes
        import noise
        from urllib.parse import quote
        if q.get("csrf") != CSRF:
            return self._page("<div class='notice err'>Form expired; go back, reload the page and try again.</div>", 400)
        try:
            if path == "/fix":
                d = fixes.verify(q.get("t", ""))
                if "f" not in d:
                    raise A.ActionError("Not a fix link.")
                try:
                    out = fixes.run(d["c"], d["m"], d["f"], d.get("p", {}), user)
                    return self._page(fix_page(q["t"], result=out))
                except Exception as e:
                    return self._page(fix_page(q["t"], error=str(e)), 500)
            if path == "/silence":
                d = fixes.verify(q.get("t", ""))
                if "s" not in d:
                    raise A.ActionError("Not an ignore link.")
                hours = int(q.get("hours", "168"))
                if str(hours) not in dict(DURATIONS):
                    raise A.ActionError("Invalid duration.")
                noise.create_silence(d["s"], hours, q.get("comment", "")[:200], user)
                try:   # hub 2.54.0: its Zammad ticket closes, saying it was ignored
                    import zammad
                    zammad.on_ignored(d["s"], hours, user)
                except Exception:
                    logging.exception("Zammad ignore note failed")
                A.audit({"customer": d["s"].get("customer"), "machine": d["s"].get("instance"), "action": "ignore",
                         "stage": "done", "user": user, "result": f"{d['s']} for {hours}h"})
                msg = f"Ignoring {d['s'].get('alertname')} on {d['s'].get('instance', 'all machines')} for {dict(DURATIONS)[str(hours)].lower()}."
            else:
                sid = q.get("id", "")
                if not __import__("re").fullmatch(r"[0-9a-f-]{8,64}", sid):
                    raise A.ActionError("Invalid silence id.")
                noise.expire_silence(sid)
                A.audit({"action": "unignore", "stage": "done", "user": user, "result": sid})
                msg = "No longer ignored."
        except A.ActionError as e:
            return self._page(f"<div class='notice err'>{esc(e)}</div>", 400)
        except Exception as e:
            logging.exception("link action failed")
            return self._page(f"<div class='notice err'>Failed: {esc(e)}</div>", 500)
        self.send_response(303)
        self.send_header("Location", f"/settings?tab=ignored&msg={quote(msg)}")
        self.end_headers()

    def log_message(self, fmt, *args):
        pass


def _healthtest_after_update():
    """Run the health test once, two minutes after the hub starts on a version it hasn't been tested on (hub 2.39.0)."""
    import time as _t
    _t.sleep(120)
    try:
        import healthtest
        last = healthtest.last()
        if not last or last.get("version") != HUB_VERSION:
            healthtest.start(sys.modules["investigate_web"], "hub")
    except Exception:
        logging.exception("automatic health test failed to start")


def serve():
    """Run the web page (blocks). Called by hub_main.py (hub 2.23.0) or when run directly."""
    __import__("threading").Thread(target=_healthtest_after_update, daemon=True, name="healthtest-auto").start()
    if TLS_ON:
        import ssl
        import threading

        class TLSHandler(Handler):
            tls = True
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(TLS_CERT, TLS_KEY)

        class TLSServer(ThreadingHTTPServer):
            def get_request(self):
                sock, addr = self.socket.accept()
                return ctx.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr

            def handle_error(self, request, client_address):
                logging.debug("TLS connection error from %s", client_address)
        srv = TLSServer(("0.0.0.0", TLS_PORT), TLSHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        logging.info("hub web page on https://0.0.0.0:%d", TLS_PORT)
    logging.info("hub web page on http://0.0.0.0:%d%s", PORT, " (redirects to https)" if REDIRECT else "")
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()


# names from the other page modules, imported last so the modules can use each other's functions
from web_core import (  # noqa: E402
    CSRF, DURATIONS, OLD_ROUTES, PASS, PORT, REDIRECT,
    TLS_CERT, TLS_KEY, TLS_ON, TLS_PORT, USER, back_url,
    customers, notice, shell,
)
from web_overview import (  # noqa: E402
    overview,
)
from web_today import (  # noqa: E402
    today_page,
)
from web_actions import (  # noqa: E402
    fix_page, live_result, silence_page,
)
from web_machine import (  # noqa: E402
    machine_page,
)
from web_customer import (  # noqa: E402
    customer_page,
)
from web_settings import (  # noqa: E402
    settings_page,
)

from web_core import _by_machine, _cert_fp, machines_cached  # noqa: E402  (hub 2.58.0 job channel)
