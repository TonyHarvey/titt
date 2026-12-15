"""Small web page on the hub: pick a machine + time, see what used the CPU and why.

Open http://<hub>:8080 (log in with the hub admin user/password).
"""
import base64
import hmac
import json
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

USER = os.environ.get("WEB_USER", CFG["PROM_USER"])
PASS = os.environ.get("WEB_PASS", CFG["PROM_PASS"])
TLS_CERT = os.environ.get("HUB_TLS_CERT", "/etc/alert-assistant/tls/hub.crt")
TLS_KEY = os.environ.get("HUB_TLS_KEY", "/etc/alert-assistant/tls/hub.key")
TLS_PORT = int(os.environ.get("WEB_TLS_PORT", "8443"))
TLS_ON = os.path.exists(TLS_CERT) and os.path.exists(TLS_KEY)
REDIRECT = TLS_ON and os.environ.get("HUB_HTTP_REDIRECT", "0") == "1"
PORT = int(os.environ.get("WEB_PORT", "8080"))
UK = ZoneInfo("Europe/London")
WINDOWS = ["15m", "30m", "1h", "3h", "6h", "24h"]
CSS = """
@font-face{font-family:"Inter";font-style:normal;font-weight:400 700;font-display:swap;src:url(/fonts/inter.woff2?v=4) format("woff2")}
@font-face{font-family:"Space Grotesk";font-style:normal;font-weight:500 700;font-display:swap;src:url(/fonts/spacegrotesk.woff2?v=22) format("woff2")}
ul.verdict{list-style:none;padding:0;margin:0} ul.verdict li{margin:0 0 10px} ul.verdict .muted{margin:2px 0 0 4px}
#busy{position:fixed;inset:0;z-index:1000;display:none;align-items:center;justify-content:center;background:rgba(15,23,42,.45);backdrop-filter:blur(2px)}
#busy.on{display:flex}
#busy .bx{background:var(--card,#fff);color:inherit;border-radius:14px;padding:26px 28px;max-width:360px;width:calc(100% - 40px);text-align:center;box-shadow:0 10px 40px rgba(0,0,0,.25)}
#busy .sp{width:44px;height:44px;margin:0 auto 14px;border-radius:50%;border:4px solid rgba(20,184,166,.2);border-top-color:#14b8a6;animation:spin .9s linear infinite}
#busy .bt{font-weight:600;font-size:17px}
#busy .bs{margin-top:6px;font-size:14px;opacity:.75}
#busy .bar{height:4px;border-radius:2px;background:rgba(20,184,166,.15);margin-top:16px;overflow:hidden}
#busy .bar span{display:block;height:100%;width:0;background:#14b8a6;transition:width 1s linear}
@keyframes spin{to{transform:rotate(360deg)}}
@media (prefers-reduced-motion:reduce){#busy .sp{animation-duration:3s}}

:root{--bg:#f6f7f9;--card:#fff;--text:#101828;--muted:#475467;--line:#e4e7ec;--accent:#0f766e;
--accent-soft:#e0f7f3;--ink:#101828;--ink2:#1d2939;--signal:#2dd4bf;--primary:#101828;--on-primary:#fff;
--head:"Space Grotesk","Segoe UI Variable Display","Segoe UI",system-ui,-apple-system,Roboto,Arial,sans-serif;--ok:#12b76a;--ok-soft:#ecfdf3;--warn:#f79009;--warn-soft:#fffaeb;--bad:#f04438;
--bad-soft:#fef3f2;--shadow:0 1px 2px rgba(16,24,40,.06),0 1px 3px rgba(16,24,40,.08);--r:14px}
@media (prefers-color-scheme:dark){:root{--bg:#0b1220;--card:#131c2e;--text:#e6e9f0;--muted:#94a3b8;
--line:#243047;--accent:#2dd4bf;--accent-soft:#0d2f2c;--primary:#2dd4bf;--on-primary:#101828;--ink:#060b16;--ink2:#131c2e;--ok-soft:#052e1c;--warn-soft:#3a2604;--bad-soft:#3b0d0c;
--shadow:none}}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 Inter,system-ui,-apple-system,"Segoe UI",Roboto,Arial,sans-serif}
h1,h2,.kpi .v,.brand{font-family:var(--head);letter-spacing:-.01em}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
header{position:sticky;top:0;z-index:10;background:var(--ink);color:#fff;border-bottom:1px solid var(--ink)}
.hbar{max-width:1180px;margin:auto;display:flex;align-items:center;gap:24px;padding:10px 20px}
.brand{font-weight:700;font-size:19px;letter-spacing:.04em;display:flex;align-items:center;gap:9px;white-space:nowrap;color:#fff}
.brand:hover{text-decoration:none}.ver{font-family:ui-monospace,Menlo,Consolas,monospace;letter-spacing:0;font-size:11px;font-weight:600;color:#98a2b3;border:1px solid #344054;border-radius:6px;padding:1px 6px}.logo{width:30px;height:30px;display:block;flex:none}
nav{display:flex;gap:4px}nav a{display:flex;align-items:center;gap:6px;padding:8px 12px;border-radius:10px;color:#d0d5dd;font-weight:500}
nav a:hover{background:var(--ink2);color:#fff;text-decoration:none}nav a.on{background:var(--signal);color:#101828;font-weight:600}
nav svg{width:18px;height:18px;flex:none}
main{max-width:1180px;margin:auto;padding:20px 20px 40px}
h1{font-size:24px;margin:4px 0 2px}h2{font-size:19px;margin:0 0 12px}h3{font-size:16px;margin:22px 0 8px}
.sub{color:var(--muted);margin:0 0 18px}.muted{color:var(--muted);font-size:13px}
.card{background:var(--card);border:1px solid var(--line);border-radius:var(--r);box-shadow:var(--shadow);padding:18px;margin-bottom:16px}
.card>h3:first-child,.card>h2:first-child{margin-top:0}
details.tool{border-top:1px solid var(--line);padding:10px 0}details.tool:last-child{padding-bottom:0}details.tool>summary{cursor:pointer}details.tool[open]>summary{margin-bottom:8px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:16px}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:var(--r);box-shadow:var(--shadow);padding:14px 16px}
.kpi .l{color:var(--muted);font-size:13px}.kpi .v{font-size:26px;font-weight:700;line-height:1.2}
.kpi.ok .v{color:var(--ok)}.kpi.warn .v{color:var(--warn)}.kpi.bad .v{color:var(--bad)}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:12px}
details.fold>summary{list-style:none;cursor:pointer}details.fold>summary::-webkit-details-marker{display:none}
details.fold>summary h3.sect::before,details.card.fold>summary::before{content:"\\25B8";display:inline-block;width:14px;color:var(--muted);transition:transform .15s}
details.fold[open]>summary h3.sect::before,details.card.fold[open]>summary::before{transform:rotate(90deg)}
details.fold{margin-bottom:6px}details.fold>.grid{margin-bottom:12px}.foldx{display:flex;justify-content:flex-end;margin:-4px 0 8px}
a.m.tile{display:block;color:inherit}a.m.tile:hover{text-decoration:none;box-shadow:0 0 0 2px var(--accent)}
.m{background:var(--card);border:1px solid var(--line);border-radius:var(--r);box-shadow:var(--shadow);padding:14px 16px;border-top:4px solid var(--ok)}
.m.warn{border-top-color:var(--warn)}.m.bad{border-top-color:var(--bad)}
.m .t{display:flex;justify-content:space-between;align-items:center;gap:8px;font-weight:600}
.meter{display:grid;grid-template-columns:52px 1fr 44px;align-items:center;gap:8px;font-size:13px;margin-top:7px}
.meter .l{color:var(--muted)}.meter .n{text-align:right;font-variant-numeric:tabular-nums}
.track{height:8px;border-radius:99px;background:var(--line);overflow:hidden}.track span{display:block;height:100%;border-radius:99px;background:var(--ok)}
.track span.warn{background:var(--warn)}.track span.bad{background:var(--bad)}
.links{display:flex;gap:14px;margin-top:12px;font-size:14px;font-weight:500}
.badge{display:inline-block;padding:2px 9px;border-radius:99px;font-size:12px;font-weight:600;background:var(--accent-soft);color:var(--accent);white-space:nowrap;max-width:100%;overflow:hidden;text-overflow:ellipsis;vertical-align:middle}
.badge.ok{background:var(--ok-soft);color:var(--ok)}.badge.warn{background:var(--warn-soft);color:var(--warn)}.badge.bad{background:var(--bad-soft);color:var(--bad)}
.tags{display:flex;flex-wrap:wrap;gap:6px;margin-top:10px}
.nrow{display:flex;justify-content:space-between;gap:8px;font-size:13px;margin-top:8px;align-items:center}.nrow .l{color:var(--muted)}.nrow .v{text-align:right;font-variant-numeric:tabular-nums}
.alert{display:flex;gap:12px;align-items:flex-start;padding:10px 0;border-bottom:1px solid var(--line)}.alert:last-child{border:0}
.alert .what{flex:1;min-width:0}.alert .when{color:var(--muted);font-size:13px;white-space:nowrap}
.phead{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;flex-wrap:wrap}.custpick label{display:flex;gap:8px;align-items:center;font-size:13px;color:var(--muted,#64748b)}.custpick select{min-width:160px}
.notice{padding:12px 14px;border-radius:10px;background:var(--accent-soft);margin-bottom:16px}
.err{color:var(--bad)}.notice.err{background:var(--bad-soft)}
.empty{color:var(--muted);text-align:center;padding:18px}.grid+.card{margin-top:16px}h3.sect{margin:18px 0 10px;display:flex;align-items:center;gap:8px}
.tw{overflow-x:auto;-webkit-overflow-scrolling:touch;margin:0 -4px}
table{border-collapse:collapse;width:100%;font-size:14px}td,th{padding:8px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.03em;white-space:nowrap}
tr:last-child td{border-bottom:0}
.bar{background:var(--line);height:8px;border-radius:99px;overflow:hidden;min-width:60px}.bar span{display:block;height:8px;background:var(--warn);border-radius:99px}
form.f{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;align-items:end}
label.fl{display:flex;flex-direction:column;gap:4px;font-size:13px;color:var(--muted);font-weight:500}
input,select,button,textarea{font:inherit;font-size:16px;color:var(--text)}
input:not([type=checkbox]),select,textarea{width:100%;padding:9px 11px;border:1px solid var(--line);border-radius:10px;background:var(--card);min-height:42px}
input:focus,select:focus,textarea:focus{outline:2px solid var(--accent);outline-offset:-1px}
.chk{display:flex;align-items:center;gap:8px;min-height:42px;font-size:14px}input[type=checkbox]{width:18px;height:18px}
button{padding:10px 18px;border:0;border-radius:10px;background:var(--primary);color:var(--on-primary);font-weight:600;cursor:pointer;min-height:42px}
button:hover{filter:brightness(1.08)}button.sec{background:var(--bg);color:var(--text);border:1px solid var(--line)}button.danger{background:var(--bad)}
.ai{border-left:4px solid var(--accent)}.ai ul{margin:4px 0 0;padding-left:20px}
.qgrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:12px}
.qgrid ul{list-style:none;margin:0;padding:0}.qgrid li{padding:6px 0;border-bottom:1px solid var(--line)}.qgrid li:last-child{border:0}
svg.chart{width:100%;height:auto;display:block}svg.chart .bg{fill:var(--bg)}svg.chart .win{fill:var(--warn-soft)}
svg.chart .lim{stroke:var(--bad);stroke-dasharray:4}svg.chart .line{fill:none;stroke:var(--accent);stroke-width:2}
svg.chart .area{fill:var(--accent);opacity:.12}svg.chart text{fill:var(--muted);font-size:11px}
code{background:var(--bg);padding:1px 5px;border-radius:5px}
form.logout{margin-left:8px}form.logout button{background:none;border:1px solid #344054;color:#d0d5dd;border-radius:99px;min-height:36px;width:36px;padding:0;display:grid;place-items:center;cursor:pointer}form.logout button:hover{color:#fff}form.search{margin-left:auto;flex:0 1 240px;min-width:170px}form.search input{width:100%;box-sizing:border-box;text-overflow:ellipsis;min-height:36px;padding:6px 12px;font-size:14px;border-radius:99px;background:var(--ink2);border-color:#344054;color:#fff}form.search input::placeholder{color:#98a2b3}
.stabs{display:flex;gap:4px;border-bottom:1px solid var(--line);margin:18px 0 16px;overflow-x:auto;-webkit-overflow-scrolling:touch}
.stabs a{padding:9px 14px;color:var(--muted);font-weight:600;border-bottom:3px solid transparent;white-space:nowrap}
.stabs a.on{color:var(--accent);border-bottom-color:var(--accent)}.stabs a:hover{text-decoration:none;color:var(--text)}
.mhead{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;margin-bottom:14px}
.btns{display:flex;flex-wrap:wrap;gap:8px}.btns form{margin:0}
a.btn{display:inline-flex;align-items:center;padding:10px 18px;border-radius:10px;background:var(--primary);color:var(--on-primary);font-weight:600;min-height:42px}
a.btn.sec{background:var(--card);color:var(--text);border:1px solid var(--line)}a.btn:hover{text-decoration:none;filter:brightness(1.08)}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(440px,100%),1fr));gap:0 16px}
form.fx{display:flex;align-items:center;gap:10px;padding:10px 0;border-bottom:1px solid var(--line);margin:0}form.fx:last-child{border:0}
.fxt{flex:1;min-width:0}.fxt .muted{font-size:13px}input.fxi,select.fxi{width:150px;flex:none}
.mlist{display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:8px}
a.mrow{display:flex;align-items:center;gap:10px;padding:10px 12px;border:1px solid var(--line);border-radius:10px;color:var(--text)}
a.mrow:hover{text-decoration:none;background:var(--bg)}a.mrow .muted{flex:1}
.m .t a{color:var(--text)}
details.card>summary{cursor:pointer;list-style-position:inside}details.card[open]>summary{margin-bottom:6px}
/* medium widths (laptops, tablets): tighter header so the search box isn't squeezed; below 1080px it gets its own row */
@media (max-width:1180px) and (min-width:761px){.hbar{gap:12px}nav a{padding:8px 9px}}
@media (max-width:1080px) and (min-width:761px){.hbar{flex-wrap:wrap;row-gap:8px}form.search{order:9;flex:1 1 100%;margin-left:0}}
@media (max-width:760px){
 .hbar{padding:10px 14px}main{padding:14px 12px 96px}h1{font-size:21px}
 nav{position:fixed;bottom:0;left:0;right:0;background:var(--card);border-top:1px solid var(--line);justify-content:space-around;padding:6px 4px calc(6px + env(safe-area-inset-bottom));gap:0}
 html,body{overflow-x:hidden}main{overflow-wrap:anywhere}
 nav{width:100vw;box-sizing:border-box}
 nav a{flex-direction:column;gap:2px;font-size:11px;padding:6px 2px;flex:1 1 0;min-width:0;text-align:center;color:var(--muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-weight:500}nav a:hover{background:var(--bg);color:var(--text)}nav a.on{background:var(--accent-soft);color:var(--accent)}nav svg{width:22px;height:22px}
 .card{padding:14px}.kpi .v{font-size:22px}.kpis{grid-template-columns:repeat(2,1fr)}
 form.f{grid-template-columns:1fr!important}form.f button{width:100%}
 form.search{flex:1 1 auto}.brand .ver{display:none}
 form.fx{flex-wrap:wrap}form.fx:has(.fxi) .fxt{flex-basis:100%}input.fxi,select.fxi{flex:1 1 140px;width:auto}
 .mhead .btns{width:100%}.mhead .btns>*{flex:1;justify-content:center}.mhead .btns button{width:100%}
}
"""

ICON = {
    "today": '<path d="M19 4h-1V2h-2v2H8V2H6v2H5a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V6a2 2 0 0 0-2-2zm0 16H5V10h14v10zm0-12H5V6h14v2zm-9.5 9.6-3-3 1.4-1.4 1.6 1.6 4.6-4.6 1.4 1.4z"/>',
    "overview": '<path d="M3 13h8V3H3v10zm0 8h8v-6H3v6zm10 0h8V11h-8v10zm0-18v6h8V3h-8z"/>',
    "investigate": '<path d="M15.5 14h-.79l-.28-.27A6.47 6.47 0 0 0 16 9.5 6.5 6.5 0 1 0 9.5 16c1.61 0 3.09-.59 4.23-1.57l.27.28v.79l5 4.99L20.49 19l-4.99-5zm-6 0C7.01 14 5 11.99 5 9.5S7.01 5 9.5 5 14 7.01 14 9.5 11.99 14 9.5 14z"/>',
    "actions": '<path d="M12 4V1L8 5l4 4V6a6 6 0 0 1 6 6 5.9 5.9 0 0 1-.7 2.8l1.46 1.46A7.93 7.93 0 0 0 20 12a8 8 0 0 0-8-8zm0 14a6 6 0 0 1-6-6c0-1.01.25-1.97.7-2.8L5.24 7.74A7.93 7.93 0 0 0 4 12a8 8 0 0 0 8 8v3l4-4-4-4v3z"/>',
    "cve": '<path d="M12 1 3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4zm-1 6h2v6h-2V7zm0 8h2v2h-2v-2z"/>',
    "queries": '<path d="M4 6h16v2H4zm0 5h16v2H4zm0 5h10v2H4z"/>',
    "machine": '<path d="M20 3H4a2 2 0 0 0-2 2v10a2 2 0 0 0 2 2h6v2H8v2h8v-2h-2v-2h6a2 2 0 0 0 2-2V5a2 2 0 0 0-2-2zm0 12H4V5h16v10z"/>',
    "customer": '<path d="M12 7V3H2v18h20V7H12zM6 19H4v-2h2v2zm0-4H4v-2h2v2zm0-4H4V9h2v2zm0-4H4V5h2v2zm4 12H8v-2h2v2zm0-4H8v-2h2v2zm0-4H8V9h2v2zm0-4H8V5h2v2zm10 12h-8v-2h2v-2h-2v-2h2v-2h-2V9h8v10zm-2-8h-2v2h2v-2zm0 4h-2v2h2v-2z"/>',
    "chat": '<path d="M20 2H4a2 2 0 0 0-2 2v18l4-4h14a2 2 0 0 0 2-2V4a2 2 0 0 0-2-2zm0 14H5.17L4 17.17V4h16v12zM7 9h10v2H7zm0-3h10v2H7zm0 6h7v2H7z"/>',
    "settings": '<path d="M19.14 12.94a7.07 7.07 0 0 0 0-1.88l2.03-1.58a.5.5 0 0 0 .12-.64l-1.92-3.32a.5.5 0 0 0-.61-.22l-2.39.96a7 7 0 0 0-1.62-.94l-.36-2.54A.5.5 0 0 0 13.9 2h-3.84a.5.5 0 0 0-.49.42l-.36 2.54a7 7 0 0 0-1.62.94l-2.39-.96a.5.5 0 0 0-.61.22L2.67 8.48a.5.5 0 0 0 .12.64l2.03 1.58a7.07 7.07 0 0 0 0 1.88l-2.03 1.58a.5.5 0 0 0-.12.64l1.92 3.32c.13.22.39.3.61.22l2.39-.96c.5.38 1.04.7 1.62.94l.36 2.54c.05.24.25.42.49.42h3.84c.24 0 .44-.18.49-.42l.36-2.54a7 7 0 0 0 1.62-.94l2.39.96c.22.08.48 0 .61-.22l1.92-3.32a.5.5 0 0 0-.12-.64l-2.03-1.58zM12 15.6A3.6 3.6 0 1 1 12 8.4a3.6 3.6 0 0 1 0 7.2z"/>',
}
FAVICON = ("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='15' "
           "fill='%2314b8a6'/%3E%3Cpath d='M12 22H25L28.5 13 33 31 36.5 22H52' fill='none' stroke='%23101828' stroke-width='6' "
           "stroke-linecap='round' stroke-linejoin='round'/%3E%3Cpath d='M32 31V52' stroke='%23101828' stroke-width='8' "
           "stroke-linecap='round'/%3E%3C/svg%3E")
NAV = [("/today", "today", "Today"), ("/", "overview", "Overview"), ("/machine", "machine", "Machines"),
       ("/customer", "customer", "Customer"), ("/chat", "chat", "Ask"), ("/settings", "settings", "Settings")]


def cust_label(c):
    """How a customer's name is shown: CUSTOMER_NAMES (bwl=Brightwell Ltd) if set, else BWL / Home."""
    names = dict(x.split("=", 1) for x in os.environ.get("CUSTOMER_NAMES", "").split(",") if "=" in x)
    return names.get(c) or (c.upper() if len(c) <= 3 else c.title())


def shell(active, body, refresh=False):
    nav = "".join(
        f'<a href="{href}" class="{"on" if key == active else ""}"><svg viewBox="0 0 24 24" fill="currentColor">{ICON[key]}</svg>{label}</a>'
        for href, key, label in NAV)
    opts = "".join(f"<option value='{esc(i.split(':')[0])}'>{esc(c)}</option>" for c, i in machines_cached())
    search = (f"<form class=search method=get action=/machine><input name=find list=mfind placeholder='Find a machine' "
              f"aria-label='Find a machine' autocomplete=off><datalist id=mfind>{opts}</datalist></form>")
    body = body.replace("<table", "<div class=tw><table").replace("</table>", "</table></div>")
    return f"""<!doctype html><html lang=en><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name=theme-color content="#101828"><link rel=icon href="{FAVICON}">{'<meta http-equiv=refresh content=60>' if refresh else ''}
<title>TITT - Tony's IT Tool</title><style>{CSS}</style></head><body>
<header><div class=hbar><a class=brand href="/" aria-label="TITT home"><svg class=logo viewBox="0 0 64 64" aria-hidden=true><rect width="64" height="64" rx="16" fill="#1d2939"/><path d="M12 22H25L28.5 13 33 31 36.5 22H52" fill="none" stroke="#2dd4bf" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/><path d="M32 31V52" stroke="#fff" stroke-width="6.5" stroke-linecap="round"/></svg>TITT<span class=ver>v{HUB_VERSION}</span></a>{_update_pill()}
<nav>{nav}</nav>{search}<form method=post action=/logout class=logout><button title="Sign out" aria-label="Sign out"><svg viewBox="0 0 24 24" width=18 height=18 fill="currentColor"><path d="M10 17l1.4-1.4-2.6-2.6H20v-2H8.8l2.6-2.6L10 7l-5 5zM4 5h7V3H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h7v-2H4z"/></svg></button></form></div></header><main>{body}</main><div id=busy role=status aria-live=polite><div class=bx><div class=sp></div><div class=bt id=busyT>Working on it</div>
<div class=bs id=busyS></div><div class=bar><span id=busyB></span></div><div class=bs id=busyE>0 s</div></div></div>
<script>
(function(){{
  var b=document.getElementById('busy'),T=document.getElementById('busyT'),S=document.getElementById('busyS'),
      E=document.getElementById('busyE'),B=document.getElementById('busyB'),timer=null;
  function show(title,sub){{
    T.textContent=title||'Working on it';S.textContent=sub||'';b.className='on';var t0=Date.now();
    clearInterval(timer);timer=setInterval(function(){{var s=Math.round((Date.now()-t0)/1000);
      E.textContent=s+' s'+(s>=60?'. Still working: big jobs can take a few minutes.':'');
      B.style.width=Math.min(95,100*(1-Math.exp(-s/25)))+'%';}},1000);}}
  function hide(){{b.className='';clearInterval(timer);B.style.width='0';E.textContent='0 s';
    document.querySelectorAll('button[data-busy]').forEach(function(x){{x.disabled=false;x.removeAttribute('data-busy');}});}}
  window.addEventListener('pageshow',function(e){{if(e.persisted)hide();}});
  document.addEventListener('submit',function(e){{
    var f=e.target;if(e.defaultPrevented||f.classList.contains('search'))return;
    var btn=e.submitter||f.querySelector('button'),label=btn?btn.textContent.trim():'';
    var what=f.querySelector('.fxt b');what=what?what.textContent.trim():label;
    var m=document.querySelector('.mhead h1, main h1');m=m?m.textContent.trim().split(/\\s/)[0]:'';
    var remote=(f.getAttribute('action')||'').indexOf('/actions/')>=0||f.querySelector('input[name=live]');
    show(what?what+(remote&&m?' on '+m:''):'Working on it',
         remote?'Talking to the machine. This usually takes 10 to 60 seconds. You can leave this page open.':'Loading…');
    if(btn){{setTimeout(function(){{btn.disabled=true;btn.setAttribute('data-busy','1');}},0);}}
  }});
  document.addEventListener('click',function(e){{
    var a=e.target.closest&&e.target.closest('a');if(!a||a.target||e.ctrlKey||e.metaKey||e.shiftKey)return;
    var h=a.getAttribute('href')||'';
    if(/live=1|res=1|tab=health/.test(h)&&!/^rustdesk:/.test(h))
      show(/live=1/.test(h)?'Running a live check':'Loading','Collecting data. This usually takes 10 to 60 seconds.');
  }});
}})();
</script></body></html>"""


def kpi(label, value, tone=""):
    return f'<div class="kpi {tone}"><div class=l>{esc(label)}</div><div class=v>{esc(value)}</div></div>'


def tone(v, warn, bad):
    return "" if v is None else "bad" if v >= bad else "warn" if v >= warn else ""


# Meter colours use the alert rules' thresholds (customer_rules.yml), so a bar is amber exactly when there's a warning
# alert for it and red when there's a critical one: no red bar on a machine whose badge says healthy.
T_CPU = (90, 101)      # HighCpuUsage > 90 (warning only)
T_MEM = (90, 101)      # LowMemory: under 10% free (warning only)
T_DISK = (90, 97)      # DiskSpaceLow > 90, DiskSpaceCritical > 97
T_LMEM = (95, 101)     # LinuxMemoryLow: under 5% free
T_LDISK = (90, 97)     # LinuxDiskSpaceLow / Critical: under 10% / 3% free
T_SWAP = (80, 95)      # HostSwapNearlyFull: over 80% for 30 minutes
T_PAGE = (90, 101)     # WindowsPageFileNearlyFull: over 90% for 30 minutes
PAGEFILE = ('100 * (1 - sum by (customer, instance) (windows_pagefile_free_bytes) / '
            'sum by (customer, instance) (windows_pagefile_limit_bytes > 0))')
HV = 'volume!~"HarddiskVolume.*"'
# Optional driver updates (e.g. "HP - Printer - 4/22/2009 ...") are counted separately: Windows itself calls them optional.
DRIVERS = ('(windows_update_pending_info{category=~"(?i).*driver.*"} '
           'or windows_update_pending_info{title=~".* - [0-9]{1,2}/[0-9]{1,2}/[0-9]{4} .*"})')
# Optional OS upgrades Windows Update offers (e.g. "Windows Server 2025" on 2022): never installed by the hub, not counted.
UPGRADES = ('(windows_update_pending_info{category=~"(?i)upgrades?"} '
            'or (windows_update_pending_info{deployment_action="optional_installation"} '
            f'unless on (customer, instance, title) {DRIVERS}))')
REAL_UPDATES = f'(windows_update_pending_info unless on (customer, instance, title) ({DRIVERS} or {UPGRADES}))'
DEFS_RE = re.compile(r"(?i)security intelligence update|definition update")


def temp_badge(v, tip):
    """A small badge with a temperature reading: plain when normal, amber from 80 C, red from 90 C."""
    if v is None:
        return ""
    cls = "bad" if v >= 90 else "warn" if v >= 80 else ""
    return f"<span class='badge {cls}' title='{esc(tip)}'>{v:.0f}&deg;C</span>"


# Server hardware from the iDRAC/iLO (hub 2.22.0, job "hardware"): (query, what to call each problem).
HW_FAULTS = (
    ('dellPhysicalDiskState == 7 or dellPhysicalDiskStatus >= 5 or hpPhysicalDriveStatus == 3 or hpPhysicalDriveCondition == 4', "disk failed", "disk"),
    ('dellPhysicalDiskStatus == 4 or hpPhysicalDriveStatus == 4 or hpPhysicalDriveStatus == 8', "disk failing soon", "disk"),
    ('dellVirtualDiskState >= 3 or hpLogicalDriveCondition >= 3', "RAID degraded", "vdisk"),
    ('dellControllerStatus >= 5 or hpArrayControllerCondition >= 3', "RAID controller", "controller"),
    ('dellBatteryStatus >= 4 or hpCacheBattery == 4 or hpCacheBattery == 5 or hpCacheBattery == 7', "battery", "battery"),
    ('dellFanStatus >= 5 or hpFanCondition >= 3', "fan", "fan"),
    ('dellPowerSupplyStatus >= 4 or hpPowerSupplyCondition >= 3', "power supply", "psu"),
    ('dellTemperatureStatus >= 4 or hpTemperatureCondition >= 3', "temperature", "probe"),
    ('dellMemoryStatus >= 4 or hpMemoryCondition >= 3', "memory", "dimm"),
    ('dellProcessorStatus >= 5', "processor", ""),
)


def hw_status():
    """{(customer, SERVER upper-case): {"up", "kind", "ok", "faults": [..], "inlet"}} for servers with an iDRAC/iLO."""
    out = {}
    try:
        for l, v in prom('up{job="hardware"}'):
            srv = (l.get("server") or l.get("instance", "")).upper()
            out[(l.get("customer"), srv)] = {"up": v == 1, "kind": "iLO" if l.get("module") == "hpe_ilo" else "iDRAC",
                                             "ok": None, "faults": [], "inlet": None}
        if not out:
            return out
        for l, v in prom('dellGlobalSystemStatus or hpHealthCondition'):
            d = out.get((l.get("customer"), l.get("server", "").upper()))
            if d is not None:
                d["ok"] = v == (3 if "dell" in l.get("__name__", "dell") else 2)
        for q, what, lab in HW_FAULTS:
            for l, _ in prom(q):
                d = out.get((l.get("customer"), l.get("server", "").upper()))
                if d is not None:
                    d["faults"].append(f"{what}{': ' + l[lab] if lab and l.get(lab) else ''}")
        for l, v in prom('max by (customer, server) (dellTemperatureReading{probe=~"(?i).*inlet.*"} / 10) '
                         'or max by (customer, server) (hpTemperatureCelsius{locale="11"})'):
            d = out.get((l.get("customer"), l.get("server", "").upper()))
            if d is not None:
                d["inlet"] = v
    except Exception:
        logging.exception("hardware status query failed")
    return out


def hw_badge(d):
    """Badge for a server card: hardware ok / N problems / iDRAC not answering."""
    if not d:
        return ""
    kind = d["kind"]
    inlet = f" Air going in: {d['inlet']:.0f} C." if d.get("inlet") is not None else ""
    if not d["up"]:
        tip = kind + " is not answering SNMP, so disks, RAID, fans and power are not being checked."
        return f"<span class='badge warn' title='{esc(tip)}'>{kind}: no reading</span>"
    if d["faults"]:
        faults = list(dict.fromkeys(d["faults"]))
        label = faults[0] if len(faults) == 1 else f"{len(faults)} hardware problems"
        tip = kind + " reports: " + "; ".join(faults) + "." + inlet
        return f"<span class='badge bad' title='{esc(tip)}'>hardware: {esc(label[:40])}</span>"
    if d["ok"] is False:
        tip = kind + " reports a warning the hub does not break down; open the " + kind + " dashboard." + inlet
        return f"<span class='badge warn' title='{esc(tip)}'>hardware: warning</span>"
    tip = kind + ": disks, RAID, fans, power supplies, memory and temperatures all OK." + inlet
    return f"<span class='badge ok' title='{esc(tip)}'>hardware ok</span>"


def short_update(title):
    """A short name for one pending update, for a badge: "KB5143584 (cumulative)", "Defender platform", ..."""
    t = title or ""
    kb = re.search(r"KB\d{6,8}", t)
    kind = ""
    for pat, name in ((r"(?i)cumulative update for \.net", ".NET"), (r"(?i)cumulative update", "cumulative"),
                      (r"(?i)\.net", ".NET"), (r"(?i)malicious software removal", "MSRT"),
                      (r"(?i)windows security platform|antimalware platform", "Defender platform"),
                      (r"(?i)servicing stack", "servicing stack"), (r"(?i)edge", "Edge")):
        if re.search(pat, t):
            kind = name
            break
    if kb:
        return f"{kb.group(0)} ({kind})" if kind else kb.group(0)
    return kind or (t[:28] + ("..." if len(t) > 28 else ""))


QUICK = [  # (section, title, PromQL, tab)
  ("Health", "Machines up (1) / down (0)", 'up{job="windows"}', "table"),
  ("Health", "Alerts firing now", 'ALERTS{alertstate="firing"}', "table"),
  ("Health", "Days since last restart", 'sort_desc((time() - windows_system_boot_time_timestamp) / 86400)', "table"),
  ("Health", "Automatic services not running", 'windows_service_state{state="running"} == 0 and on (customer, instance, service) windows_service_start_mode{start_mode="auto"} == 1 and on (customer, instance, service) windows_service_info{trigger_start="false"}', "table"),
  ("CPU", "CPU % per machine", '100 - avg by (customer, instance) (rate(windows_cpu_time_seconds_total{mode="idle"}[5m])) * 100', "graph"),
  ("CPU", "Hyper-V host CPU % including VMs", '100 - avg by (instance) (rate(windows_hyperv_hypervisor_logical_processor_time_seconds_total{state="idle"}[5m])) * 100', "graph"),
  ("CPU", "CPU per VM (cores)", 'sort_desc(sum by (instance, vm) (rate(windows_hyperv_hypervisor_virtual_processor_run_time_seconds_total[5m])))', "graph"),
  ("CPU", "Top 10 processes by CPU (cores)", 'topk(10, sum by (instance, process) (rate({__name__=~"windows_process_cpu_time(_seconds)?_total"}[5m])))', "graph"),
  ("Memory", "Memory free %", '100 * windows_memory_available_bytes / on (customer, instance) windows_memory_physical_total_bytes', "graph"),
  ("Memory", "Top 10 processes by memory (GB)", 'topk(10, sum by (instance, process) ({__name__=~"windows_process_(working_set_private|private)_bytes"}) / 1e9)', "table"),
  ("Disk", "Disk used %", f'sort_desc(100 - 100 * windows_logical_disk_free_bytes{{{HV}}} / windows_logical_disk_size_bytes{{{HV}}})', "table"),
  ("Disk", "Disk free GB", f'sort(windows_logical_disk_free_bytes{{{HV}}} / 1e9)', "table"),
  ("Disk", "Disk response time (ms)", f'1000 * (rate(windows_logical_disk_read_seconds_total{{{HV}}}[5m]) + rate(windows_logical_disk_write_seconds_total{{{HV}}}[5m])) / (rate(windows_logical_disk_reads_total{{{HV}}}[5m]) + rate(windows_logical_disk_writes_total{{{HV}}}[5m]))', "graph"),
  ("Disk", "Disk busy %", f'100 - 100 * rate(windows_logical_disk_idle_seconds_total{{{HV}}}[5m])', "graph"),
  ("Network", "Network traffic (Mbit/s)", 'sum by (instance, nic) (rate(windows_net_bytes_total[5m])) * 8 / 1e6 > 0', "graph"),
  ("Network", "Network errors (last hour)", 'sum by (instance, nic) (increase(windows_net_packets_received_errors_total[1h]) + increase(windows_net_packets_outbound_errors_total[1h])) > 0', "table"),
  ("Hyper-V", "VMs and their state", 'windows_hyperv_vm_state == 1', "table"),
  ("Hyper-V", "VMs not running", 'windows_hyperv_vm_state{state="running"} == 0', "table"),
  ("Updates & security", "Pending updates per machine (excluding optional drivers)", 'count by (instance) (windows_update_pending_info unless on (customer, instance, title) (windows_update_pending_info{category=~"(?i).*driver.*"} or windows_update_pending_info{title=~".* - [0-9]{1,2}/[0-9]{1,2}/[0-9]{4} .*"}))', "table"),
  ("Updates & security", "Pending updates (list)", 'windows_update_pending_info', "table"),
  ("Updates & security", "Restart pending (and why)", 'monitoring_reboot_pending_reason == 1', "table"),
  ("Updates & security", "Antivirus real-time protection (1 = on)", 'monitoring_defender_realtime_enabled', "table"),
  ("Updates & security", "Antivirus definitions age (days)", 'sort_desc(monitoring_defender_signature_age_days)', "table"),
  ("Updates & security", "Failed logons (24h)", 'sort_desc(monitoring_failed_logons_24h)', "table"),
  ("Events", "Top event log errors (24h)", 'topk(20, monitoring_eventlog_errors_24h)', "table"),
  ("Events", "Crashes, disk errors, security events (24h)", 'monitoring_events_24h > 0', "table"),
  ("Inventory", "Find installed software (edit the name)", 'monitoring_software_info{name=~"(?i).*acronis.*"}', "table"),
  ("Inventory", ".NET Framework versions", 'monitoring_dotnet_framework_info', "table"),
  ("Inventory", "Windows version and build", 'monitoring_os_build_info', "table"),
]


def quick_links(prom_ui):
    from urllib.parse import quote
    groups = {}
    for section, title, expr, tab in QUICK:
        url = f"{prom_ui}/query?g0.expr={quote(expr)}&g0.tab={tab}&g0.range_input=6h"
        groups.setdefault(section, []).append(f"<li><a href='{esc(url)}' target='_blank' rel=noopener>{esc(title)}</a></li>")
    return ("<h1>Quick queries</h1><p class=sub>Ready-made checks. Each one opens in Prometheus.</p><div class=qgrid>"
            + "".join(f"<div class=card><h3>{esc(s)}</h3><ul>{''.join(items)}</ul></div>" for s, items in groups.items())
            + "</div>")


def machines():
    rows = prom('group by (customer, instance) (up{job="windows"})')
    return sorted((l["customer"], l["instance"]) for l, _ in rows)


def form(sel=None):
    sel = sel or {}
    opts = "".join(
        f'<option value="{esc(c)}|{esc(i)}" {"selected" if sel.get("m") == f"{c}|{i}" else ""}>{esc(c)} / {esc(i)}</option>'
        for c, i in machines())
    wins = "".join(f'<option {"selected" if sel.get("w", "1h") == w else ""}>{w}</option>' for w in WINDOWS)
    now = datetime.now(UK).strftime("%Y-%m-%dT%H:00")
    return f"""<div class=card><form class=f method="get" action="/investigate">
<label class=fl>Machine<select name="m">{opts}</select></label>
<label class=fl>From (UK time)<input type="datetime-local" name="t" value="{esc(sel.get('t', now))}"></label>
<label class=fl>For<select name="w">{wins}</select></label>
<label class=chk><input type="checkbox" name="ai" value="1" {"checked" if sel.get("ai", "1") == "1" else ""}> AI analysis</label>
<button>Investigate</button></form></div>"""


def cve_form(val=""):
    return f"""<div class=card><form class=f method="get" action="/cve">
<label class=fl>CVE id<input name="id" value="{esc(val)}" placeholder="CVE-2026-142748" autocapitalize=characters></label>
<button>Check my machines</button></form>
<p class=muted>Checks every customer's inventory against the CISA exploited list and NVD. Takes about 30 seconds.</p></div>"""


# ------------------------------------------------------------------ overview
AM_URL = os.environ.get("AM_URL", "http://127.0.0.1:9093")


def _by_machine(expr):
    try:
        return {(l.get("customer"), l.get("instance")): v for l, v in prom(expr)}
    except Exception:
        logging.exception("overview query failed: %s", expr)
        return {}


def _active_alerts(fresh=True):
    """Firing alerts that are not silenced (so intentional exclusions don't show). With fresh (the default), a
    machine's alerts from before its Start fresh are left out and repeats are marked (freshstart.py), so every
    page, the phone app and the counts agree."""
    import requests
    try:
        r = requests.get(f"{AM_URL}/api/v2/alerts", params={"active": "true", "silenced": "false", "inhibited": "false"}, timeout=5)
        r.raise_for_status()
        out = [(a.get("labels", {}), a.get("annotations", {}), a.get("startsAt", "")) for a in r.json()]
    except Exception:
        out = [(l, {}, "") for l, _ in prom('ALERTS{alertstate="firing"}')]
    out = [x for x in out if x[0].get("alertname") not in ("Watchdog", "InfoInhibitor")]
    if fresh:
        try:
            import freshstart
            out = freshstart.Fresh().apply(out)[0]
        except Exception:
            logging.exception("fresh start filter failed")
    return with_since(out)


def with_since(active):
    """Adds annotations["_since"]: when the problem really began (ISO, UTC). startsAt is only when this firing began, and
    a hub update, Prometheus restart or missed scrape resets it, so "3m ago" would show for a problem days old.
    startsAt itself is left alone (Start fresh and silences use it)."""
    try:
        import noise
        eps = noise.episodes(since=time.time() - 90 * 86400)
    except Exception:
        logging.exception("alert history read failed")
        return active
    out = []
    for l, a, s in active:
        t = noise.episode_start(l, s, eps)
        out.append((l, {**(a or {}), "_since": iso_utc(t)} if t else a, s))
    return out


def iso_utc(t):
    """Epoch -> ISO text in UTC with a Z, which every page, the app and the emails read the same way."""
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if t else ""


def uk_text(v, fmt="%a %d %b %H:%M"):
    """Any time the hub gets (ISO from Alertmanager, epoch) as UK time text, the way every page shows times."""
    import noise
    t = noise._ts(v)
    return datetime.fromtimestamp(t, UK).strftime(fmt) if t else ""


def since_of(a, started):
    """The time to show for an alert: when its problem began (_since), else its own start."""
    return (a or {}).get("_since") or started


class MachineMap(dict):
    """{(customer, machine): value} that finds a machine whatever port or letter case its instance label has, so a
    machine's alerts count on its card, in the Machines list, on its page and in the app alike ("pc1:9182" = "PC1")."""
    @staticmethod
    def k(key):
        return (key[0], str(key[1] or "").split(":")[0].upper())

    def __getitem__(self, key):
        return super().__getitem__(self.k(key))

    def __setitem__(self, key, v):
        super().__setitem__(self.k(key), v)

    def __contains__(self, key):
        return super().__contains__(self.k(key))

    def get(self, key, default=None):
        return super().get(self.k(key), default)


def same_machine(labels, customer, inst):
    return labels.get("customer") == customer and MachineMap.k((0, labels.get("instance"))) == MachineMap.k((0, inst))


def _again(a):
    import freshstart
    return freshstart.AGAIN_BADGE if (a or {}).get("_fresh") == "again" else ""


def _when_tip(a, started):
    """Tooltip for an alert's age: when the problem began, in UK time, and when this firing began if different."""
    try:
        import noise
        b, f = noise._ts(since_of(a, started)), noise._ts(started)
    except Exception:
        return ""
    if not b:
        return ""
    tip = f"Problem began {datetime.fromtimestamp(b, UK):%a %d %b %H:%M}"
    if f and f - b > 60:
        tip += f"; this firing began {datetime.fromtimestamp(f, UK):%a %d %b %H:%M} (it blinked off for under an hour, e.g. a restart)"
    return tip


def _ago(iso):
    import noise
    t = noise._ts(iso)
    if not t:
        return ""
    secs = max(0, time.time() - t)
    return f"{int(secs // 60)}m ago" if secs < 3600 else f"{int(secs // 3600)}h ago" if secs < 86400 else f"{int(secs // 86400)}d ago"


def _gb(b):
    return f"{b / 2**30:.1f} GB" if b >= 2**30 else f"{b / 2**20:.0f} MB"


def _swap_meter(down, total, used):
    """Swap line on a Linux/Proxmox host card: same colours as the HostSwapNearlyFull alert. None when it has no swap."""
    if not total:
        return ""
    if down or used is None:
        return _meter("Swap", None, *T_SWAP)
    pct = 100 * used / total
    tip = (f"{_gb(used)} of {_gb(total)} swap in use. Some swap use on a host that has been up a while is normal; it "
           "matters when it keeps growing or passes 80% (the hub alerts after 30 minutes). Swap slows every container and VM.")
    return f"<div title='{esc(tip)}'>" + _meter("Swap", pct, *T_SWAP) + "</div>"


def _meter(label, v, warn, bad):
    if v is None:
        return f"<div class=meter><span class=l>{label}</span><div class=track></div><span class=n>-</span></div>"
    return (f"<div class=meter><span class=l>{label}</span><div class=track><span class='{tone(v, warn, bad)}' "
            f"style='width:{max(min(v, 100), 2):.0f}%'></span></div><span class=n>{v:.0f}%</span></div>")


def restart_reason(reason):
    """Agent reason -> (short badge text, full tooltip text)."""
    r = re.sub(r"\*\d+", "", str(reason)).replace("\\??\\", "")
    m = re.match(r"Files being replaced in (.*)", r)
    if not m:
        return {"Windows Update": "updates", "Windows component or feature change": "Windows feature",
                "Computer rename": "rename"}.get(r, r[:20]), r
    folders = [f.strip() for f in m.group(1).split(",") if f.strip()]
    names = []
    for f in folders:
        parts = [p for p in re.split(r"[\\/]", f) if p and not p.endswith(":")]
        skip = {"program files", "program files (x86)", "programdata", "windows", "system32", "syswow64", "common files"}
        pick = next((p for p in parts if p.lower() not in skip), parts[-1] if parts else f)
        names.append(pick)
    return "files: " + ", ".join(dict.fromkeys(names)), "Files being replaced in " + ", ".join(folders)


def hub_problems():
    """Overview only shows the hub's own health when something is wrong."""
    import selfcheck
    st = selfcheck.status()
    if not st:
        return ""
    checks, t = st
    bad = [n for n, c in checks.items() if not c["ok"]]
    if __import__("time").time() - t > 900:
        bad.append("self-check not running")
    return (f"<div class='notice err'><b>The hub itself has a problem:</b> {esc(', '.join(bad))}. "
            "<a href='/settings?tab=health'>Details</a></div>") if bad else ""


def overview(msg="", sel=""):
    from urllib.parse import quote
    up = _by_machine('up{job="windows"}')
    try:
        _up = prom('up{job="windows"}')
        roles = {(l.get("customer"), l.get("instance")): l.get("role", "") for l, _ in _up}
        sites = {(l.get("customer"), l.get("instance")): l.get("site", "") for l, _ in _up}
    except Exception:
        roles, sites = {}, {}
    cpu = _by_machine('100 - avg by (customer, instance) (rate(windows_cpu_time_seconds_total{mode="idle"}[5m])) * 100')
    mem = _by_machine('100 - 100 * windows_memory_available_bytes / on (customer, instance) windows_memory_physical_total_bytes')
    pagef = _by_machine(PAGEFILE)
    disk = _by_machine(f'max by (customer, instance) (100 - 100 * windows_logical_disk_free_bytes{{{HV}}} / windows_logical_disk_size_bytes{{{HV}}})')
    # Pending updates by title, so the badge can say what they are. Defender virus definitions install
    # themselves within hours, so they get their own grey badge and don't count as "updates".
    upd, defs, upd_titles = {}, {}, {}
    try:
        for l, _ in prom(REAL_UPDATES):
            k = (l.get("customer"), l.get("instance"))
            t = l.get("title", "")
            if DEFS_RE.search(t):
                defs[k] = defs.get(k, 0) + 1
            elif t not in upd_titles.get(k, []):        # one update, counted once (as on the PC page)
                upd[k] = upd.get(k, 0) + 1
                upd_titles.setdefault(k, []).append(t)
    except Exception:
        pass
    drv = _by_machine(f'count by (customer, instance) {DRIVERS}')
    upg = {}
    try:
        for l, _ in prom(UPGRADES):
            upg[(l.get("customer"), l.get("instance"))] = l.get("title", "")
    except Exception:
        pass
    reboot = _by_machine('monitoring_reboot_pending == 1')
    # Temperature from Windows' ACPI thermal zones (agent 1.3.3 adds the collector where the machine has them).
    # CPU temperature: the agent's own reading (Fix it > Turn on CPU temperature) wins over Windows' thermal zone.
    temp = _by_machine('max by (customer, instance) (monitoring_cpu_temperature_celsius) '
                       'or max by (customer, instance) (windows_thermalzone_temperature_celsius)')
    temp_err = {}
    try:
        for l, _ in prom('monitoring_cpu_temperature_error_info and on (customer, instance) (monitoring_cpu_temperature_enabled == 1)'):
            temp_err[(l.get("customer"), l.get("instance"))] = l.get("error", "")
    except Exception:
        pass
    why = {}
    try:
        for l, _ in prom('monitoring_reboot_pending_reason == 1'):
            why.setdefault((l.get("customer"), l.get("instance")), []).append(l.get("reason", ""))
    except Exception:
        pass
    boot = _by_machine('(time() - windows_system_boot_time_timestamp) / 86400')
    wolready = _by_machine('max by (customer, instance) (last_over_time(monitoring_wol_magic_packet_enabled[90d]))')
    powerlo = _by_machine('max by (customer, instance) (last_over_time(monitoring_power_high_performance[2d])) == 0 '
                          'unless on (customer, instance) max by (customer, instance) (last_over_time(monitoring_is_laptop[2d])) == 1')
    wifionly = _by_machine('count by (customer, instance) (last_over_time(monitoring_nic_info{media=~"(?i).*(802\\\\.11|wireless).*"}[90d])) '
                           'unless on (customer, instance) count by (customer, instance) (last_over_time(monitoring_nic_info{media="802.3"}[90d]))')
    rdids = {}
    try:
        for l, _ in prom('last_over_time(monitoring_remote_access_info{tool="rustdesk"}[90d])'):
            if re.fullmatch(r"\d{6,12}", l.get("id", "")):
                rdids[(l.get("customer"), l.get("instance"))] = l["id"]
    except Exception:
        logging.exception("rustdesk id query failed")
    agentver = {}
    try:
        for l, _ in prom(agent_version_q()):
            agentver[(l.get("customer"), l.get("instance"))] = l.get("version", "")
    except Exception:
        logging.exception("agent version query failed")
    hw = hw_status()
    alerts = _active_alerts()
    sev = MachineMap()
    for l, _, _ in alerts:
        k = (l.get("customer"), l.get("instance", "").split(":")[0])
        s = l.get("severity", "warning")
        sev[k] = "bad" if s == "critical" or sev.get(k) == "bad" else "warn"

    lup = _by_machine('up{job="linux"}')
    pvu = _by_machine('up{job="pve"}')
    custs = sorted({c for c, _ in up} | {c for c, _ in lup} | {c for c, _ in pvu})
    sel = sel if sel in custs else ""

    def machine_card(c, inst):
        cards = []
        name = inst.split(":")[0]
        down = up[(c, inst)] != 1
        off_ok = down and expected_off.is_set(c, inst)     # switched off on purpose: grey, not red
        t = "" if off_ok else "bad" if down else sev.get((c, name), "")
        tags = []
        if down:
            tags.append(expected_off.badge(c, inst))
        if sites.get((c, inst)):
            tags.append(f"<span class=badge>{esc(sites[(c, inst)].title())}</span>")
        if upd.get((c, inst)):
            n = int(upd[(c, inst)])
            titles = sorted(set(upd_titles.get((c, inst), [])))
            label = f"update: {short_update(titles[0])}" if n == 1 and titles else f"{n} updates"
            tip = "Waiting to install: " + "; ".join(titles)
            tags.append(f"<span class='badge warn' title='{esc(tip)}'>{esc(label)}</span>")
        if defs.get((c, inst)):
            tags.append("<span class=badge title='Microsoft Defender virus definitions. Windows installs these by itself "
                        "several times a day, so there is nothing to do.'>virus definitions due</span>")
        if drv.get((c, inst)):
            n = int(drv[(c, inst)])
            tags.append(f"<span class=badge title='Optional driver updates: Windows only installs these if you pick them'>"
                        f"{n} optional driver{'s' if n != 1 else ''}</span>")
        if not down and temp.get((c, inst)) is not None:
            tags.append(temp_badge(temp[(c, inst)], "CPU temperature, read every 5 minutes. "
                                   "Above 80 C is worth a look: dust, fans or airflow."))
        elif not down and temp_err.get((c, inst)):
            tags.append(f"<span class='badge warn' title='{esc('CPU temperature could not be read: ' + temp_err[(c, inst)])}'>temp: no reading</span>")
        if hw.get((c, name.upper())):
            tags.append(hw_badge(hw[(c, name.upper())]))
        if upg.get((c, inst)):
            tags.append(f"<span class=badge title='Optional: Windows Update offers this upgrade. It only installs if someone picks it; the hub never installs it.'>"
                        f"offered: {esc(upg[(c, inst)][:30])}</span>")
        if (c, inst) in reboot:
            full = [restart_reason(x) for x in why.get((c, inst), [])]
            tip = "; ".join(f for _, f in full) or "Reason not reported yet (needs agent 1.2.1 or later)"
            short = ", ".join(dict.fromkeys(sh for sh, _ in full))
            tags.append(f"<span class='badge warn' title='Why: {esc(tip)}'>restart needed{': ' + esc(short) if short else ''}</span>")
        if roles.get((c, inst)) == "workstation" and (c, inst) in wolready:
            tags.append("<span class='badge ok'>wake-ready</span>" if wolready[(c, inst)] == 1
                        else "<span class=badge>Wake-on-LAN not set up</span>")
        if roles.get((c, inst)) == "workstation" and (c, inst) in wifionly:
            tags.append("<span class=badge title='Wi-Fi can only wake a PC from sleep, not from shut down'>Wi-Fi only: wakes from sleep</span>")
        if (c, inst) in powerlo and not down:
            tags.append(f"<a class=badge href='/machine?m={quote(c + '|' + inst)}&tab=fix' title='Windows is saving power instead of running at full speed. Fix it > Switch to High performance'>power saving on</a>")
        av = agentver.get((c, inst))
        if av != AGENT_VERSION and not down:
            tags.append(f"<span class='badge warn' title='Picks up the new agent at its next restart'>"
                        f"agent {'v' + esc(av) if av else 'version unknown'}: update due</span>")
        if boot.get((c, inst)) is not None and not down:
            tags.append(f"<span class=badge>up {boot[(c, inst)]:.0f}d</span>")
        m = quote(f"{c}|{inst}")
        cards.append(f"<div class='m {t}'><div class=t><a href='/machine?m={m}'>{esc(name)}</a>"
                 + (f"<span class=badge>off</span></div>" if off_ok else
                    f"<span class='badge {'bad' if down else t or 'ok'}'>{'down' if down else 'critical' if t == 'bad' else 'alert' if t else 'healthy'}</span></div>")
                 + _meter("CPU", None if down else cpu.get((c, inst)), *T_CPU)
                 + _meter("Memory", None if down else mem.get((c, inst)), *T_MEM)
                 + ("" if down or (c, inst) not in pagef else
                    f"<div title='How full the page file (Windows swap) is. Windows grows it when it needs to; "
                    f"staying over 90% means the machine is short of memory.'>" + _meter("Pagefile", pagef[(c, inst)], *T_PAGE) + "</div>")
                 + _meter("Disk", None if down else disk.get((c, inst)), *T_DISK)
                 + f"<div class=tags>{''.join(tags)}</div>"
                 + (f"<form method=post action=/actions/fix style='margin-top:10px'><input type=hidden name=m value='{esc(c)}|{esc(inst)}'>"
                    f"<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=fix value=wake><button>Wake up</button></form>" if down else "")
                 + f"<div class=links>"
                 + (f"<a href='rustdesk://{rdids[(c, inst)]}' title='Opens RustDesk on this computer (ID {rdids[(c, inst)]})'>Remote</a>"
                    if (c, inst) in rdids and not down else "")
                 + f"<a href='/machine?m={m}&tab=health&live=1&ai=1'>Live check</a><a href='/machine?m={m}&tab=fix'>Fix it</a><a href='/machine?m={m}&tab=activity'>Activity</a></div></div>")
        return cards[0], bool(t)

    def stats(cust):
        keys = [k for k in up if cust in ("", k[0])] + [k for k in lup if cust in ("", k[0])]
        on = sum(1 for k in keys if (up.get(k) if k in up else lup.get(k)) == 1)
        off = sum(1 for k in keys if (up.get(k) if k in up else lup.get(k)) != 1 and expected_off.is_set(*k))
        al = [x for x in alerts if cust in ("", x[0].get("customer"))]
        return {"total": len(keys), "online": on, "off": off, "alerts": al,
                "crit": sum(1 for l, _, _ in al if l.get("severity") == "critical"),
                "upd": int(sum(v for k, v in upd.items() if cust in ("", k[0]))),
                "reboot": sum(1 for k in reboot if cust in ("", k[0]))}

    # customer tabs: All + one per customer, each with its alert count
    tabs = [("", "All customers", stats(""))] + [(c, cust_label(c), stats(c)) for c in custs]
    tb = []
    for key, label, st in tabs:
        n = len(st["alerts"])
        badge = f" <span class='badge {'bad' if st['crit'] else 'warn'}'>{n}</span>" if n else ""
        tb.append(f"<a href='/{('?c=' + quote(key)) if key else ''}' class='{'on' if key == sel else ''}'>{esc(label)}{badge}</a>")
    st = stats(sel)
    h = [notice(msg), "<h1>Overview</h1>",
         f"<p class=sub>Live status of every monitored machine. Updated {datetime.now(UK):%H:%M}, refreshes every minute.</p>",
         hub_problems()]
    if len(custs) > 1:
        h.append("<div class=stabs>" + "".join(tb) + "</div>")
    h += ["<div class=kpis>",
          kpi("Machines online", f"{st['online']} / {st['total']}" + (f" (+{st['off']} off)" if st["off"] else ""),
              "ok" if st["total"] and st["online"] + st["off"] == st["total"] else "bad"),
          kpi("Active alerts", len(st["alerts"]), "bad" if st["crit"] else "warn" if st["alerts"] else "ok"),
          kpi("Pending updates", st["upd"], "warn" if st["upd"] else "ok"),
          kpi("Restart needed", st["reboot"], "warn" if st["reboot"] else "ok"), "</div>"]

    h.append("<div class=card><h2>Active alerts</h2>")
    if st["alerts"]:
        many = len(custs) > 1 and not sel
        for l, a, start in sorted(st["alerts"], key=lambda x: (x[0].get("severity") != "critical", x[2])):
            s = l.get("severity", "warning")
            who = esc(l.get("instance", "").split(":")[0] or l.get("customer", ""))
            if many and l.get("customer"):
                who = f"<span class=muted>{esc(l['customer'])}</span> {who}"
            h.append(f"<div class=alert><span class='badge {'bad' if s == 'critical' else 'warn'}'>{esc(s)}</span>"
                     f"<div class=what><b>{who}</b> · {esc(l.get('alertname'))}{_again(a)}"
                     f"<div class=muted>{esc(a.get('summary') or a.get('description') or '')}</div>"
                     f"<div class=links style='margin-top:4px'>{alert_links(l)}</div></div>"
                     f"<span class=when title='{esc(_when_tip(a, start))}'>{esc(_ago(since_of(a, start)))}</span></div>")
    else:
        h.append("<div class=empty>All clear. Nothing needs attention right now.</div>")
    h.append("</div>")

    if len(custs) > 1 and not sel:
        # All customers: one summary tile each, click through for the machines
        h.append("<div class=grid>")
        for c in custs:
            cs = stats(c)
            down = cs["total"] - cs["online"] - cs["off"]      # switched off on purpose isn't a problem
            t = "bad" if cs["crit"] or down else "warn" if cs["alerts"] or cs["reboot"] else ""
            word = "problem" if t == "bad" else "check" if t else "healthy"
            rows = [f"<div class=nrow><span class=l>Machines</span><span class=v>{cs['online']} of {cs['total']} online{f", {cs['off']} switched off" if cs['off'] else ""}</span></div>",
                    f"<div class=nrow><span class=l>Alerts</span><span class=v>"
                    + (f"<span class='badge {'bad' if cs['crit'] else 'warn'}'>{len(cs['alerts'])}</span>" if cs["alerts"] else "none") + "</span></div>",
                    f"<div class=nrow><span class=l>Updates waiting</span><span class=v>{cs['upd'] or 'none'}</span></div>",
                    f"<div class=nrow><span class=l>Restart needed</span><span class=v>{cs['reboot'] or 'none'}</span></div>"]
            h.append(f"<a class='m {t} tile' href='/?c={quote(c)}'><div class=t><b>{esc(cust_label(c))}</b>"
                     f"<span class='badge {t or 'ok'}'>{word}</span></div>{''.join(rows)}"
                     f"<div class=links><span>Open {esc(c)} &rarr;</span></div></a>")
        h.append("</div>")
        return "".join(h)

    for cust in ([sel] if sel else custs):
        rank = lambda k: (4 if up[k] != 1 and expected_off.is_set(*k) else 0 if up[k] != 1 else 1 if sev.get((k[0], k[1].split(":")[0])) == "bad" else
                          2 if sev.get((k[0], k[1].split(":")[0])) else 3, k[1])
        group = lambda k: {"hyperv-host": 0, "workstation": 2}.get(roles.get(k, ""), 1)
        mine = sorted((k for k in up if k[0] == cust), key=lambda k: (group(k), rank(k)))
        for g in (0, 1, 2):
            ks = [k for k in mine if group(k) == g]
            if not ks:
                continue
            made = [machine_card(*k) for k in ks]
            bulk = ""   # one-off set-up buttons live on Customer > All PCs, not on the Overview
            h.append(section(('Hyper-V hosts', 'Servers', 'PCs and laptops')[g], len(ks), "".join(c for c, _ in made),
                             sum(1 for _, p in made if p), bulk, key=cust))
        h.append(network_cards(cust, sev))
        h.append(linux_cards(cust, sev))
    if not custs:
        h.append("<div class='card empty'>No machines reporting yet.</div>")
    h.append("<script>document.querySelectorAll('details.fold[id]').forEach(function(d){var k='ov:'+d.id,v=null;"
             "try{v=localStorage.getItem(k)}catch(e){}if(v!==null&&!d.dataset.p)d.open=v==='1';"
             "d.addEventListener('toggle',function(){try{localStorage.setItem(k,d.open?'1':'0')}catch(e){}})})</script>")
    return "".join(h)


def section(title, n, cards, problems, extra="", key=""):
    """A foldable Overview section: open when something in it needs a look, folded to one line when all is well."""
    state = (f"<span class='badge warn'>{problems} need{'s' if problems == 1 else ''} a look</span>" if problems
             else "<span class='badge ok'>all healthy</span>")
    fid = "fold-" + re.sub(r"[^a-z0-9]+", "-", (key + " " + title).lower()).strip("-")
    return (f"<details class=fold id='{fid}'{' open data-p=1' if problems else ''}><summary><h3 class=sect>{esc(title)} <span class=badge>{n}</span> {state}"
            f"</h3></summary>{extra and '<div class=foldx>' + extra + '</div>'}<div class=grid>{cards}</div></details>")


LFS = 'job="linux",fstype!~"tmpfs|devtmpfs|overlay|squashfs|ramfs|fuse.*|nsfs|efivarfs",mountpoint!~"/boot.*"'


def network_cards(cust, sev):
    """Overview cards per office: internet tests, VPN, and the DrayTek router (blackbox + snmp exporters)."""
    try:
        from common import network_snapshot
        n = network_snapshot(cust)
    except Exception:
        logging.exception("network snapshot")
        return ""
    sites = sorted(set(n["sites"]) | {r["site"] or "main" for r in n["routers"]}, key=lambda x: (x != "main", x))
    if not sites:
        return ""

    def row(label, value, tone=""):
        b = f"<span class='badge {tone}'>{esc(value)}</span>" if tone else esc(value)
        return f"<div class=nrow><span class=l>{esc(label)}</span><span class=v>{b}</span></div>"

    h = []
    nprob = 0
    for site in sites:
        d = n["sites"].get(site, {})
        worst = ""
        rows, tags, links = [], [], []
        for kind, label in (("internet", "Internet"), ("vpn", "VPN to main office")):
            t = d.get(kind)
            if not t:
                continue
            if not t["working"]:
                rows.append(row(label, "down", "bad"))
                worst = "bad"
                continue
            bits = []
            if t["ping_ms_last_15m"] is not None:
                bits.append(f"{t['ping_ms_last_15m']:.0f} ms")
            tone = "ok"
            if t["packet_loss_pct_last_hour"] >= 5 or (t["ping_ms_last_15m"] or 0) > 150:
                tone = "warn"
                worst = worst or "warn"
            if t["packet_loss_pct_last_hour"] >= 0.5:
                bits.append(f"{t['packet_loss_pct_last_hour']:.0f}% loss")
            rows.append(row(label, "working" + (" \u00b7 " + ", ".join(bits) if bits else ""), tone))
            dm = t["down_minutes_last_7_days"]
            if dm:
                tags.append(f"<span class='badge warn' title='Minutes the {label.lower()} tests failed in the last 7 days'>"
                            f"{label.split()[0]} down {dm} min this week</span>")
        for r in n["routers"]:
            if (r["site"] or "main") != site:
                continue
            if not r["snmp_ok"]:
                rows.append(row(r["name"], "not reporting", "warn"))
                worst = worst or "warn"
            else:
                ud = r["uptime_days"]
                up = "" if ud is None else f" \u00b7 up {ud:.0f}d" if ud >= 1 else f" \u00b7 up {ud * 24:.0f}h"
                rows.append(row(r["name"], "OK" + up))
                if r["uptime_days"] is not None and r["uptime_days"] < 1:
                    tags.append("<span class='badge warn'>router restarted today</span>")
            for w in r["wans"]:
                lbl = w["name"] if w["name"] == w["port"] else f"{w['name']} ({w['port']})"
                if not w["up"]:
                    rows.append(row(lbl, "down", "bad"))
                    worst = "bad"
                    continue
                rows.append(row(lbl, f"\u2193 {w['download_mbps']:.1f}  \u2191 {w['upload_mbps']:.1f} Mbit/s"))
                if w["drops_last_24h"]:
                    tags.append(f"<span class='badge warn'>{esc(w['port'])} dropped {w['drops_last_24h']}x today</span>")
                    worst = worst or "warn"
                if w["errors_per_min"] >= 1:
                    tags.append(f"<span class='badge warn'>{esc(w['port'])} line errors</span>")
            if r["ui"].startswith("https://"):
                links.append(f"<a href='{esc(r['ui'])}' target=_blank rel=noopener>Open {esc(r['name'])}</a>")
            if sev.get((cust, r["name"])) and not worst:
                worst = sev[(cust, r["name"])]
        title = ("Main office" if site == "main" else "Home" if site == "home"
                 else site.replace("-", " ").title() + " office")
        nprob += bool(worst)
        h.append(f"<div class='m {worst}'><div class=t><b>{esc(title)}</b>"
                 f"<span class='badge {worst or 'ok'}'>{'problem' if worst == 'bad' else 'check' if worst else 'healthy'}</span></div>"
                 + "".join(rows)
                 + (f"<div class=tags>{''.join(tags)}</div>" if tags else "")
                 + (f"<div class=links>{''.join(links)}</div>" if links else "") + "</div>")
    u = ups_card(cust, row)
    nprob += ("class='m warn" in u or "class='m bad" in u)
    h.append(u)
    return section("Internet and network", len(sites) + bool(u), "".join(h), nprob, key=cust)


def ups_card(cust, row):
    """Overview card for a UPS read by NUT on a Linux box (hub 2.15.0)."""
    def one(q):
        r = _safe_prom(q)
        return r[0][1] if r else None
    sel = f'customer="{cust}"'
    up = one(f"max(monitoring_ups_up{{{sel}}})")
    if up is None:
        return ""
    flags = {l.get("flag"): v for l, v in _safe_prom(f"max by (flag) (monitoring_ups_status{{{sel}}})")}
    info = _safe_prom(f"monitoring_ups_info{{{sel}}}")
    model = info[0][0].get("model", "UPS") if info else "UPS"
    host = info[0][0].get("instance", "") if info else ""
    rows, tags, worst = [], [], ""
    if up != 1:
        rows.append(row("UPS", "not readable", "warn"))
        worst = "warn"
    else:
        if flags.get("OB") == 1:
            rows.append(row("Power", "POWER CUT: on battery", "bad"))
            worst = "bad"
        else:
            rows.append(row("Power", "mains OK"))
        ch, rt, ld = (one(f"max(monitoring_ups_battery_charge_percent{{{sel}}})"),
                      one(f"max(monitoring_ups_battery_runtime_seconds{{{sel}}})"), one(f"max(monitoring_ups_load_percent{{{sel}}})"))
        if ch is not None:
            rows.append(row("Battery", f"{ch:.0f}%" + (f" \u00b7 lasts {rt / 60:.0f} min" if rt else ""),
                            "bad" if flags.get("LB") == 1 else ("warn" if rt is not None and rt < 600 else "")))
        if ld is not None:
            rows.append(row("Load", f"{ld:.0f}%", "warn" if ld > 80 else ""))
        if flags.get("RB") == 1:
            tags.append("<span class='badge warn'>replace battery</span>")
            worst = worst or "warn"
    title = esc(model.strip() or "UPS")
    return (f"<div class='m {worst}'><div class=t><b>{title}</b><span class='badge {worst or 'ok'}'>"
            f"{'problem' if worst == 'bad' else 'check' if worst else 'healthy'}</span></div>" + "".join(rows)
            + (f"<div class=tags>{''.join(tags)}</div>" if tags else "")
            + (f"<div class=muted style='font-size:12px'>USB on {esc(host)}</div>" if host else "") + "</div>")


def linux_cards(cust, sev):
    """Overview cards for Linux / Proxmox hosts (node_exporter, job "linux")."""
    try:
        rows = prom(f'up{{job="linux",customer="{cust}"}}')
    except Exception:
        return ""
    if not rows:
        return pve_guests_cards(cust)
    k = lambda e: _by_machine(e)
    cpu = k('100 - avg by (customer, instance) (rate(node_cpu_seconds_total{job="linux",mode="idle"}[5m])) * 100')
    mem = k('100 - 100 * node_memory_MemAvailable_bytes{job="linux"} / on (customer, instance) node_memory_MemTotal_bytes{job="linux"}')
    # swap (hub 2.50.0): only for hosts that have swap; a host with none shows no swap line
    swap_tot = k('node_memory_SwapTotal_bytes{job="linux"} > 0')
    swap_used = k('node_memory_SwapTotal_bytes{job="linux"} - node_memory_SwapFree_bytes{job="linux"}')
    disk = k(f'max by (customer, instance) (100 - 100 * node_filesystem_avail_bytes{{{LFS}}} / node_filesystem_size_bytes{{{LFS}}})')
    boot = k('(time() - node_boot_time_seconds{job="linux"}) / 86400')
    apt = k('sum by (customer, instance) (apt_upgrades_pending{job="linux"})')
    rbt = k('node_reboot_required{job="linux"} == 1')
    ctemp = k('max by (customer, instance) (node_hwmon_temp_celsius{job="linux", chip=~".*(coretemp|k10temp|zenpower|18_3).*"})')
    zfs = {}
    try:
        for l, _ in prom('node_zfs_zpool_state{job="linux",state!="online"} > 0'):
            zfs.setdefault((l.get("customer"), l.get("instance")), []).append(f'{l.get("zpool")} {l.get("state")}')
    except Exception:
        pass
    smart = k('count by (customer, instance) (smartmon_device_smart_healthy{job="linux"} == 0)')
    smart_ok = k('count by (customer, instance) (smartmon_device_smart_healthy{job="linux"})')
    h = []
    nprob = 0
    for l, v in sorted(rows, key=lambda r: r[0].get("instance", "")):
        key = (l.get("customer"), l.get("instance"))
        name = l.get("instance", "")
        down = v != 1
        off_ok = down and expected_off.is_set(*key)
        t = "" if off_ok else "bad" if down else sev.get((key[0], name), "")
        tags = [expected_off.badge(*key)] if down else []
        tags.append(f"<span class=badge>{'Proxmox' if l.get('role') == 'proxmox-host' else 'Linux'}</span>")
        for z in zfs.get(key, []):
            tags.append(f"<span class='badge bad'>ZFS pool {esc(z)}</span>")
        if smart.get(key):
            tags.append(f"<span class='badge bad'>{int(smart[key])} disk(s) failing</span>")
        elif key in smart_ok and not down:
            tags.append("<span class='badge ok'>disks healthy</span>")
        if apt.get(key):
            n = int(apt[key])
            tags.append(f"<span class='badge warn'>{n} update{'s' if n != 1 else ''}</span>")
        if not down and ctemp.get(key) is not None:
            tags.append(temp_badge(ctemp[key], "CPU temperature now (hottest core). Short spikes are normal; "
                                   "the hub alerts if it averages over 90 C for 15 minutes."))
        if key in rbt:
            tags.append("<span class='badge warn' title='Usually a new kernel. Restarting stops its containers and VMs.'>restart needed</span>")
        if boot.get(key) is not None and not down:
            tags.append(f"<span class=badge>up {boot[key]:.0f}d</span>")
        if not down:   # hub 2.55.0: mark it before it's ever off (Linux machines have no machine page)
            try:
                tags.append(expected_off.toggle(key[0], key[1], CSRF, "overview"))
            except Exception:
                logging.exception("linux switched-off toggle failed")
        nprob += bool(t)
        ui = l.get("ui", "")
        link = f"<a href='{esc(ui)}' target=_blank rel=noopener>Open Proxmox</a>" if ui.startswith("https://") else ""
        h.append(f"<div class='m {t}'><div class=t><b>{esc(name)}</b>"
                 + (f"<span class=badge>off</span></div>" if off_ok else
                    f"<span class='badge {'bad' if down else t or 'ok'}'>{'down' if down else 'critical' if t == 'bad' else 'alert' if t else 'healthy'}</span></div>")
                 + _meter("CPU", None if down else cpu.get(key), *T_CPU)
                 + _meter("Memory", None if down else mem.get(key), *T_LMEM)
                 + _swap_meter(down, swap_tot.get(key), swap_used.get(key))
                 + _meter("Disk", None if down else disk.get(key), *T_LDISK)
                 + f"<div class=tags>{''.join(tags)}</div>"
                 + (f"<div class=links>{link}</div>" if link else "") + "</div>")
    return section("Proxmox and Linux hosts", len(rows), "".join(h), nprob, key=cust) + pve_guests_cards(cust)


def _pve_addr(cust, host):
    """Best guess at a Proxmox host's IP for SSH (hub 2.46.1): the host's own name or address if the hub can resolve it,
    else the address in its "Open Proxmox" link (ui label), else empty so the person types it."""
    import ipaddress
    import socket
    h = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
    try:
        ipaddress.ip_address(h)
        return h
    except ValueError:
        pass
    uis = []
    for l, _ in _safe_prom(f'up{{job="linux",customer="{cust}",ui=~"https://.+"}}'):
        m = re.match(r"https://\[?([^/\]]+?)\]?(:\d+)?(/|$)", l.get("ui", ""))
        if m:
            uis.append((l.get("instance", ""), m.group(1)))
    for inst, a in uis:
        if inst.split(".")[0].lower() == h.split(".")[0].lower():
            return a
    if len({a for _, a in uis}) == 1:
        return uis[0][1]
    try:
        socket.getaddrinfo(h, 22)
        return h
    except (OSError, UnicodeError):
        return ""


def pve_guests_cards(cust):
    """Every Proxmox container and VM per host: memory against its limit, disk, CPU, stopped (hub 2.16.0)."""
    from urllib.parse import quote
    c = 'customer="' + cust.replace('"', '') + '",job="pve"'
    info = _safe_prom(f'pve_guest_info{{{c},template!="1"}}')
    # hosts that don't answer (switched off, or a fault) still get a short card instead of vanishing (hub 2.52.3)
    gone = sorted({l.get("instance", "") for l, v in _safe_prom(f"up{{{c}}}") if v != 1}
                  - {l.get("instance", "") for l, _ in info})
    if not info and not gone:
        return ""
    def by(q):
        return {(l.get("instance"), l.get("id")): v for l, v in _safe_prom(q)}
    up = by(f"pve_up{{{c}}}")
    used = by(f"pve_memory_usage_bytes{{{c}}}")
    size = by(f"pve_memory_size_bytes{{{c}}}")
    dpct = by(f'100 * pve_disk_usage_bytes{{{c},id=~"lxc/.*"}} / (pve_disk_size_bytes{{{c},id=~"lxc/.*"}} > 0)')
    cpu = by(f"100 * pve_cpu_usage_ratio{{{c}}}")
    onboot = by(f"pve_onboot_status{{{c}}}")
    hosts = {}
    for l, _ in info:
        hosts.setdefault(l.get("instance", ""), []).append(l)
    try:
        import pve_updates as PU
        import pve_vm_agent as PVA
    except Exception:
        PU = PVA = None
    # Windows machines with the agent at this customer, by computer name (hub 2.51.0: Windows VMs without one)
    winpcs = {l.get("instance", "").split(":")[0].upper(): l.get("instance", "")
              for l, _ in _safe_prom(f'up{{customer="{cust.replace(chr(34), "")}",job="windows"}}')}
    out = [_pve_host_off_card(cust, h) for h in gone]
    for host in sorted(hosts):
        upd = PU is not None and PU.host_conf(cust, host) is not None
        ures = PU.results(cust, host).get("cts", {}) if upd else {}
        vms = PU.results(cust, host).get("vms", {}) if upd else {}
        script4 = upd and int(PU.results(cust, host).get("script") or 0) >= 4

        def winvm(l):
            """For a Windows VM: (machine it reports as, or "") ; None when not a Windows VM or not known."""
            v = vms.get(l.get("id", "").split("/")[-1]) if l.get("type") == "qemu" else None
            if not v or not PU.is_windows(v.get("os")):
                return None
            for n in (v.get("host"), l.get("name")):
                if n and n.upper() in winpcs:
                    return winpcs[n.upper()]
            return ""
        try:
            gmap = {x["gid"]: x["machine"] for x in expected_off.guests_of(cust, host)}
        except Exception:
            gmap = {}
        rows = []
        for l in hosts[host]:
            k = (host, l.get("id"))
            running = up.get(k) == 1
            mp = 100 * used[k] / size[k] if running and size.get(k) and k in used else None
            problem = 2 if (not running and onboot.get(k) == 1 and not expected_off.guest_setting(cust, host, l.get("id", ""))) or (mp or 0) >= 98 else 1 if (mp or 0) >= 90 or (dpct.get(k) or 0) >= 90 else 0
            has_upd = bool(running and l.get("type") != "qemu" and ures.get(l.get("id", "").split("/")[-1], {}).get("pkgs"))
            rows.append((problem, running, mp or 0, l, k, mp, has_upd))
        rows.sort(key=lambda r: (-r[0], not r[1], not r[6], -r[2], r[3].get("name", "")))
        def tr(r):
            problem, running, _, l, k, mp, _u = r
            num = l.get("id", "").split("/")[-1]
            kind = "VM" if l.get("type") == "qemu" else "CT"
            if running:
                st = "<span class='badge ok'>running</span>"
            elif onboot.get(k) == 1 and not expected_off.guest_setting(cust, host, l.get("id", "")):
                st = "<span class='badge bad' title='Set to start at boot, but stopped'>stopped</span>"
            else:
                st = "<span class=badge>off</span>"
            if mp is not None:
                tone_ = "bad" if mp >= 98 else "warn" if mp >= 90 else ""
                mem = (f"<span class='badge {tone_}'>{mp:.0f}%</span> " if tone_ else f"{mp:.0f}% ") + \
                      f"<span class=muted>{used[k] / 1048576:.0f} / {size[k] / 1048576:.0f} MB</span>"
                if l.get("type") == "qemu":
                    mem += " <span class=muted title='For VMs Proxmox sees the memory the VM has touched, not what Windows/Linux inside reports as used'>(host view)</span>"
            else:
                mem = "<span class=muted>-</span>"
            d = dpct.get(k)
            disk = "-" if d is None or not running else (f"<span class='badge warn'>{d:.0f}%</span>" if d >= 90 else f"{d:.0f}%")
            cp = cpu.get(k)
            cpus = "-" if cp is None or not running else f"{cp:.0f}%"
            ucell = ""
            if upd:
                try:
                    ucell = f"<td>{PU.cell(cust, host, num, running, l.get('type') == 'qemu', CSRF)}</td>"
                except Exception:
                    logging.exception("container updates cell failed")
                    ucell = "<td>-</td>"
            wv = winvm(l)
            extra = ""
            if wv:
                kind = f"<a href='/machine?m={quote(cust + '|' + wv)}' title='Windows VM with the agent: open its machine page'>Windows VM</a>"
            elif wv == "":
                kind = "Windows VM"
                waiting = PVA is not None and PVA.pending(cust, host, num)
                extra = "" if waiting else (" <span class='badge warn' title='Proxmox only sees this VM from the outside. Install the agent "
                        "inside it (like any Windows PC) for disks, updates, services, alerts and fixes. If it already has the agent "
                        "under a different name, give the VM the same name as the computer, or turn on the QEMU guest agent.'>no agent inside</span>")
                if PVA is not None:
                    try:
                        v = vms.get(num, {})
                        extra += " " + PVA.cell(cust, host, num, CSRF, script4, v)
                    except Exception:
                        logging.exception("vm agent cell failed")
            try:   # switched off on purpose: follows the host if it's marked, else the guest's own setting (hub 2.55.0)
                gm = gmap.get(l.get("id", ""))
                extra += " " + expected_off.toggle(cust, gm or f"{host}/{l.get('id', '')}", CSRF, "overview")
            except Exception:
                logging.exception("guest switched-off toggle failed")
            return (f"<tr><td><b>{esc(l.get('name', ''))}</b> <span class=muted>{kind} {esc(num)}</span>{extra}</td><td>{st}</td>"
                    f"<td>{mem}</td><td>{disk}</td><td>{cpus}</td>{ucell}</tr>")
        head = "<tr><th>Name</th><th>Status</th><th>Memory (of its limit)</th><th>Disk</th><th>CPU</th>" + ("<th>Updates</th>" if upd else "") + "</tr>"
        nupd = sum(1 for r in rows if r[6])
        first = rows[:max(len([r for r in rows if r[0] or r[6]]), 8)]
        rest = rows[len(first):]
        nprob = sum(1 for r in rows if r[0])
        badge = (f"<span class='badge {'bad' if any(r[0] == 2 for r in rows) else 'warn'}'>{nprob} need attention</span>" if nprob
                 else "<span class='badge ok'>all fine</span>")
        if nupd:
            badge += f" <span class=badge>{nupd} with updates</span>"
        nwin = sum(1 for r in rows if winvm(r[3]) == ""
                   and not (PVA is not None and PVA.pending(cust, host, r[3].get("id", "").split("/")[-1])))
        if nwin:
            badge += f" <span class='badge warn'>{nwin} Windows VM{'s' if nwin != 1 else ''} without the agent</span>"
        foot = ""
        if PU is not None:
            try:
                foot = PU.footer(cust, host, _pve_addr(cust, host), CSRF)
            except Exception:
                logging.exception("container updates footer failed")
            if upd and PVA is not None:     # hub 2.52.0: one click puts the agent in every Windows VM that lacks it
                try:
                    hidden = (f"<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=c value='{esc(cust)}'>"
                              f"<input type=hidden name=host value='{esc(host)}'>")
                    names = {r[3].get("id", "").split("/")[-1]: r[3].get("name", "") for r in rows}
                    busy = PVA.running(cust, host)
                    n = 0 if busy or not script4 else len(PVA.candidates(cust, host, names))
                    foot += (("<p class=muted><b>Installing the agent in Windows VMs...</b> refresh to follow it.</p>" if busy else "")
                             + PVA.form(cust, host, CSRF, n, hidden) + PVA.recent(cust, host))
                except Exception:
                    logging.exception("vm agent form failed")
        foot += _pve_host_off_form(cust, host)
        nrun = sum(1 for r in rows if r[1])
        gid = "fold-" + re.sub(r"[^a-z0-9]+", "-", f"{cust} guests {host}".lower()).strip("-")
        out.append(f"<details class='card fold' id='{gid}'{' open data-p=1' if nprob else ''}><summary><h2 style='display:inline'>Containers and VMs on {esc(host)}</h2> {badge}</summary>"
                   f"<p class=muted style='margin-top:0'>{nrun} running of {len(rows)}. Busiest first. Memory is measured against each one's own limit; "
                   f"over 90% for half an hour sends an alert.</p>"
                   f"<table>{head}{''.join(tr(r) for r in first)}</table>"
                   + (f"<details><summary>{len(rest)} more</summary><table>{head}{''.join(tr(r) for r in rest)}</table></details>" if rest else "")
                   + foot + "</details>")
    return "".join(out)


def _pve_host_off_form(cust, host):
    """On a Proxmox host's card: mark the host as switched off on purpose; its containers and VMs follow it (2.55.0)."""
    try:
        e = expected_off.get(cust, host, own_only=True)
        _cov, nguests = expected_off.host_guests(cust, host)
    except Exception:
        logging.exception("host switched-off form failed")
        return ""
    hid = (f"<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=m value='{esc(cust)}|{esc(host)}'>"
           "<input type=hidden name=back value=overview>")
    n = f"all {nguests} of its containers and VMs" if nguests else "its containers and VMs"
    if e:
        return (f"<p class=muted><span class=badge>host switched off on purpose</span> {esc(expected_off.label(e))}. "
                f"Being off doesn't alert for the host or {n}: they follow it.</p>"
                f"<form class=f method=post action=/actions/expected-off>{hid}<input type=hidden name=on value=0>"
                "<button class=sec>The host should be on: alert when it's off</button></form>")
    opts = "".join(f"<option value={d} {'selected' if d == expected_off.DEFAULT_DAYS else ''}>"
                   f"{'never' if not d else f'after {d} day' + ('s' if d != 1 else '')}</option>" for d in expected_off.DAYS)
    return (f"<details><summary>Is this host switched off on purpose?</summary><p class=muted>For a host that's turned off "
            f"regularly: being off then doesn't alert, for the host or {n} (they follow it and can't be changed one by "
            "one while the host is marked). To mark only some containers or VMs, use \"off on purpose?\" on their rows.</p>"
            f"<form class=f method=post action=/actions/expected-off>{hid}"
            f"<input type=hidden name=on value=1><label class=fl>Remind me if it stays off<select name=days>{opts}</select></label>"
            "<button>Mark the host as switched off on purpose</button></form></details>")


def _pve_host_off_card(cust, host):
    """A Proxmox host that isn't answering: grey if it's switched off on purpose, red if not."""
    marked = expected_off.get(cust, host, own_only=True)
    if marked:
        badge = "<span class=badge>switched off on purpose</span>"
        txt = "It's off now, as expected, and so are its containers and VMs."
        open_ = ""
    else:
        badge = "<span class='badge bad'>not answering</span>"
        txt = ("The hub can't read this host's Proxmox API, so its containers and VMs can't be checked. If it's switched off "
               "on purpose, mark it below so it and its containers and VMs don't alert while it's off.")
        open_ = " open data-p=1"
    gid = "fold-" + re.sub(r"[^a-z0-9]+", "-", f"{cust} guests {host}".lower()).strip("-")
    return (f"<details class='card fold' id='{gid}'{open_}><summary><h2 style='display:inline'>Containers and VMs on {esc(host)}</h2> "
            f"{badge}</summary><p class=muted style='margin-top:0'>{txt}</p>{_pve_host_off_form(cust, host)}</details>")


def alert_links(labels):
    import fixes
    import noise
    out = []
    try:
        fx = fixes.for_alert(labels)
        if fx:
            out.append(f"<a href='{esc(fx[3].replace(fixes.HUB_URL, ''))}'>Fix: {esc(fx[2])}</a>")
        for t, link in fixes.alert_extras(labels):
            out.append(f"<a href='{esc(link.replace(fixes.HUB_URL, ''))}'>{esc(t)}</a>")
        ign = noise.ignore_link(labels)
        if ign:
            out.append(f"<a href='{esc(ign.replace(fixes.HUB_URL, ''))}'>Ignore</a>")
    except Exception:
        logging.exception("alert links")
    return "".join(out)


AUTOHEAL_TITLES = {  # fix titles without the machine-specific part
    "restart-service": "Restart a stopped service", "disk-cleanup": "Free up space on the drive",
    "start-vm": "Start the stopped VM", "firewall-on": "Turn the firewall back on",
    "delete-checkpoint": "Delete old VM checkpoints", "remove-local-admin": "Remove the account from local Administrators",
    "repair-disk": "Repair disk errors", "unlock-account": "Unlock the AD account"}


def autoheal_page(msg=""):
    import autoheal
    import fixes
    pol = autoheal.policies()
    rows = []
    for fix in sorted({f for f, *_ in [(v[0] if isinstance(v, tuple) else v,) for v in fixes.FOR_ALERT.values()]} | set(autoheal.SAFE)):
        if fix not in fixes.FIXES:
            continue
        cur = autoheal.mode(fix)
        opts = [("ask", "Ask me (Approve button)"), ("off", "Off (no button)")]
        if fix in autoheal.SAFE:
            opts.insert(1, ("auto", "Automatic, then tell me"))
        sel = "".join(f"<option value={v}{' selected' if v == cur else ''}>{t}</option>" for v, t in opts)
        alerts = ", ".join(sorted(a for a, v in fixes.FOR_ALERT.items() if (v[0] if isinstance(v, tuple) else v) == fix)) or "-"
        title = AUTOHEAL_TITLES.get(fix) or re.sub(r"\s*'?\{\w+\}'?", "", fixes.FIXES[fix][0]).strip()
        rows.append(f"<tr><td><b>{esc(title)}</b><div class=muted style='font-size:12px'>{esc(alerts)}</div></td>"
                    f"<td><select name='mode:{esc(fix)}' form=ahform aria-label='{esc(title)}'>{sel}</select></td></tr>")
    note = f"<div class=notice>{esc(msg)}</div>" if msg else ""
    lim = autoheal.limit()
    hid = f"<input type=hidden name=csrf value='{CSRF}'>"
    pz = "".join(f"<tr><td><b>{esc(k.replace('|', ' / '))}</b></td><td class=muted>{esc(v.get('alert', ''))}, {v.get('runs', '?')} automatic "
                 f"fixes; paused {datetime.fromtimestamp(v.get('at', 0)).strftime('%d %b %H:%M')}</td><td><form method=post action=/actions/autoheal>"
                 f"{hid}<input type=hidden name=op value=resume><input type=hidden name=key value='{esc(k)}'><button class=sec>Resume</button></form></td></tr>"
                 for k, v in sorted(autoheal.paused().items()))
    runs = autoheal.recent_runs(7)
    OKB, BADB = "<span class='badge ok'>ok</span>", "<span class='badge bad'>failed</span>"
    rr = "".join(f"<tr><td>{datetime.fromtimestamp(r['t']).strftime('%a %d %b %H:%M')}</td><td>{esc(r['customer'])} / {esc(r['machine'])}</td>"
                 f"<td>{esc(r.get('fix_title', r['fix']))}<div class=muted style='font-size:12px'>{esc(r.get('alert', ''))}</div></td>"
                 f"<td>{OKB if r.get('ok') else BADB}</td></tr>"
                 for r in reversed(runs[-30:]))
    safety = (f"<div class=card><h2>Safeguards</h2><form method=post action=/actions/autoheal class=f>{hid}<input type=hidden name=op value=limit>"
              f"<label class=fl>Pause a machine after this many automatic fixes in 7 days<input name=limit type=number min=1 max=20 value={lim} style='width:80px'></label>"
              f"<button class=sec>Save</button></form><p class=muted style='font-size:12px'>A paused machine gets Approve buttons again and you get one "
              f"email with the likely root cause. Every automatic fix is also listed in the weekly report.</p>"
              + (f"<h3>Paused machines</h3><table>{pz}</table>" if pz else "")
              + (f"<h3>Automatic fixes in the last 7 days</h3><table><tr><th>when</th><th>machine</th><th>fix</th><th></th></tr>{rr}</table>"
                 if rr else "<p class=muted>No automatic fixes in the last 7 days.</p>") + "</div>")
    return (f"<h1>Auto-heal</h1><p class=sub>What happens when an alert has a known fix. 'Ask me' puts an Approve button in the "
            f"alert email and on the Overview; nothing runs until you click it. 'Automatic' is only offered for safe fixes: it runs "
            f"straight away and the email tells you what it did. A fix never auto-runs twice on the same machine within 6 hours: "
            f"if the problem comes back, you're asked instead.</p>{note}"
            "<div class=notice>Stale AD users and computers have their own clean-up settings on "
            "<a href='/customer?tab=ad'>Customer &gt; Active Directory</a>.</div>"
            f"<div class=card><form id=ahform method=post action=/actions/autoheal>{hid}<input type=hidden name=op value=bulk></form>"
            f"<table><tr><th>Fix (and the alerts that trigger it)</th><th>When the alert fires</th></tr>{''.join(rows)}</table>"
            "<div style='margin-top:12px'><button form=ahform>Save changes</button></div></div>"
            + safety)


def hub_health():
    import selfcheck
    st = selfcheck.status()
    try:
        vers = [l.get("version", "") for l, _ in prom(agent_version_q())]
        total = len(prom('up{job="windows"}'))
    except Exception:
        vers, total = [], 0
    current = sum(v == AGENT_VERSION for v in vers)
    verline = (f"<p class=muted>Hub v{HUB_VERSION}. Latest agent v{AGENT_VERSION}: "
               f"{current} of {total} machines on it.</p>")
    if total and current < total:
        verline += (f"<form method=post action=/actions/agent-all style='margin:6px 0 10px'><input type=hidden name=csrf value='{CSRF}'><input type=hidden name=back value=settings>"
                    "<button class=sec>Update agents on all online machines now</button></form>")
    links = verline
    if not st:
        return f"<div class=card><h2>Hub health</h2><p class=muted>Self-check hasn't run yet.</p>{links}</div>"
    checks, t = st
    bad = [(n, c) for n, c in checks.items() if not c["ok"]]
    stale = __import__("time").time() - t > 900
    body = ("".join(f"<div class=alert><span class='badge bad'>problem</span><div class=what><b>{esc(n)}</b>"
                    f"<div class=muted>{esc(c['detail'])}</div></div></div>" for n, c in bad)
            or f"<p><span class='badge ok'>all {len(checks)} checks OK</span> "
               f"<span class=muted>{esc(', '.join(checks))}</span></p>")
    if stale:
        body = "<div class='notice err'>The self-check hasn't run for over 15 minutes: systemctl status selfcheck.timer</div>" + body
    return f"<div class=card><h2>Hub health</h2>{body}{links}</div>"


# ------------------------------------------------------------------------------------------- Today (hub 2.39.0)
def _hm(t):
    """A unix time as 'Mon 21:40' (UK), or '21:40' when it's today."""
    d = datetime.fromtimestamp(t, UK)
    return f"{d:%H:%M}" if d.date() == datetime.now(UK).date() else f"{d:%a %H:%M}"


def _dur(secs):
    secs = max(0, int(secs))
    return f"{secs // 60} min" if secs < 3600 else f"{secs / 3600:.1f} h".replace(".0 h", " h")


CRIT_BADGE = " <span class='badge bad'>critical</span>"


def _setup_line():
    try:
        import setup_check
        return setup_check.today_line(sys.modules[__name__])
    except Exception:
        logging.exception("set-up line failed")
        return ""


def today_page(q):
    """One page each morning: what broke overnight, what the hub fixed by itself, and the three things that need you."""
    import today as T
    from urllib.parse import quote
    key = q.get("w", "night")
    if key not in T.WINDOWS:
        key = "night"
    active = _active_alerts(fresh=False)
    d = T.gather(key, active)
    many = len(customers()) > 1
    who = lambda r: (f"<span class=muted>{esc(cust_label(r['customer']))}</span> " if many and r.get("customer") else "")
    now = datetime.now(UK)
    greet = "Good morning" if now.hour < 12 else "Good afternoon" if now.hour < 18 else "Good evening"
    since = datetime.fromtimestamp(d["start"], UK)
    pick = "".join(f"<a href='/today?w={k}' class='{'on' if k == key else ''}'>{esc(v)}</a>" for k, v in T.WINDOWS.items())
    broke = d["broke"]
    n_open = sum(r["state"] == "open" for r in broke)
    n_fixed = sum(r["state"] == "fixed" for r in broke)
    n_clear = sum(r["state"] == "cleared" for r in broke)
    auto_ok = d.get("fixed_count", 0)
    needs = d["needs"]
    h = [f"<h1>{greet}</h1><p class=sub>Everything since {since:%a %d %b %H:%M}, across "
         f"{'all your customers' if many else 'your machines'}. Updated {now:%H:%M}.</p>",
         hub_problems(), _setup_line(), f"<div class=stabs>{pick}</div>"]
    h += [f"<div class='notice err'>{esc(e)}</div>" for e in d["errors"]]
    h += ["<div class=kpis>",
          kpi("Needs you", len(needs), "bad" if any(x["score"] >= 80 for x in needs) else "warn" if needs else "ok"),
          kpi("New problems", len(broke), "warn" if broke else "ok"),
          kpi("Fixed by TITT", auto_ok, "ok"),
          kpi("Cleared by themselves", n_clear, ""), "</div>"]

    # 1. the three things that need you
    h.append("<div class=card><h2>Needs you</h2>")
    if not needs:
        h.append("<div class=empty>Nothing needs you. Everything is healthy or was fixed by TITT.</div>")
    for i, x in enumerate(needs[:3], 1):
        tone_ = "bad" if x["score"] >= 80 else "warn"
        links = alert_links(x["labels"]) if x.get("labels") else ""
        h.append(f"<div class=alert><span class='badge {tone_}'>{i}</span><div class=what><b>{who(x)}{esc(x['title'])}</b>"
                 f"<div class=muted>{esc(x['why'])}</div><div class=links style='margin-top:4px'>"
                 f"<a href='{esc(x['link'])}'>{esc(x['label'])}</a>{links}</div></div>"
                 f"<span class=when>{esc(_ago(x['since'])) if x.get('since') else ''}</span></div>")
    if len(needs) > 3:
        rest = "".join(f"<div class=alert><span class='badge {'bad' if x['score'] >= 80 else 'warn'}'>{i}</span><div class=what>"
                       f"<b>{who(x)}{esc(x['title'])}</b><div class=muted>{esc(x['why'])}</div></div>"
                       f"<a href='{esc(x['link'])}'>{esc(x['label'])}</a></div>" for i, x in enumerate(needs[3:], 4))
        h.append(f"<details><summary class=muted style='cursor:pointer;margin-top:8px'>{len(needs) - 3} more, less urgent</summary>{rest}</details>")
    h.append("</div><div class=grid2>")

    # 2. what broke
    from freshstart import AGAIN_BADGE
    STATE = {"open": ("bad", "still open"), "fixed": ("ok", "fixed by TITT"), "cleared": ("", "cleared by itself"),
             "silenced": ("", "ignored")}
    rows = []
    for r in broke[:40]:
        t, word = STATE[r["state"]]
        m = quote(r["customer"] + "|" + r["instance"]) if r["instance"] else ""
        name = (f"<a href='/machine?m={m}'>{esc(r['machine'])}</a>" if m else esc(r["customer"]))
        lasted = "" if r["state"] == "open" else f", lasted {_dur(r['last'] - r['first'])}"
        rows.append(f"<div class=alert><span class='badge {t}'>{word}</span><div class=what>{who(r)}<b>{name}</b> · "
                    f"{esc(r['alert'])}{CRIT_BADGE if r['severity'] == 'critical' else ''}"
                    f"{AGAIN_BADGE if r.get('recurring') else ''}"
                    f"<div class=muted>started {_hm(r['first'])}{lasted}</div></div></div>")
    more = f"<p class=muted>And {len(broke) - 40} more.</p>" if len(broke) > 40 else ""
    ne = len(d["earlier"])
    earlier = (f"<p class=muted>{ne} older problem{'s were' if ne != 1 else ' was'} already open before "
               f"{since:%H:%M} (see <a href='/'>Overview</a>).</p>" if d["earlier"] else "")
    fh = d.get("fresh_hidden") or {}
    if fh:
        earlier += ("<p class=muted>Left out after Start fresh: " + esc(", ".join(f"{m} ({n} from before)" for m, n in sorted(fh.items())))
                    + ". Anything that happens again there still shows.</p>")
    h.append(f"<div class=card><h2>What broke</h2>{''.join(rows) or '<div class=empty>Nothing broke.</div>'}{more}{earlier}</div>")

    # 3. what the hub did by itself
    did = []
    for r in d["autofixes"]:
        m = quote(r.get("customer", "") + "|" + r.get("machine", ""))
        tone_, word = {"fixed": ("ok", "fixed"), "still_open": ("warn", "ran, alert still open")}.get(r.get("outcome"), ("bad", "failed"))
        did.append((r["t"], f"<div class=alert><span class='badge {tone_}'>{word}</span>"
                    f"<div class=what>{who(r)}<b><a href='/machine?m={m}'>{esc(r.get('machine', ''))}</a></b> · "
                    f"{esc(r.get('fix_title') or r.get('fix'))}<div class=muted>for {esc(r.get('alert', ''))}: "
                    f"{esc(str(r.get('result', ''))[:160])}</div></div><span class=when>{_hm(r['t'])}</span></div>"))
    for p in d["patch_nights"]:
        word = ("running" if p["state"] == "running" else f"{len(p['bad'])} need a look" if p["bad"] else
                f"patched, {len(p['offline'])} skipped (offline)" if p["offline"] else "all patched")
        did.append((0, f"<div class=alert><span class='badge {'bad' if p['bad'] else 'ok'}'>patch night</span><div class=what>"
                    f"{who(p)}<b>{p['servers']} server{'s' if p['servers'] != 1 else ''}</b> · {esc(word)}"
                    + (f"<div class=muted>skipped (offline): {esc(', '.join(p['offline']))}</div>" if p["offline"] else "")
                    + f"</div><a href='/customer?c={quote(p['customer'])}&tab=patch'>Details</a></div>"))
    for e in d["auto_actions"]:
        if e.get("action") == "patch-night":
            continue
        what = T.AUTO_ACTION_NAMES.get(e.get("action"), e.get("action", ""))
        if e.get("fix"):
            import fixes
            ft = fixes.FIXES.get(e["fix"], (e["fix"],))[0]
            what = AUTOHEAL_TITLES.get(e["fix"]) or re.sub(r"\s*'?\{\w+\}'?", "", ft).strip() or e["fix"]
        bad = e.get("stage") in ("failed", "error")
        word = "failed" if bad else "done"
        if e.get("action") == "health-test":
            nf = e.get("failed") if "failed" in e else (int((re.search(r"(\d+) failed", str(e.get("result", ""))) or [0, 0])[1]))
            nw = e.get("warned") if "warned" in e else (int((re.search(r"(\d+) warnings", str(e.get("result", ""))) or [0, 0])[1]))
            bad = bool(nf)
            word = f"{nf} not working" if nf else f"{nw} warning{'s' if nw != 1 else ''}" if nw else "all OK"
            if nw and not nf:
                bad = None
        did.append((e["_t"], f"<div class=alert><span class='badge {'bad' if bad else 'warn' if bad is None else 'ok'}'>{word}</span>"
                    f"<div class=what>{who(e)}<b>{esc(e.get('machine') or cust_label(e.get('customer', '')) or 'Hub')}</b> · {esc(what)}"
                    f"<div class=muted>{esc(str(e.get('result') or e.get('step') or '')[:160])}</div></div>"
                    f"<span class=when>{_hm(e['_t'])}</span></div>"))
    rs = d["restarts"]
    if rs:
        names = ", ".join(f"{r['machine']} ({_hm(r['t'])})" for r in rs[:12]) + (f" and {len(rs) - 12} more" if len(rs) > 12 else "")
        did.append((1, f"<div class=alert><span class=badge>restarted</span><div class=what><b>{len(rs)} machine"
                    f"{'s' if len(rs) != 1 else ''}</b><div class=muted>{esc(names)}</div></div></div>"))
    did.sort(key=lambda x: -x[0])
    h.append("<div class=card><h2>What TITT did by itself</h2>"
             + ("".join(x for _, x in did) or "<div class=empty>Nothing needed doing.</div>")
             + "<p class=muted>Automatic fixes are set on <a href='/settings?tab=autoheal'>Settings &gt; Auto-heal</a>.</p></div>")
    h.append("</div>")
    return "".join(h)


def healthtest_card():
    """Settings > Hub health: run the real-hub health test and show its last result."""
    import healthtest as HT
    hid = f"<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=back value=settings>"
    run = HT.running()
    res = HT.last()
    form = ("<p><span class=badge>running</span> The test is running. It takes about a minute; this page refreshes by itself.</p>"
            "<script>setTimeout(function(){location.href='/settings?tab=health#healthtest'},6000)</script>" if run else
            f"<form method=post action=/actions/healthtest class=f style='grid-template-columns:auto 1fr'>{hid}"
            "<button>Run health test</button><label class=chk><input type=checkbox name=machines value=1> Also read from one machine "
            "of each kind per customer (read-only: AD report, local administrators)</label></form>")
    h = [f"<div class=card id=healthtest><h2>Health test</h2><p class=muted>Tries every part of the hub against your real customers "
         "and reports anything that doesn't work: every page and tab, alert rules, scheduled jobs, settings files, email "
         "sign-in, GitHub updates and each site's remote management port. It only reads: no emails or pushes are sent, no "
         "settings change and no fixes run. It also runs by itself after each hub update.</p>", form]
    if res:
        when = datetime.fromtimestamp(res["at"], UK)
        stale = res.get("version") != HUB_VERSION
        h.append(f"<p><b>Last run {when:%a %d %b %H:%M}</b> on v{esc(res.get('version', '?'))}{' (before this update)' if stale else ''}, "
                 f"{res.get('secs', 0):.0f}s: <span class='badge {'bad' if res['failed'] else 'ok'}'>{res['failed']} not working</span> "
                 f"<span class='badge {'warn' if res['warned'] else 'ok'}'>{res['warned']} warnings</span> "
                 f"<span class='badge ok'>{res['passed']} OK</span>"
                 + (f" <span class=badge>{res['skipped']} skipped</span>" if res.get("skipped") else "") + "</p>")
        ST = {"fail": ("bad", "not working"), "warn": ("warn", "warning"), "ok": ("ok", "ok"), "skip": ("", "skipped")}
        groups = {}
        for c in res["checks"]:
            groups.setdefault(c["group"], []).append(c)
        for g, cs in groups.items():
            worst = "fail" if any(c["status"] == "fail" for c in cs) else "warn" if any(c["status"] == "warn" for c in cs) else "ok"
            bad = sum(c["status"] in ("fail", "warn") for c in cs)
            def row(c):
                return (f"<tr><td style='width:110px'><span class='badge {ST[c['status']][0]}'>{ST[c['status']][1]}</span></td><td><b>"
                        + (f"<a href='{esc(c['link'])}'>{esc(c['name'])}</a>" if c.get("link") else esc(c["name"]))
                        + f"</b><div class=muted>{esc(c['detail'])}</div></td><td class=muted style='white-space:nowrap;width:60px'>"
                        f"{'' if c.get('secs') is None else str(c['secs']) + ' s'}</td></tr>")
            look = [c for c in cs if c["status"] != "ok"]
            fine = [c for c in cs if c["status"] == "ok"]
            look.sort(key=lambda c: ["fail", "warn", "skip"].index(c["status"]))
            body = (f"<table>{''.join(row(c) for c in look)}</table>" if look else "")
            if fine:
                okt = f"<table>{''.join(row(c) for c in fine)}</table>"
                body += (f"<details><summary class=muted style='cursor:pointer;margin:6px 0'>{len(fine)} OK</summary>{okt}</details>"
                         if look else okt)
            h.append(f"<details class=tool{' open' if worst != 'ok' else ''}><summary><b>{esc(g)}</b> "
                     f"<span class='badge {ST[worst][0]}'>{f'{bad} to look at' if bad else f'all {len(cs)} OK'}</span></summary>"
                     f"{body}</details>")
    else:
        h.append("<p class=muted>Not run yet.</p>")
    h.append("</div>")
    return "".join(h)


def _findings_list(fs):
    tone = {"critical": "bad", "warning": "warn", "info": ""}
    return "".join(f"<div class=alert><span class='badge {tone.get(f['severity'], '')}'>{esc(f['severity'])}</span>"
                   f"<div class=what><b>{esc(f['title'])}</b><div class=muted>{esc(f.get('detail', ''))}</div></div></div>" for f in fs)


def m365_card(cust):
    import m365
    st, r = m365.settings(cust), m365.results(cust)
    hidc = f"<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=c value='{esc(cust)}'><input type=hidden name=back value=security>"
    body = ""
    if r:
        if not r["ok"]:
            body = f"<div class='notice err'>Last check failed: {esc(r.get('error'))}</div>"
        else:
            i = r.get("info", {})
            sync = i.get("sync")
            facts = [f"Tenant <b>{esc(i.get('tenant', ''))}</b>", f"{i.get('users', {}).get('enabled', 0)} active users"]
            if sync:
                facts.append(f"Entra Connect synced {sync['hours']:.1f} h ago")
            if i.get("no_mfa") is not None:
                facts.append(f"{len(i['no_mfa'])} without MFA")
            facts.append(f"{i.get('mailboxes_checked', 0)} mailboxes' rules checked")
            body = "<p class=muted>" + " · ".join(facts) + f". Checked {_since(r['at'])}.</p>"
            body += _findings_list(r["findings"]) or "<p><span class='badge ok'>no problems found</span></p>"
            if r.get("notes"):
                body += "<p class=muted>" + "<br>".join(esc(n) for n in r["notes"]) + "</p>"
    form = f"""<details{'' if st.get('has_secret') else ' open'}><summary class=muted>{'Change the connection' if st.get('has_secret') else 'Connect Microsoft 365 (INSTALL-GUIDE Part S)'}</summary>
<form class=f method=post action=/actions/m365>{hidc}<input type=hidden name=op value=settings>
<label class=fl>Directory (tenant) ID<input name=tenant value="{esc(st.get('tenant', ''))}" autocomplete=off></label>
<label class=fl>Application (client) ID<input name=client_id value="{esc(st.get('client_id', ''))}" autocomplete=off></label>
<label class=fl>Client secret value<input name=secret type=password autocomplete=new-password placeholder="{'saved (leave empty to keep)' if st.get('has_secret') else ''}"></label>
<label class=fl>Secret expires (YYYY-MM-DD)<input name=expiry value="{esc(st.get('expiry', ''))}" placeholder="2028-12-13"></label>
<button class=sec>Save</button></form></details>"""
    chk = (f"<form method=post action=/actions/m365 style='margin-top:8px'>{hidc}<input type=hidden name=op value=check>"
           "<button class=sec>Check now</button></form>") if st.get("has_secret") else ""
    return f"<div class=card><h2>Microsoft 365</h2><p class=muted>Read-only checks every 2 hours: Entra Connect sync, MFA, mail forwarding outside the company, risky sign-ins, admins, licences.</p>{body}{chk}{form}</div>"


def sophos_card(cust):
    import sophos
    st, r = sophos.settings(cust), sophos.results(cust)
    hidc = f"<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=c value='{esc(cust)}'><input type=hidden name=back value=security>"
    body = ""
    if r:
        if not r["ok"]:
            body = f"<div class='notice err'>Last check failed: {esc(r.get('error'))}</div>"
        ms = r.get("machines", {})
        if ms:
            cnt = {}
            for m in ms.values():
                cnt[m["health"]] = cnt.get(m["health"], 0) + 1
            body += ("<p>" + " ".join(f"<span class='badge {'ok' if k == 'good' else 'bad' if k == 'bad' else 'warn'}'>{v} {esc(k)}</span>"
                                      for k, v in sorted(cnt.items())) + f" <span class=muted>{len(ms)} devices, checked {_since(r.get('at'))}</span></p>")
            bad = sorted(n for n, m in ms.items() if m["health"] != "good" or m.get("tamper") is False)
            if bad:
                body += "<p>Needs a look: " + ", ".join(
                    esc(n) + (" (tamper protection off)" if ms[n].get("tamper") is False else f" ({esc(ms[n]['health'])})") for n in bad) + "</p>"
        al = [a for a in r.get("alerts", []) if a["severity"] in ("high", "medium")]
        if al:
            body += "<h3>Open alerts</h3>" + "".join(
                f"<div class=alert><span class='badge {'bad' if a['severity'] == 'high' else 'warn'}'>{esc(a['severity'])}</span>"
                f"<div class=what><b>{esc(a['machine'] or '-')}</b>: {esc(a['description'][:200])}<div class=muted>{esc(uk_text(a.get('raised')) or a.get('raised', ''))}</div></div></div>"
                for a in al[:10])
    form = f"""<details{'' if st.get('has_secret') else ' open'}><summary class=muted>{'Change the connection' if st.get('has_secret') else 'Connect Sophos Central (INSTALL-GUIDE Part S)'}</summary>
<form class=f method=post action=/actions/sophos>{hidc}<input type=hidden name=op value=settings>
<label class=fl>Client ID<input name=client_id value="{esc(st.get('client_id', ''))}" autocomplete=off></label>
<label class=fl>Client secret<input name=secret type=password autocomplete=new-password placeholder="{'saved (leave empty to keep)' if st.get('has_secret') else ''}"></label>
<button class=sec>Save</button></form></details>"""
    chk = (f"<form method=post action=/actions/sophos style='margin-top:8px'>{hidc}<input type=hidden name=op value=check>"
           "<button class=sec>Check now</button></form>") if st.get("has_secret") else ""
    return f"<div class=card><h2>Sophos Central</h2><p class=muted>Every 15 minutes: each device's Sophos health, tamper protection and open alerts.</p>{body}{chk}{form}</div>"


def devices_card(cust):
    import newdevices
    st = newdevices.devices(cust)
    devs = st.get("devices", {})
    hidc = f"<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=c value='{esc(cust)}'><input type=hidden name=back value=security>"
    if not devs:
        return ("<div class=card><h2>Devices on the network</h2><p class=muted>No router ARP data yet. Run install-arp.sh on the "
                "Prometheus container (INSTALL-GUIDE Part S); the first scan learns everything as known, then new devices are emailed.</p></div>")
    import time as _t
    recent = {m: d for m, d in devs.items() if _t.time() - d.get("last", 0) < 7 * 86400}
    unknown = sorted(((m, d) for m, d in recent.items() if not d.get("known")), key=lambda x: -x[1].get("first", 0))

    def drow(m, d, buttons):
        kind = " <span class=badge title='Phones and tablets use a made-up Wi-Fi address'>phone/tablet?</span>" if newdevices.randomised(m) else ""
        return (f"<tr><td>{esc(d.get('name') or '-')}{kind}</td><td>{esc(d.get('ip', ''))}</td><td><code>{esc(m)}</code></td>"
                f"<td>{esc(d.get('site', ''))}</td><td>{_since(d.get('first'))}</td><td>{_since(d.get('last'))}</td><td>{buttons}</td></tr>")

    def btn(m, op, label, cls="sec", name_box=False):
        nb = "<input name=name placeholder='Name (e.g. Printer)' style='width:9em'> " if name_box else ""
        return (f"<form method=post action=/actions/device style='display:inline'>{hidc}<input type=hidden name=mac value='{esc(m)}'>"
                f"<input type=hidden name=op value={op}>{nb}<button class={cls}>{label}</button></form>")
    head = "<tr><th>Name</th><th>IP</th><th>MAC</th><th>Office</th><th>First seen</th><th>Last seen</th><th></th></tr>"
    unk = ""
    if unknown:
        unk = ("<h3>New devices</h3><table class=t>" + head + "".join(
            drow(m, d, btn(m, "known", "Known", name_box=True) + " " + btn(m, "forget", "Forget")) for m, d in unknown) + "</table>"
            + f"<form method=post action=/actions/device style='margin-top:6px'>{hidc}<input type=hidden name=op value=allknown><input type=hidden name=mac value=''>"
              "<button class=sec>Mark all as known</button></form>")
    known = sorted(((m, d) for m, d in recent.items() if d.get("known")), key=lambda x: (x[1].get("site", ""), x[1].get("ip", "")))
    allt = ("<details><summary class=muted>All devices seen this week (" + str(len(known)) + " known)</summary><table class=t>" + head
            + "".join(drow(m, d, btn(m, "unknown", "Unknown") + " " + btn(m, "forget", "Forget")) for m, d in known) + "</table></details>")
    learning = "" if st.get("learned") else "<p class=muted>Learning: the first scan marks everything as known.</p>"
    return (f"<div class=card><h2>Devices on the network</h2><p class=muted>From the routers' ARP tables every 15 minutes. "
            f"{len(recent)} devices this week, {len(unknown)} new. Windows machines with the agent are named automatically.</p>"
            f"{learning}{unk}{allt}</div>")


def _since(t):
    if not t:
        return "never"
    d = __import__("time").time() - t
    return (f"{int(d // 60)} min ago" if d < 3600 else f"{int(d // 3600)} h ago" if d < 172800 else f"{int(d // 86400)} days ago")


def _update_pill():
    try:
        import github_update as G
        n = G.newer_available(HUB_VERSION)
    except Exception:
        n = ""
    return f"<a class='badge warn' style='margin-left:6px' href='/settings?tab=hub' title='v{esc(n)} is on GitHub'>update available</a>" if n else ""


def _cert_fp():
    """SHA-256 of the hub's https certificate, as the phone app shows it (AA:BB:...)."""
    try:
        import hashlib
        import ssl
        with open(TLS_CERT) as f:
            der = ssl.PEM_cert_to_DER_cert(f.read())
        return ":".join(f"{b:02X}" for b in hashlib.sha256(der).digest())
    except Exception:
        return "unknown"


def hub_upkeep(q=None):
    import hub_backup
    import hub_upgrade
    hidc = f"<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=back value=hub>"
    # backups
    b = hub_backup.status()
    lo = b.get("last_ok", {})
    last = b.get("last", {})
    bline = (f"<p>Last backup <b>{_since(lo.get('at'))}</b> ({lo.get('size', 0) / 1e6:.1f} MB): <code>{esc(lo.get('file', ''))}</code>"
             + (f"<br>Copy: <code>{esc(lo.get('copy'))}</code>" if lo.get("copy") else
                "<br><span class=muted>Only on the hub itself. Set BACKUP_COPY_DIR to also copy it to a NAS share (INSTALL-GUIDE Part R).</span>")
             + "</p>") if lo else "<p class=muted>No backup yet. One runs every night at 02:30.</p>"
    if last and not last.get("ok"):
        bline += f"<div class='notice err'>Last backup problem: {esc(last.get('error', 'failed'))}</div>"
    pve = b.get("proxmox", [])
    prows = ("".join(f"<li><span class='badge {'ok' if c['ok'] else 'bad'}'>{'ok' if c['ok'] else 'problem'}</span> "
                     f"{esc(c['name'])}: <span class=muted>{esc(c['detail'])}</span></li>" for c in pve)
             if pve else "<li class=muted>Not set up: add the Proxmox servers in /etc/alert-assistant/proxmox-backups.json "
                         "(INSTALL-GUIDE Part R) and the hub checks every night that Proxmox backed up the hub and the "
                         "customer containers.</li>")
    backup = f"""<div class=card><h2>Backups</h2>
<p class=muted>Every night the hub saves its own settings, secrets and history (not the metric data). 14 nights are kept.</p>{bline}
<h3>Proxmox backups</h3><ul>{prows}</ul>
<form method=post action=/actions/hub-backup>{hidc}<button class=sec>Back up now</button></form></div>"""
    # upgrade
    u = hub_upgrade.status()
    ust = ""
    if u:
        state = u.get("state", "")
        badge = {"done": "ok", "failed": "bad"}.get(state, "warn")
        ust = (f"<p><span class='badge {badge}'>{esc(state)}</span> {esc(u.get('result') or ('Version ' + u.get('version', '')))} "
               f"<span class=muted>{_since(u.get('finished') or u.get('at'))}, by {esc(u.get('user', ''))}</span></p>")
        try:
            with open(hub_upgrade.LOG) as f:
                tail = f.read()[-4000:]
            if tail:
                ust += f"<details><summary class=muted>Upgrade log</summary><pre style='white-space:pre-wrap;font-size:12px'>{esc(tail)}</pre></details>"
        except OSError:
            pass
    upgrade = f"""<div class=card><h2>Install a bundle by hand</h2>{ust}
<details{' open' if u and u.get('state') not in ('done', None) else ''}><summary class=muted>Only needed without the GitHub token: upload a downloaded <code>hub-X.Y.Z.tar.gz</code></summary>
<p>You're on <b>v{HUB_VERSION}</b>. Pick the file and press Upgrade: the hub checks it, backs up its settings, installs it and
restarts (the page comes back in about 20 seconds).</p>
<form method=post action=/actions/hub-upgrade enctype=multipart/form-data onsubmit="return confirm({_js('Upgrade the hub with this file? It restarts itself.')})">
{hidc}<input type=file name=bundle accept=".tar.gz,.tgz,application/gzip" required> <button>Upgrade</button></form></details>
<p class=muted>Agents: Customer &gt; Agents &gt; Agent on the file share puts the new agent on the share and updates every machine.</p></div>"""
    import notify_settings
    pushc = notify_settings.card(CSRF, esc)
    try:   # hub 2.54.0
        import zammad
        pushc += zammad.card(CSRF, esc, customers(), cust_label)
    except Exception:
        logging.exception("Zammad card failed")
        pushc += "<div class=card id=zammad><h2>Zammad help desk</h2><div class='notice err'>This card failed to load: see journalctl -u monitoring-hub.</div></div>"
    # https
    if TLS_ON:
        tl = (f"<p><span class='badge ok'>on</span> Secure address: <code>https://&lt;hub&gt;:{TLS_PORT}</code>"
              + (" (plain http on :8080 now redirects there)." if REDIRECT else ". Plain http on :8080 still works; set HUB_HTTP_REDIRECT=1 to send everyone to https.")
              + "</p><p class=muted>The certificate is the hub's own. To stop the browser warning, install it once on your PC: "
              "<a href=/hub.crt>download hub.crt</a>, open it > Install Certificate > Local Machine > "
              "Trusted Root Certification Authorities. Then set HUB_URL to the https address so email links use it.</p>"
              + f"<p class=muted>Certificate fingerprint (the TITT phone app shows this when you first connect): <code style='word-break:break-all'>{esc(_cert_fp())}</code></p>")
    else:
        tl = "<p><span class='badge warn'>off</span> Run the upgrade (it makes a certificate) and restart the hub.</p>"
    tls = f"<div class=card><h2>Secure connection (HTTPS)</h2>{tl}</div>"
    import webauth
    codes, webauth.FRESH_CODES[:] = list(webauth.FRESH_CODES), []
    import phone_vpn
    return (pushc + github_card(hidc) + backup + webauth.settings_card(CSRF, USER, codes) + tls
            + phone_vpn.card(CSRF, esc, (q or {}).get("phone", "")) + upgrade)


def github_card(hidc):
    import github_update as G
    c = G.conf()
    repo = c.get("repo", G.DEFAULT_REPO)
    if not G.configured():
        return f"""<div class=card><h2>Updates from GitHub</h2>
<p>New versions are published as releases in <b>{esc(repo)}</b>. Give the hub a read-only token and it checks for updates itself,
and installs one with a single click.</p>
<ol class=muted><li>On GitHub: your picture > Settings > Developer settings > Personal access tokens > <b>Fine-grained tokens</b> > Generate new token.</li>
<li>Repository access: <b>Only select repositories</b> > {esc(repo)}. Permissions: <b>Contents: Read-only</b>. Expiry: up to a year.</li>
<li>Paste it below. It's saved on the hub only (never shown again, logged or emailed).</li></ol>
<form method=post action=/actions/github-settings style='display:flex;gap:8px;flex-wrap:wrap'>{hidc}<input name=repo class=fxi value='{esc(repo)}' aria-label='Repository' style='flex:1 1 220px;max-width:300px'>
<input name=token type=password class=fxi placeholder='github_pat_...' aria-label='Token' autocomplete=off required style='flex:2 1 260px'> <button>Save</button></form></div>"""
    info, err = {}, ""
    try:
        info = G.check()
    except G.UpdateError as e:
        err, info = str(e), G.cached()
    newer = G.newer_available(HUB_VERSION)
    if newer:
        line = (f"<p><span class='badge warn'>update available</span> <b>v{esc(newer)}</b> is out (you're on v{HUB_VERSION}).</p>"
                + (f"<details><summary class=muted>What's new</summary><pre style='white-space:pre-wrap;font-size:12px'>{esc(info.get('notes', ''))}</pre></details>" if info.get("notes") else "")
                + f"""<form method=post action=/actions/github-update onsubmit="return confirm({_js(f'Update the hub to v{newer}? It backs up its settings, installs and restarts (about 20 seconds).')})">{hidc}<button>Update now</button></form>""")
    elif info.get("version"):
        line = (f"<p><span class='badge ok'>up to date</span> Latest release is v{esc(info.get('version'))}.</p>" if not err else
                f"<p><span class=badge>not sure</span> GitHub couldn't be reached just now; the last answer said v{esc(info.get('version'))} was the latest.</p>")
    else:
        line = ""
    if err:
        line += f"<div class='notice err'>{esc(err)}</div>"
    agent = info.get("agent_asset")
    aline = (f"<p class=muted>Agent: <a href=/github/agent.zip>download {esc(agent['name'])}</a>, unzip it into the customer's agent share "
             f"(keep the folders), then Customer > Agents > Update agents on all.</p>") if agent else ""
    return f"""<div class=card><h2>Updates from GitHub</h2>
<p class=muted>Checks <b>{esc(repo)}</b> for new releases (at most hourly, when this page opens). Last check {_since(info.get('checked'))}.</p>{line}{aline}
<form method=post action=/actions/github-check style='display:inline'>{hidc}<button class=sec>Check now</button></form>
<details style='margin-top:8px'><summary class=muted>Change repository or token</summary>
<form method=post action=/actions/github-settings>{hidc}<input name=repo class=fxi value='{esc(repo)}' style='max-width:240px'>
<input name=token type=password class=fxi placeholder='new token (leave empty to keep)' autocomplete=off> <button class=sec>Save</button></form></details></div>"""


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


DURATIONS = [("4", "4 hours"), ("24", "1 day"), ("168", "7 days"), ("720", "30 days"), ("87600", "Permanently")]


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



def chart(series, start, end):
    if not series:
        return "<p class=muted>No CPU data for this period.</p>"
    W, H = 900, 160
    t0, t1 = series[0][0], series[-1][0]
    x = lambda t: (t - t0) / max(t1 - t0, 1) * W
    y = lambda v: H - max(0, min(v, 100)) / 100 * H
    pts = " ".join(f"{x(t):.1f},{y(v):.1f}" for t, v in series)
    area = f"0,{H} {pts} {x(t1):.1f},{H}"
    return f"""<svg class=chart viewBox="0 0 {W} {H + 20}">
<rect class=bg x="0" y="0" width="{W}" height="{H}" rx="6"/>
<rect class=win x="{x(start):.1f}" y="0" width="{max(x(end) - x(start), 1):.1f}" height="{H}"/>
<line class=lim x1="0" y1="{y(90)}" x2="{W}" y2="{y(90)}"/>
<polygon class=area points="{area}"/><polyline class=line points="{pts}"/>
<text x="4" y="{H + 15}">{datetime.fromtimestamp(t0, UK):%d %b %H:%M}</text>
<text x="{W - 4}" y="{H + 15}" text-anchor="end">{datetime.fromtimestamp(t1, UK):%d %b %H:%M}</text>
<text x="6" y="14">100%</text></svg>
<p class=muted>Line: CPU %. Shaded: the window you picked. Dashed: 90%.</p>"""


def bars(d, cores):
    if not d:
        return "<p class=muted>-</p>"
    cores = cores or 1
    rows = "".join(
        f"<tr><td>{esc(k)}</td><td>{v:.2f} cores</td><td>{v / cores * 100:.0f}% of machine</td>"
        f"<td style='width:35%'><div class=bar><span style='width:{min(v / cores * 100, 100):.0f}%'></span></div></td></tr>"
        for k, v in d.items())
    return f"<table>{rows}</table>"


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


def table(dd, cols):
    if not dd:
        return "<p class=muted>Nothing notable.</p>"
    head = "<tr><th></th>" + "".join(f"<th>{esc(c.replace('_', ' '))}</th>" for c in cols) + "</tr>"
    rows = "".join("<tr><td>" + esc(k) + "</td>" + "".join(f"<td>{esc(v.get(c, ''))}</td>" for c in cols) + "</tr>"
                   for k, v in dd.items())
    return f"<table>{head}{rows}</table>"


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


CSRF = __import__("secrets").token_urlsafe(16)


# Live check in the background (hub 2.56.0): a 60-second watch plus the AI review takes longer than a reverse
# proxy waits (Nginx Proxy Manager gives up after 60 s with a 504), so the page returns at once with "Checking..."
# and polls /live-result until the job is done. Results are kept 30 minutes, so a refresh doesn't run it again.
LIVE_JOBS = {}
LIVE_LOCK = threading.Lock()
LIVE_KEEP = 1800


def _live_job(job, q):
    try:
        html = _live_html(q)
    except Exception as e:
        logging.exception("live check")
        html = f"<div class='notice err'>Live check failed: {esc(e)}</div>"
    with LIVE_LOCK:
        if job in LIVE_JOBS:
            LIVE_JOBS[job].update(done=True, html=html)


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
                  else "<span class=badge>off</span> Pick a night and tick <b>Enabled</b> to switch it on.")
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


def A_CONF():
    import actions
    return actions.CONF_FILE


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


# ------------------------------------------------------------ 2.0 layout
_MCACHE = [0, []]


def machines_cached():
    import time
    if time.time() - _MCACHE[0] > 60:
        try:
            _MCACHE[1] = machines()
            _MCACHE[0] = time.time()
        except Exception:
            logging.exception("machine list failed")
    return _MCACHE[1]


def notice(msg):
    if not msg:
        return ""
    bad = any(w in msg.lower() for w in ("fail", "block", "error", "denied", "expired", "can't", "cannot", "not ", "type the", "refus", "couldn't", "could not", "timed out"))
    return f"<div class='notice{' err' if bad else ''}' style='white-space:pre-line'>{esc(msg)}</div>"


def subtabs(base, tabs, active):
    return ("<div class=stabs>" + "".join(
        f"<a href='{base}&tab={k}' class='{'on' if k == active else ''}'>{esc(t)}</a>" for k, t in tabs) + "</div>")


def _js(text):
    return esc(json.dumps(text))


def demote(html):
    return html.replace("<h1>", "<h2>").replace("</h1>", "</h2>")


ROLE_NAME = {"hyperv-host": "Hyper-V host", "workstation": "PC / laptop", "server": "Server"}


def resolve_machine(text):
    """Header search: name (any case, with or without :port) -> list of (customer, instance)."""
    t = text.strip().lower()
    ms = machines_cached()
    if "|" in t:
        return [m for m in ms if f"{m[0]}|{m[1]}".lower() == t]
    exact = [m for m in ms if m[1].split(":")[0].lower() == t or m[1].lower() == t]
    return exact or [m for m in ms if t in m[1].lower()]


def machine_list(tab, find=""):
    from urllib.parse import quote
    ms = resolve_machine(find) if find else machines_cached()
    up = _by_machine('up{job="windows"}')
    try:
        _up = prom('up{job="windows"}')
        roles = {(l.get("customer"), l.get("instance")): l.get("role", "") for l, _ in _up}
        sites = {(l.get("customer"), l.get("instance")): l.get("site", "") for l, _ in _up}
    except Exception:
        roles, sites = {}, {}
    sev = MachineMap()
    for l, _, _ in _active_alerts():
        k = (l.get("customer"), l.get("instance", "").split(":")[0])
        sev[k] = "bad" if l.get("severity") == "critical" or sev.get(k) == "bad" else "warn"
    h = ["<h1>Machines</h1>",
         f"<p class=sub>{'No machine matches ' + esc(repr(find)) + '. ' if find and not ms else ''}"
         "Pick a machine to check it, fix it, manage its users or see what's been done to it.</p>"]
    for cust in sorted({c for c, _ in ms}):
        h.append(f"<div class=card><h2>{esc(cust)}</h2><div class=mlist>")
        order = lambda m: ({"hyperv-host": 0, "workstation": 2}.get(roles.get(m, ""), 1), m[1])
        for c, i in sorted((m for m in ms if m[0] == cust), key=order):
            down = up.get((c, i)) != 1
            off_ok = down and expected_off.is_set(c, i)
            s = "" if off_ok else "bad" if down else sev.get((c, i.split(":")[0]), "ok")
            word = "switched off" if off_ok else "offline" if down else {"bad": "critical", "warn": "alert", "ok": "healthy"}[s]
            h.append(f"<a class=mrow href='/machine?m={quote(c + '|' + i)}&tab={esc(tab)}'><b>{esc(i.split(':')[0])}</b>"
                     f"<span class=muted>{esc(ROLE_NAME.get(roles.get((c, i), ''), ''))}{' · ' + esc(sites[(c, i)].title()) if sites.get((c, i)) else ''}</span>"
                     f"<span class='badge {s}'>{word}</span></a>")
        h.append("</div></div>")
    return "".join(h)


def _rustdesk_id(cust, inst):
    try:
        rd = [l.get("id", "") for l, _ in prom(
            f'last_over_time(monitoring_remote_access_info{{customer="{cust.replace(chr(34), "")}",'
            f'instance="{inst.replace(chr(34), "")}",tool="rustdesk"}}[90d])')]
    except Exception:
        rd = []
    return next((i for i in rd if re.fullmatch(r"\d{6,12}", i)), None)


MACHINE_TABS = [("health", "Health"), ("fix", "Fix it"), ("access", "Users & access"), ("activity", "Activity")]


def machine_page(q, msg=""):
    import actions as A
    from urllib.parse import quote
    tab = q.get("tab", "health")
    if tab not in dict(MACHINE_TABS):
        tab = "health"
    sel = q.get("m", "")
    if "|" not in sel:
        found = resolve_machine(q["find"]) if q.get("find") else []
        if len(found) != 1:
            return notice(msg) + machine_list(tab, q.get("find", ""))
        sel = f"{found[0][0]}|{found[0][1]}"
    cust, inst = sel.split("|", 1)
    name = inst.split(":")[0]
    role = A.role(cust, inst)
    if role is None:
        return f"<div class='notice err'>{esc(inst)} isn't reporting to the hub.</div>" + machine_list(tab)
    up = _by_machine(f'up{{customer="{cust}",instance="{inst}",job="windows"}}')
    down = up.get((cust, inst)) != 1
    mine = [(l, a, s) for l, a, s in _active_alerts() if same_machine(l, cust, inst)]
    hid = f"<input type=hidden name=m value='{esc(sel)}'><input type=hidden name=csrf value='{CSRF}'>"
    qs = quote(sel)
    rd = _rustdesk_id(cust, inst)
    st = (expected_off.badge(cust, inst) if down else
          f"<span class='badge {'bad' if any(l.get('severity') == 'critical' for l, _, _ in mine) else 'warn'}'>"
          f"{len(mine)} alert{'s' if len(mine) != 1 else ''}</span>" if mine else "<span class='badge ok'>healthy</span>")
    btns = []
    if down:
        btns.append(f"<form method=post action=/actions/fix>{hid}<input type=hidden name=fix value=wake>"
                    f"<input type=hidden name=back value={tab}><button>Wake up</button></form>")
    else:
        if rd:
            btns.append(f"<a class=btn href='rustdesk://{rd}' title='Opens RustDesk on this computer (ID {rd})'>Remote control</a>")
        btns.append(f"<a class='btn sec' href='/machine?m={qs}&tab=health&live=1&ai=1'>Live check</a>")
        btns.append(f"<a class='btn sec' href='/machine?m={qs}&tab=fix#restart'>Restart</a>")
    h = [f"<div class=mhead><div><h1>{esc(name)}</h1><div class=tags style='margin-top:4px'>{st}"
         f"<span class=badge>{esc(ROLE_NAME.get(role, role))}</span><span class=badge>{esc(cust_label(cust))}</span>"
         + "".join(f"<span class=badge>{esc(l.get('site', '').title())}</span>" for l, _ in _safe_prom(f'up{{customer="{cust}",instance="{inst}",job="windows"}}') if l.get("site"))
         + ("" if rd or down else "<span class=badge title='Appears once the machine runs agent 1.0.0+ with RustDesk installed'>no RustDesk ID yet</span>")
         + _off_tag(cust, inst, down, qs)
         + f"</div></div><div class=btns>{''.join(btns)}</div></div>"]
    try:   # hub 2.54.0: open Zammad tickets for this machine
        import zammad
        h.append(zammad.machine_line(cust, inst, esc))
    except Exception:
        logging.exception("tickets line failed")
    if mine:
        h.append("<div class=card style='padding:6px 18px'>" + "".join(
            f"<div class=alert><span class='badge {'bad' if l.get('severity') == 'critical' else 'warn'}'>{esc(l.get('severity', 'warning'))}</span>"
            f"<div class=what><b>{esc(l.get('alertname'))}</b>{_again(a)}<div class=muted>{esc(a.get('summary') or a.get('description') or '')}</div>"
            f"<div class=links style='margin-top:4px'>{alert_links(l)}</div></div><span class=when title='{esc(_when_tip(a, s))}'>{esc(_ago(since_of(a, s)))}</span></div>"
            for l, a, s in mine) + "</div>")
    try:   # say when a fresh start is hiding older alerts, so an emptier page isn't a mystery
        import freshstart
        F = freshstart.Fresh()
        ft = F.since(cust, inst)
        if ft and ft > time.time() - freshstart.MONTH:
            older = F.apply([(l, a, s) for l, a, s in _active_alerts(fresh=False) if same_machine(l, cust, inst)])[1]
            n = sum(len(v) for v in older.values())
            h.append(f"<p class=muted>Started fresh {datetime.fromtimestamp(ft, UK):%d %b %H:%M}"
                     + (f": {n} alert{'s' if n != 1 else ''} from before {'are' if n != 1 else 'is'} left out ({esc(', '.join(sorted(set().union(*older.values()))))})" if n else "")
                     + f". <a href='/machine?m={qs}&tab=fix#fx-fresh-start-undo'>Undo</a></p>")
    except Exception:
        logging.exception("fresh start note failed")
    h.append(subtabs(f"/machine?m={qs}", MACHINE_TABS, tab))
    h.append(notice(msg))
    try:   # a problem in one tab (e.g. no remote access for this customer) keeps the machine's header and tabs
        if tab == "health":
            h.append(health_tab(q, sel, cust, inst, down))
        elif tab == "fix":
            h.append(fix_tab(q, sel, cust, inst, role, hid))
        elif tab == "access":
            import local_admins
            h.append(demote(local_admins.page(cust, inst, sel, CSRF, "")))
        else:
            h.append(activity(inst))
    except A.ActionError as e:
        h.append(f"<div class='notice err'>{esc(e)}</div>")
    if tab == "fix":    # hub 2.52.0; outside the try so it works without an admin account for fixes
        try:
            vms = expected_off.guests_table(cust, inst, CSRF, "fix")
        except Exception:
            logging.exception("hyper-v guests table failed")
            vms = ""
        h.append(f"<div class=card id=switched-off><h3 style='margin-top:0'>Switched off on purpose</h3>"
                 f"<p class=muted>{esc(expected_off.CARD_TEXT)}</p>{expected_off.form(cust, inst, hid)}{vms}</div>")
    return "".join(h)


def _off_tag(cust, inst, down, qs):
    """Machine page header (hub 2.55.0): the switched-off setting is one click away, before it's ever off."""
    e = expected_off.get(cust, inst)
    link = f"/machine?m={qs}&tab=fix#switched-off"
    if e and e.get("via"):
        return "" if down else f"<a class=badge href='{link}' title='{esc(expected_off.label(e))}'>follows host {esc(e['via'])}</a>"
    if e:
        return "" if down else f"<a class=badge href='{link}' title='{esc(expected_off.label(e))}'>switched off on purpose</a>"
    return f"<a class=badge href='{link}' title='Mark it if it is turned off regularly, so being off doesn&#39;t alert'>off on purpose?</a>"


def _kpi(label, value, sub="", tone_=""):
    return (f"<div class='kpi {tone_}'><div class=l>{label}</div><div class=v>{value}</div>"
            + (f"<div class=muted style='font-size:12.5px;margin-top:2px'>{sub}</div>" if sub else "") + "</div>")


def glance_card(cust, inst, down):
    """Machine > Health, top (hub 2.35.0): the state of the machine at a glance."""
    from urllib.parse import quote
    s = f'customer="{cust}",instance="{inst}"'
    one = lambda q: _first_val(q)
    tiles = []
    if not down:
        busy = f'(100 - avg(rate(windows_cpu_time_seconds_total{{{s},mode="idle"}}[5m])) * 100)'
        cpu, cpu24 = one(busy), one(f"avg_over_time({busy}[24h:10m])")
        tiles.append(_kpi("CPU", "-" if cpu is None else f"{cpu:.0f}%", "" if cpu24 is None else f"24h average {cpu24:.0f}%",
                          "" if cpu is None else tone(cpu, *T_CPU)))
        mem = one(f"100 - 100 * windows_memory_available_bytes{{{s}}} / on (customer, instance) windows_memory_physical_total_bytes{{{s}}}")
        ram = one(f"windows_memory_physical_total_bytes{{{s}}} / 1e9")
        pf = one(PAGEFILE.replace("windows_pagefile_free_bytes", f"windows_pagefile_free_bytes{{{s}}}")
                 .replace("windows_pagefile_limit_bytes", f"windows_pagefile_limit_bytes{{{s}}}"))
        msub = ", ".join(x for x in ("" if ram is None else f"of {ram:.0f} GB",
                                     "" if pf is None else f"page file {pf:.0f}% full") if x)
        mt = "" if mem is None else tone(mem, *T_MEM)
        if pf is not None and tone(pf, *T_PAGE) and not mt:
            mt = tone(pf, *T_PAGE)          # short of memory shows in the page file even when RAM looks fine
        tiles.append(_kpi("Memory used", "-" if mem is None else f"{mem:.0f}%", msub, mt))
    disk = None
    try:
        rows = prom(f"100 * (1 - windows_logical_disk_free_bytes{{{s},{HV}}} / windows_logical_disk_size_bytes{{{s},{HV}}})")
        if rows:
            disk = max(rows, key=lambda r: r[1])
    except Exception:
        pass
    if disk:
        vol = disk[0].get("volume", "")
        free = one(f'windows_logical_disk_free_bytes{{{s},volume="{vol}"}} / 1e9')
        days = one(f'windows_logical_disk_free_bytes{{{s},volume="{vol}"}} / -deriv(windows_logical_disk_free_bytes{{{s},volume="{vol}"}}[7d]) / 86400 > 0')
        sub = f"{esc(vol)} {free:.0f} GB free" if free is not None else esc(vol)
        if days is not None and days < 60:
            sub += f", full in about {days:.0f} days"
        tiles.append(_kpi("Fullest disk", f"{disk[1]:.0f}%", sub, tone(disk[1], *T_DISK)))
    upd = one(f"(time() - windows_system_boot_time_timestamp{{{s}}}) / 86400")
    rb = one(f"monitoring_reboot_pending{{{s}}}") == 1
    if upd is not None and not down:
        tiles.append(_kpi("Up for", f"{upd:.0f} day{'s' if round(upd) != 1 else ''}" if upd >= 1 else f"{upd * 24:.0f} h",
                          "restart needed" if rb else "", "warn" if rb or upd > 30 else ""))
    try:
        titles = [l.get("title", "") for l, _ in prom(REAL_UPDATES.replace("windows_update_pending_info", f"windows_update_pending_info{{{s}}}", 1))]
        titles = list(dict.fromkeys(t for t in titles if not DEFS_RE.search(t)))
        # "up to date" only with evidence: Windows Update must have searched successfully in the last 7 days
        searched = one(f"max(windows_update_last_search_success_timestamp_seconds{{{s}}})")
        age = (time.time() - searched) / 86400 if searched else None
        if down:
            tiles.append(_kpi("Updates waiting", "-", "offline, so not known"))
        elif not titles and (age is None or age > 7):
            tiles.append(_kpi("Updates waiting", "?", "Windows Update hasn't checked " + (
                f"for {age:.0f} days" if age is not None else "yet (or the agent doesn't report it)") + ", so this can't say",
                "warn"))
        else:
            tiles.append(_kpi("Updates waiting", str(len(titles)),
                              esc(short_update(titles[0])) if len(titles) == 1 else
                              (f"up to date (checked {_ago(iso_utc(searched))})" if not titles else ""),
                              "warn" if titles else "ok"))
    except Exception:
        pass
    if not down:
        t = one(f"max(monitoring_cpu_temperature_celsius{{{s}}}) or max(windows_thermalzone_temperature_celsius{{{s}}})")
        if t is not None:
            tiles.append(_kpi("CPU temperature", f"{t:.0f}&deg;C", "worth a look above 80" if t >= 80 else "",
                              "bad" if t >= 90 else "warn" if t >= 80 else ""))
        try:
            import power
            w = _first_val(power.pc_watts(cust, inst))
            if w is not None:
                tiles.append(_kpi("Power", f"{w:.0f} W", "estimate"))
        except Exception:
            pass
    facts = []
    try:
        info = prom(f"windows_os_info{{{s}}}")
        if info:
            facts.append(esc(os_name(info[0][0])) + (f" (build {esc(info[0][0].get('build_number'))})" if info[0][0].get("build_number") else ""))
    except Exception:
        pass
    cores = one(f'count(windows_cpu_time_seconds_total{{{s},mode="idle"}})')
    if cores:
        facts.append(f"{cores:.0f} CPU threads")
    try:
        av = [l.get("version", "") for l, _ in prom(agent_version_q(s))]
        if av:
            facts.append(f"agent v{esc(av[0])}" + ("" if av[0] == AGENT_VERSION else " <span class='badge warn'>update due</span>"))
    except Exception:
        pass
    try:
        import sophos
        sm = sophos.machine(cust, inst)
        if sm:
            facts.append(f"Sophos <span class='badge {({'good': 'ok', 'bad': 'bad'}.get(sm['health'], 'warn'))}'>{esc(sm['health'])}</span>")
    except Exception:
        pass
    off = ("<p class=muted>" + ("Switched off (on purpose)" if expected_off.is_set(cust, inst) else
                                "Offline (<a href='/machine?m=" + quote(cust + "|" + inst) + "&tab=fix#switched-off'>is it switched off on purpose?</a>)")
           + ": showing what the hub last knew.</p>") if down else ""
    return (off + (f"<div class=kpis>{''.join(tiles)}</div>" if tiles else "")
            + (f"<p class=muted style='margin:-6px 0 14px'>{' &middot; '.join(facts)}</p>" if facts else ""))


def _first_val(q):
    try:
        r = prom(q)
        return r[0][1] if r else None
    except Exception:
        return None


def attention_cards(cust, inst):
    """Cards that only appear when there's something to look at, so a healthy machine stays short."""
    import pcdiag
    h, clear = [], []
    try:
        import repeats
        c = repeats.card(cust, inst, "This keeps happening")
        (h.append(c) if c else clear.append("no repeating alerts"))
    except Exception:
        logging.exception("repeats card failed")
    try:
        d = pcdiag.drift_list(cust, CSRF, inst, "health")
        if "Nothing unusual" in d[:80]:
            clear.append("nothing unusual compared with its normal")
        else:
            h.append("<div class=card><h2>Changes from normal</h2>" + d + "</div>")
    except Exception:
        logging.exception("drift card failed")
    for f, ok in ((pcdiag.crash_card, "no crashes in 30 days"), (pcdiag.wear_card, "")):
        try:
            c = f(cust, inst)
            (h.append(c) if c else (clear.append(ok) if ok else None))
        except Exception:
            logging.exception("%s failed", f.__name__)
    return h, clear


def investigate_card(q, sel, cust, inst):
    """Live check, look back and what changed: one card, each tool folded until opened."""
    qs = esc(sel)
    wins = "".join(f'<option {"selected" if q.get("w", "1h") == w else ""}>{w}</option>' for w in WINDOWS)
    now = datetime.now(UK).strftime("%Y-%m-%dT%H:00")
    hours = q.get("hours", "48") if q.get("hours", "48") in ("6", "24", "48", "168") else "48"
    opts = "".join(f"<option value={v} {'selected' if v == hours else ''}>{t}</option>"
                   for v, t in (("6", "6 hours"), ("24", "24 hours"), ("48", "48 hours"), ("168", "7 days")))
    op = lambda k: " open" if k else ""
    return f"""<div class=card id=investigate><h2>Investigate a problem</h2>
<details class=tool{op(q.get("live") == "1")}><summary><b>Live check</b> <span class=muted>what's wrong right now, in plain English</span></summary>
<p class=muted>Busiest processes, disk and memory pressure, services, errors, recent changes, network and logons. Read-only.
For "it's slow" complaints, watch it for 60 seconds while it's being slow.</p>
<form class=f method=get action=/machine><input type=hidden name=m value="{qs}"><input type=hidden name=tab value=health><input type=hidden name=live value=1>
<label class=fl>Question (optional)<input name=q value="{esc(q.get('q', ''))}" placeholder="e.g. why are users saying it's slow?"></label>
<label class=fl>Watch for<select name=s><option value=3 {"" if q.get("s") == "60" else "selected"}>a quick look (about 30 s)</option>
<option value=60 {"selected" if q.get("s") == "60" else ""}>60 seconds: why is it slow? (about 90 s)</option></select></label>
<label class=chk><input type=checkbox name=ai value=1 checked> AI review</label><button>Run live check</button></form></details>
<details class=tool{op(q.get("changes") == "1")}><summary><b>What changed?</b> <span class=muted>before a problem started</span></summary>
<p class=muted>Updates, software, drivers, services, restarts, scheduled tasks, antivirus detections, account changes,
programs run for the first time, and what the hub did. Read-only, about 20 seconds.</p>
<form class=f method=get action=/machine><input type=hidden name=m value="{qs}"><input type=hidden name=tab value=health><input type=hidden name=changes value=1>
<label class=fl>In the<select name=hours>{opts}</select></label>
<label class=fl>before (UK time, empty = now)<input type="datetime-local" name="until" value="{esc(q.get('until', ''))}"></label>
<button class=sec>Show changes</button></form></details>
<details class=tool{op(bool(q.get("t")))}><summary><b>Look back</b> <span class=muted>what used the CPU, memory, disk and network at a past time</span></summary>
<form class=f method=get action=/machine><input type=hidden name=m value="{qs}"><input type=hidden name=tab value=health>
<label class=fl>From (UK time)<input type="datetime-local" name="t" value="{esc(q.get('t', now))}"></label>
<label class=fl>For<select name="w">{wins}</select></label>
<label class=chk><input type="checkbox" name="ai" value="1" {"checked" if q.get("ai", "1") == "1" else ""}> AI analysis</label>
<button class=sec>Look back</button></form></details></div>"""


def health_tab(q, sel, cust, inst, down=False):
    """Hub 2.35.0 layout: at a glance, then anything that needs a look, then the investigate tools (their results
    right under them), then background detail (startup times, power, Sophos)."""
    import pcdiag
    h = [glance_card(cust, inst, down)]
    att, clear = attention_cards(cust, inst)
    h += att
    h.append(investigate_card(q, sel, cust, inst))
    if q.get("live") == "1":
        h.append(live_page(q))
    if q.get("changes") == "1":
        try:
            hours = q.get("hours", "48") if q.get("hours", "48") in ("6", "24", "48", "168") else "48"
            until = q.get("until", "")[:16]
            h.append(pcdiag.render_changes(pcdiag.changes(cust, inst, int(hours), until), hours, until))
        except Exception as e:
            h.append(f"<div class='notice err'>Couldn't read the changes: {esc(e)}</div>")
    if q.get("t"):
        h.append(result_page({**q, "m": sel}))
    import power
    for f in (pcdiag.startup_card, power.machine_card):
        try:
            h.append(f(cust, inst))
        except Exception:
            logging.exception("%s failed", f.__name__)
    try:
        import sophos
        sm = sophos.machine(cust, inst)
    except Exception:
        sm = None
    if sm:
        tone_ = {"good": "ok", "bad": "bad"}.get(sm["health"], "warn")
        al = "".join(f"<li><span class='badge {'bad' if a['severity'] == 'high' else 'warn'}'>{esc(a['severity'])}</span> "
                     f"{esc(a['description'][:200])} <span class=muted>{esc(uk_text(a.get('raised')) or a.get('raised', ''))}</span></li>" for a in sm["alerts"][:8])
        h.append(f"""<div class=card><h2>Sophos</h2><p><span class='badge {tone_}'>{esc(sm['health'])}</span>
Threats: {esc(sm['threats'] or '-')} &middot; Services: {esc(sm['services'] or '-')} &middot; Tamper protection:
{'<b>on</b>' if sm.get('tamper') else "<span class='badge warn'>off</span>"} &middot; Last seen {esc(uk_text(sm.get('last_seen')) or (sm.get('last_seen') or '')[:16].replace('T', ' '))}</p>
{('<p>Stopped: ' + esc(', '.join(sm['stopped'])) + '</p>') if sm['stopped'] else ''}{('<ul>' + al + '</ul>') if al else ''}
<p class=muted>From Sophos Central, {_since(sm.get('at'))}.</p></div>""")
    if clear:
        h.append(f"<p class=muted style='margin-top:4px'>All clear: {esc(', '.join(clear))}.</p>")
    return "".join(h)


def _first(text):
    s = str(text).split(". ")[0].strip()
    return s if s.endswith(".") else s + "."


def fix_row(hid, fix, button, extra="", confirm=None, title=None, desc=None, back="fix"):
    import fixes
    t = title or fixes.FIXES[fix][0].split(" {")[0].split(" '{")[0]
    d = desc or _first(fixes.FIXES[fix][1])
    oc = f' onsubmit="return confirm({_js(confirm)})"' if confirm else ""
    return (f"<form class=fx id=fx-{fix} method=post action=/actions/fix{oc}>{hid}<input type=hidden name=back value={back}>"
            f"<input type=hidden name=fix value={fix}><div class=fxt><b>{esc(t)}</b><div class=muted>{esc(d)}</div></div>"
            f"{extra}<button class=sec>{esc(button)}</button></form>")


def wg_rows(cust, inst, hid):
    import wgvpn
    from urllib.parse import quote
    rec = wgvpn.laptops(cust).get(inst)
    link = f"<a href='/customer?c={quote(cust)}&tab=remote#wgvpn'>Customer &gt; Remote access &gt; Laptop VPN</a>"
    if not wgvpn.ready(cust):
        return f"<p class=muted>First save the main router's WireGuard key under {link}.</p>"
    if rec:
        status = (f"<p>Set up: VPN address <b>{esc(rec['ip'])}</b> &nbsp;"
                  + ("<span class='badge ok'>on the main router</span>" if rec.get("router") else
                     f"<span class='badge warn'>not on the main router yet</span> <span class=muted>(details under {link})</span>") + "</p>")
    else:
        status = "<p class=muted>Not set up on this laptop yet.</p>"
    return (status + fix_row(hid, "wg-setup", "Set up again" if rec else "Set up", title="Set up the always-on VPN")
            + (fix_row(hid, "wg-remove", "Remove", confirm="Remove the VPN from this laptop? It won't be able to reach the office from outside until it's set up again.") if rec else ""))


def rustdesk_rows(cust, inst, hid):
    """Everything RustDesk on one card: status, then one button that installs and configures it."""
    from urllib.parse import quote
    import rustdesk
    st = rustdesk.settings(cust)
    rid = _rustdesk_id(cust, inst)
    link = f"<a href='/customer?c={quote(cust)}&tab=remote#rustdesk'>Customer &gt; Remote access &gt; RustDesk</a>"
    if rid:
        status = f"<p>Installed, ID <b>{esc(rid)}</b> &nbsp;<a class=badge href='rustdesk://{esc(rid)}'>Remote control</a></p>"
    else:
        status = "<p class=muted>RustDesk isn't installed on this machine (or hasn't reported its ID yet).</p>"
    ready = st["config"] and st["password"]
    desc = ("Installs RustDesk if it's missing, points it at your RustDesk server and sets the permanent password." if ready else
            f"Installs RustDesk if it's missing. To also point it at your server and set the permanent password, save them first under {link}.")
    btn = "Set up again" if rid else "Install and set up"
    return status + (f"<form class=fx method=post action=/actions/fix>{hid}<input type=hidden name=back value=fix>"
                     f"<input type=hidden name=fix value=rustdesk-setup><div class=fxt><b>{'Apply server and password' if rid else 'Install RustDesk'}</b>"
                     f"<div class=muted>{desc}</div></div><button class=sec>{btn}</button></form>")


def fix_tab(q, sel, cust, inst, role, hid):
    import actions as A
    from urllib.parse import quote
    name = inst.split(":")[0]
    ws, host = role == "workstation", role == "hyperv-host"
    try:
        vols = sorted({l["volume"] for l, _ in prom(f'windows_logical_disk_size_bytes{{customer="{cust}",instance="{inst}",{HV}}}')})
    except Exception:
        vols = []
    vsel = "<select name=volume class=fxi>" + "".join(f"<option>{esc(v)}</option>" for v in vols or ["C:"]) + "</select>"
    card = lambda title, rows: f"<div class=card><h3 style='margin-top:0'>{title}</h3>{''.join(r for r in rows if r)}</div>"

    # Windows Update and restarts
    wu = [f"""<form class=f method=post action=/actions/update>{hid}
<label class=fl>Windows Update<select name=mode><option value=Scan>Scan only (list what's missing)</option><option value=Install>Download and install</option></select></label>
<label class=fl>Which updates<select name=scope><option value=Security>Security &amp; critical</option><option value=All>All (no drivers)</option></select></label>
<label class=fl>Afterwards<select name=reboot><option value=Never>Don't restart</option><option value=IfRequired>Restart if required</option></select></label>
<button>Start</button></form><p class=muted>Progress shows under Activity, and you get an email when it finishes.</p>""",
          fix_row(hid, "refresh-updates", "Refresh"),
          fix_row(hid, "repair-windows-update", "Repair")]
    if host:
        if q.get("vms"):
            try:
                vms = A.host_vms(cust, inst)
                wu.append("<table><tr><th>VM</th><th>state</th><th>on host shutdown</th><th>on host start</th></tr>" + "".join(
                    f"<tr><td>{esc(v.get('Name'))}</td><td>{esc(v.get('State'))}</td><td>{esc(v.get('StopAction'))}</td><td>{esc(v.get('StartAction'))}</td></tr>"
                    for v in vms) + "</table>")
            except Exception as e:
                wu.append(f"<p class=err>Couldn't list VMs: {esc(e)}</p>")
        else:
            wu.append(f"<p><a href='/machine?m={quote(sel)}&tab=fix&vms=1#restart'>Show this host's VMs and what happens to them on restart</a> "
                      "<span class=muted>(check before restarting)</span></p>")
        wu.append(fix_row(hid, "start-vm", "Start VM", "<input name=vm class=fxi placeholder='VM name'>", title="Start a VM"))
    blockers = A.restart_blockers(cust, inst)
    if blockers:
        wu.append("<div class='notice err'><b>Restart currently blocked:</b> " + esc("; ".join(blockers)) + "</div>")
    wu.append(f"""<form id=restart class=f method=post action=/actions/restart style="margin-top:12px">{hid}
<label class=fl>Restart<select name=when><option value=now>Now (2-minute warning)</option>
{''.join(f'<option>{t}</option>' for t in ('19:00', '20:00', '21:00', '22:00', '23:00', '00:00', '01:00', '02:00', '03:00', '06:00'))}</select></label>
<label class=fl>Type {esc(name)} to confirm<input name=confirm autocomplete=off autocapitalize=characters></label>
<button class=danger>Restart</button></form>
<form method=post action=/actions/cancel style="margin-top:10px">{hid}<button class=sec>Cancel any pending restart</button></form>""")

    disk = [fix_row(hid, "disk-health", "Check"),
            fix_row(hid, "disk-cleanup", "Clean up", vsel, title="Free up disk space",
                    desc="Removes temp files, old update files and logs. Never touches user folders or the recycle bin."),
            fix_row(hid, "repair-disk", "Repair", vsel, confirm=f"Schedule chkdsk on {name} at the 03:00 restart?", title="Repair disk errors")]
    f = machine_facts(cust, inst)
    hidden = []
    import freshstart
    fresh_t = freshstart.Fresh().since(cust, inst)
    domain = A.has_domain(cust)
    import agent_update as _AU
    share = _AU.has_share(cust)
    svc = [fix_row(hid, "restart-service", "Restart", "<input name=service class=fxi placeholder='e.g. Spooler'>", title="Restart a service"),
           fix_row(hid, "clear-print-queue", "Clear"),
           fix_row(hid, "fresh-start", "Start fresh" if not fresh_t else "Start fresh again",
                   desc="After fixing it: alerts already showing are treated as dealt with (for 30 days), and Live check and Health show "
                        "what happens from now. Anything that happens again shows, marked as a repeat. Nothing is deleted."
                        + (f" Started fresh {datetime.fromtimestamp(fresh_t, UK):%d %b %H:%M}." if fresh_t else "")),
           fix_row(hid, "fresh-start-undo", "Undo") if fresh_t else "",
           fix_row(hid, "clear-event-logs", "Clear", "<select name=logs class=fxi><option value=main>Main logs</option>"
                   "<option value=all>All except Security</option>" + ("" if f.get("dc") else "<option value=security>All including Security</option>")
                   + "</select>", confirm=f"Clear the event logs on {name}? A copy of each is kept on the machine for 14 days.",
                   desc="Empties Event Viewer so new problems stand out. Each log is backed up on the machine first (14 days). "
                        "The hub's crash and blue screen counts for it start again from zero."),
           fix_row(hid, "repair-system-files", "Repair"),
           f"<p class=muted>To stop a busy process, run a <a href='/machine?m={quote(sel)}&tab=health&live=1'>Live check</a> and press Stop next to it.</p>"]

    def when(ok, row):
        """Show a fix only where it applies; the rest go under 'Other fixes' so nothing is out of reach."""
        if ok:
            return row
        hidden.append(row)
        return ""
    net = [fix_row(hid, "network-check", "Check", "<input name=nic class=fxi placeholder='Card name (optional)'>"),
           fix_row(hid, "resync-time", "Resync"), fix_row(hid, "dns-refresh", "Refresh"), fix_row(hid, "gpupdate", "Refresh"),
           when(ws and f.get("wol") != 1, fix_row(hid, "setup-wol", "Set up")),
           when(False, fix_row(hid, "enable-app-service", "Turn on", "<input name=process class=fxi placeholder='e.g. Foo.exe'>",
                               title="Turn an app's service back on", desc="Undoes 'Switch off the ... service': puts it back to how it was and starts it.")),
           when(f.get("dc"), fix_row(hid, "force-ad-sync", "Sync", desc="Runs repadmin /syncall on this domain controller and shows the result.")) if f.get("dc") else "",
           when(False, fix_row(hid, "dns-use-dcs", "Set", confirm=f"Set {name} to use only the domain controllers for DNS?")) if f.get("laptop") != 1 and domain else "",
           when(False, fix_row(hid, "dns-automatic", "Reset", confirm=f"Let {name} take its DNS servers from DHCP again?"))]
    sec = [when(f.get("defender") == 1, fix_row(hid, "av-signatures", "Update")),
           (when(ws and f.get("laptop") == 1 and f.get("bitlocker") != 1,
                 fix_row(hid, "enable-bitlocker", "Turn on", confirm=f"Turn on BitLocker on {name}? The recovery key is saved to AD/Entra first."))
            if domain else
            "<p class=muted>BitLocker: the hub only turns it on where it can save the recovery key to Active Directory or Entra ID, so on "
            "PCs not on a domain turn it on at the PC (Settings &gt; Privacy &amp; security &gt; Device encryption) and keep the key "
            "in your Microsoft account or password manager.</p>" if ws and f.get("laptop") == 1 and f.get("bitlocker") != 1 else ""),
           when(f.get("smb1_client") == 1 or f.get("browser") == 1,
                fix_row(hid, "disable-smb1-client", "Switch off", confirm=f"Switch off the SMBv1 client on {name}? Old devices that only speak SMBv1 stop working from it.")
                if f.get("smb1_client") == 1 else
                fix_row(hid, "disable-smb1-client", "Switch off", title="Switch off Computer Browser",
                        desc="The SMBv1 client is already off, but the old Computer Browser service (it only works over SMBv1) is still running. This switches it off; nothing else changes.")),
           f"<p class=muted>Local administrators are under <a href='/machine?m={quote(sel)}&tab=access'>Users &amp; access</a>.</p>"]
    fw = []
    if not ws and f.get("virtual") == 0:
        import firmware
        fq = firmware.queued(cust, inst)
        fw.append(fix_row(hid, "firmware-check", "Check", "<label class=chk style='white-space:nowrap'><input type=checkbox name=fresh value=1> New scan</label>",
                          desc="Read-only. Lists BIOS, iDRAC/iLO, RAID, network and driver updates: Dell System Update on Dell, the Service Pack "
                               "for ProLiant on HP Gen10+. Results are kept for 6 hours; tick New scan to scan again."))
        if fq:
            fw.append(f"""<form class=fx method=post action=/actions/firmware>{hid}<input type=hidden name=back value=fix><input type=hidden name=op value=cancel>
<div class=fxt><b>Firmware install queued</b><div class=muted>Approved by {esc(fq.get('user', ''))} on {datetime.fromtimestamp(fq['at']):%d %b %H:%M}.
Runs at the next patch night, with this server on its own, then restarts it if needed.</div></div><button class=sec>Cancel</button></form>""")
        else:
            fw.append(f"""<form class=fx method=post action=/actions/firmware onsubmit="return confirm({_js(f'Install firmware and driver updates on {name} at the next patch night? It restarts {name} if needed.')})">{hid}
<input type=hidden name=back value=fix><input type=hidden name=op value=approve>
<div class=fxt><b>Install firmware updates at the next patch night</b><div class=muted>Dell (Dell System Update) or HP Gen10 and later (Service Pack for ProLiant). Nothing runs now:
it's done during the next patch night, in this server's own slot (so both Hyper-V hosts are never done together), then the server restarts if needed.</div></div>
<button class=sec>Approve</button></form>""")
        for x in firmware.history(cust, inst, 3):
            fw.append(f"<p class=muted>Firmware {esc(x['time'].replace('T', ' '))}: {esc(x['result'])}</p>")
    apps = [f"""<form class=fx method=post action=/actions/fix>{hid}<input type=hidden name=back value=fix>
<div class=fxt><b>Install software</b><div class=muted>Type part of the app's name and press Find, or pick one from the list and press Install. Installs for all users, no prompts. RustDesk has its own card.</div></div>
<input name=package class=fxi list=wgpk placeholder="e.g. Google.Chrome">
<datalist id=wgpk>{''.join(f"<option value='{i}'>{n}</option>" for i, n in __import__('software').COMMON)}</datalist>
<button class=sec name=fix value=find-software>Find</button><button class=sec name=fix value=install-software>Install</button></form>""",
            fix_row(hid, "update-apps", "Update all", confirm=f"Update every app on {name} now? Apps that are open may close."),
            programs_rows(cust, inst, hid, name),
            when(f.get("laptop") != 1 and f.get("power_high") == 0,
                 fix_row(hid, "power-high-performance", "Switch", title="Switch to High performance")),
            when(f.get("slim", 0) < __import__("slim").SLIM_VERSION,
                 fix_row(hid, "slim-windows", "Slim down", confirm=f"Slim down Windows on {name}? Consumer apps are removed for all users; nothing restarts.")),
            when(False, fix_row(hid, "slim-windows-undo", "Undo", confirm=f"Undo Slim down Windows on {name}?")),
            when(f.get("virtual") == 0 and f.get("cpu_temp_on") != 1,
                 fix_row(hid, "cpu-temp-on", "Turn on", confirm=f"Turn on CPU temperature and power on {name}? It installs the small signed PawnIO driver; nothing restarts.")),
            when(f.get("cpu_temp_on") == 1, fix_row(hid, "cpu-temp-off", "Turn off", confirm=f"Turn off CPU temperature and power on {name}?"))]
    try:
        import github_update as _G
        gh = _G.configured()
    except Exception:
        gh = False
    agent = [when(f.get("agent") != AGENT_VERSION, fix_row(hid, "update-agent", "Update", desc=None if share else
                  "This customer has no agent file share, so the machine downloads the agent from GitHub (checked against its "
                  "checksum) and installs it as SYSTEM, keeping its current Prometheus address and WinRM settings.")) if share or gh else
             (f"<p class=muted>Agent v{esc(f.get('agent') or '?')} here, latest is v{AGENT_VERSION}. This customer has no agent file share, "
              "so the hub updates it from GitHub: set up Settings &gt; Hub upkeep &gt; Updates from GitHub first.</p>"
              if f.get("agent") and f.get("agent") != AGENT_VERSION else ""),
             fix_row(hid, "run-monitoring-tasks", "Restart"),
             when(f.get("textfile_broken"), fix_row(hid, "repair-textfile", "Repair"))]
    if not any(agent) and f.get("agent") == AGENT_VERSION:
        agent = [f"<p class=muted>Agent v{esc(f.get('agent'))} is up to date and reporting normally.</p>"] + agent
    agent.append(f"""<form class=fx method=post action=/actions/fix>{hid}<input type=hidden name=back value=fix><input type=hidden name=fix value=uninstall-agent>
<div class=fxt><b>Uninstall the monitoring agent</b><div class=muted>For a machine being retired or that shouldn't be monitored: removes the agent and its
scheduled tasks and files, and the hub stops checking it. The startup Group Policy won't put it back.</div></div>
<input name=confirm class=fxi autocomplete=off autocapitalize=characters placeholder="type {esc(name)} to confirm"><button class=danger>Uninstall</button></form>""")
    more = (f"<details class=card><summary><b>Other fixes</b> <span class=muted>({len(hidden)} not needed on this machine right now)</span></summary>"
            + "".join(hidden) + "</details>") if hidden else ""
    why = A.no_account(cust, name)
    return ((f"<div class='notice err'>{esc(why)} <a href='/settings?tab=customers#admin-account'>Add an account</a></div>" if why else "")
            + "<p class=muted>Every fix runs once, straight away, on this machine, and is logged and emailed. "
            "The ones that could disturb someone ask you to confirm first. Fixes this machine doesn't need are tucked away under Other fixes.</p>"
            + card("Windows Update and restarts", wu)
            + "<div class=grid2>" + card("Disk", disk) + card("Services and printing", svc)
            + card("Network and time", net) + card("Security", sec)
            + (card("Firmware (Dell / HP)", fw) if fw else "")
            + card("Apps and settings", apps) + card("Remote control (RustDesk)", [rustdesk_rows(cust, inst, hid)])
            + (card("Laptop VPN (WireGuard)", [wg_rows(cust, inst, hid)]) if f.get("laptop") == 1 else "") + card("Monitoring agent", agent) + "</div>" + more)


def _safe_prom(q):
    try:
        return prom(q)
    except Exception:
        return []


def machine_facts(cust, inst):
    """What the agent says about this machine, to decide which fixes apply. Missing data -> key absent."""
    sel = f'customer="{cust.replace(chr(34), "")}",instance="{inst.replace(chr(34), "")}"'
    q = {"wol": f"max(last_over_time(monitoring_wol_magic_packet_enabled{{{sel}}}[2d]))",
         "defender": f"max(last_over_time(monitoring_defender_antivirus_enabled{{{sel}}}[2d]))",
         "laptop": f"max(last_over_time(monitoring_is_laptop{{{sel}}}[2d]))",
         "power_high": f"max(last_over_time(monitoring_power_high_performance{{{sel}}}[2d]))",
         "slim": f"max(last_over_time(monitoring_windows_slim_version{{{sel}}}[2d]))",
         "bitlocker": f"max(last_over_time(monitoring_bitlocker_system_protected{{{sel}}}[2d]))",
         "smb1_client": f"max(last_over_time(monitoring_smb1_client_enabled{{{sel}}}[2d]))",
         "browser": f"max(last_over_time(monitoring_browser_service_running{{{sel}}}[2d]))",
         "dc": f"count(monitoring_ad_replication_consecutive_failures{{{sel}}})",
         "virtual": f"max(last_over_time(monitoring_is_virtual{{{sel}}}[2d]))",
         "cpu_temp_on": f"max(last_over_time(monitoring_cpu_temperature_enabled{{{sel}}}[1h]))",
         "inv_age": f"time() - max(monitoring_inventory_timestamp_seconds{{{sel}}})",
         "textfile_alert": f'count(ALERTS{{{sel},alertname="ExporterCollectorFailing",collector="textfile",alertstate="firing"}})'}
    f = {}
    for k, expr in q.items():
        try:
            r = prom(expr)
            if r:
                f[k] = r[0][1]
        except Exception:
            pass
    try:
        f["agent"] = next((l.get("version") for l, _ in prom(agent_version_q(sel))), None)
    except Exception:
        f["agent"] = None
    f["textfile_broken"] = bool(f.get("textfile_alert")) or f.get("inv_age", 0) > 3 * 3600
    return f


def activity(inst=None, cust=None):
    import actions as A
    jobs = [j for j in A.refresh_jobs() if (not inst or j.get("machine") == inst) and (not cust or j.get("customer") == cust)]
    h = []
    if jobs:
        rows = "".join(
            f"<tr><td>{esc(datetime.fromtimestamp(j['started'], UK).strftime('%d %b %H:%M'))}</td>"
            + ("" if inst else f"<td>{esc(j['machine'])}</td>")
            + f"<td>{esc(j['mode'])} {esc(j['scope'])}</td><td><span class='badge {dict(done='ok', failed='bad').get(j.get('state'), '')}'>{esc(j.get('state'))}</span></td><td>{esc(j.get('step'))}"
            + (("<br><span class=muted>" + esc("; ".join(f"{u.get('title')}: {u.get('result')}" for u in j.get('updates') or [])) + "</span>") if j.get("updates") else "")
            + (f"<br><span class=err>{esc(j.get('error'))}</span>" if j.get("error") else "") + "</td></tr>"
            for j in jobs)
        h.append("<div class=card><h2>Update jobs</h2><table><tr><th>started</th>" + ("" if inst else "<th>machine</th>")
                 + "<th>job</th><th>state</th><th>progress</th></tr>" + rows + "</table>"
                 "<p class=muted>Refresh the page to update progress.</p></div>")
    log = [e for e in A.audit_tail(1000) if (not inst or e.get("machine") == inst)
           and (not cust or e.get("customer") in (cust, None))][:40]
    h.append("<div class=card><h2>What's been done</h2>" + ("<table>" + "".join(
        f"<tr><td style='white-space:nowrap'>{esc(e.get('time'))}</td><td>{esc(e.get('user', ''))}</td>"
        + ("" if inst else f"<td>{esc(e.get('machine'))}</td>")
        + f"<td>{esc(e.get('action'))} {esc(e.get('stage'))}</td><td class=muted>{esc(str(e.get('when') or e.get('step') or e.get('result') or '')[:300])}</td></tr>"
        for e in log) + "</table>" if log else "<div class=empty>Nothing yet.</div>") + "</div>")
    return "".join(h)


def customers():
    import actions as A
    try:
        with open(A.CONF_FILE) as f:
            cs = set(json.load(f))
    except Exception:
        cs = set()
    return sorted(cs | {c for c, _ in machines_cached()})


CUST_TABS = [("patch", "Patch nights"), ("security", "Security"), ("pcs", "All PCs"), ("remote", "Remote access"),
             ("agents", "Agents"), ("ad", "Active Directory"), ("reports", "Reports"), ("docs", "Documentation"),
             ("activity", "Activity")]


def customer_page(q, msg=""):
    from urllib.parse import quote
    cs = customers()
    cust = q.get("c") if q.get("c") in cs else (cs[0] if cs else "")
    import actions as _A
    tabs = CUST_TABS if not cust or _A.has_domain(cust) else [t for t in CUST_TABS if t[0] != "ad"]   # no AD tab at a workgroup
    tab = q.get("tab", "patch")
    if tab not in dict(tabs):
        tab = "patch"
    pick = ("<form method=get action=/customer class=custpick><input type=hidden name=tab value='" + esc(tab) + "'>"
            "<label>Customer <select name=c onchange='this.form.submit()'>" + "".join(
                f"<option value='{esc(c)}'{' selected' if c == cust else ''}>{esc(cust_label(c))}</option>" for c in cs)
            + "</select></label><noscript><button class=sec>Show</button></noscript></form>") if len(cs) > 1 else ""
    try:
        import security
        sbadge = security.badge(cust) if cust else ""
    except Exception:
        sbadge = ""
    h = [f"<div class=phead><div><h1>{esc(cust_label(cust)) if cust else 'Customer'}{sbadge}</h1><p class=sub>Things that apply to the whole "
         f"network rather than one machine.</p></div>{pick}</div>", subtabs(f"/customer?c={quote(cust)}", tabs, tab), notice(msg)]
    if not cust:
        return "".join(h) + "<div class='card empty'>No customers yet.</div>"
    if tab == "patch":
        h.append(patch_night_cards(cust))
    elif tab == "ad":
        import ad
        try:
            ad.pick_dc(cust)
            no_domain = ""
        except ad.NoDomain as e:
            no_domain = str(e)
        except Exception:
            no_domain = ""
        if no_domain:   # a workgroup (e.g. home): nothing to check, and not an error
            h.append(f"<h1>Active Directory: {esc(cust)}</h1><p class=muted>{esc(no_domain)}</p>")
        elif q.get("res") == "1":
            import dc_resilience
            try:
                h.append(dc_resilience.render(dc_resilience.check(cust)))
            except Exception as e:
                h.append(f"<div class='notice err'>Resilience check failed: {esc(e)}</div>")
        else:
            h.append(f"<div class=card style='display:flex;align-items:center;gap:12px;flex-wrap:wrap'><div style='flex:1;min-width:240px'>"
                     "<b>Domain controller resilience</b><div class=muted>If one DC goes down, does everything carry on? Checks every machine's "
                     "and DHCP scope's DNS settings, the DCs' DNS records and roles. Read-only, about 30 seconds.</div></div>"
                     f"<a class='btn sec' href='/customer?c={quote(cust)}&tab=ad&res=1'>Run resilience check</a></div>")
        if not no_domain:
            h.append(demote(ad.page(cust, CSRF, "")))
    elif tab == "security":
        try:
            import security
            h.append(security.card(cust))
        except Exception:
            logging.exception("security score card failed")
        if not q.get("id"):
            h.append(recent_security(cust))   # what was found first; the manual check below
        h.append(f"""<div class=card><h2>Check a vulnerability</h2><form class=f method=get action=/customer>
<input type=hidden name=tab value=security><input type=hidden name=c value="{esc(cust)}">
<label class=fl>CVE id<input name="id" value="{esc(q.get('id', ''))}" placeholder="CVE-2026-142748" autocapitalize=characters></label>
<button>Check my machines</button></form>
<p class=muted>Checks the inventory against the CISA exploited list and NVD. Takes about 30 seconds. The same check runs automatically every morning.</p></div>""")
        if q.get("id"):
            h.append(cve_page(q["id"]))
        h.append("<div class=grid2>" + m365_card(cust) + sophos_card(cust) + "</div>" + devices_card(cust))
        try:
            import pcdiag
            h.append("<div class=card><h2>Changes from normal</h2>" + pcdiag.drift_list(cust, CSRF, None, "security") + "</div>")
        except Exception:
            logging.exception("drift list failed")
    elif tab == "reports":
        try:
            import repeats
            h.append(repeats.card(cust))
        except Exception:
            logging.exception("repeats card failed")
        h.append(demote(reports_page()))
    elif tab == "agents":
        try:
            import discovery
            h.append(discovery.card(cust, CSRF))
        except Exception as e:
            logging.exception("discovery card failed")
            h.append(f"<div class='notice err'>Machines not monitored yet: {esc(e)}</div>")
        import agent_update as _AU
        workgroup = not _AU.has_share(cust) and not __import__("actions").has_domain(cust)
        if not workgroup:     # the share + Group Policy set-up needs a domain
            try:
                import onboard
                h.append(onboard.agent_card(cust, CSRF))
            except Exception:
                logging.exception("agent share card failed")
        h.append(agents_tab(cust, workgroup))
    elif tab == "pcs":
        h.append(pcs_tab(cust))
        try:
            import selfhelp
            h.append(selfhelp.card(cust, CSRF))
        except Exception:
            logging.exception("self-help card failed")
    elif tab == "remote":
        h.append(remote_tab(cust))
    elif tab == "docs":
        import docs
        from urllib.parse import quote as _qt
        h.append(f"<p><a class='btn sec' href='/docs.html?c={_qt(cust)}' target=_blank>Printable page (save as PDF)</a> "
                 f"<a class='btn sec' href='/docs.md?c={_qt(cust)}'>Download as Markdown</a></p>")
        h.append(docs.render_html(docs.build(cust)))
    else:
        h.append(activity(cust=cust))
    return "".join(h)


def agents_tab(cust, workgroup=False):
    from urllib.parse import quote
    vers = {}
    try:
        for l, _ in prom(agent_version_q(f'customer="{cust}"')):
            vers[l.get("instance")] = l.get("version", "")
    except Exception:
        pass
    up = _by_machine(f'up{{customer="{cust}",job="windows"}}')
    rows = "".join(
        f"<tr><td><a href='/machine?m={quote(cust + '|' + i)}&tab=fix'>{esc(i.split(':')[0])}</a></td>"
        f"<td>{esc(vers.get(i) or 'unknown')}</td><td>"
        + (expected_off.badge(c, i) if up[(c, i)] != 1 else
           "<span class='badge ok'>latest</span>" if vers.get(i) == AGENT_VERSION else "<span class='badge warn'>update due</span>")
        + "</td></tr>" for c, i in sorted(up))
    behind = sum(1 for (c, i), v in up.items() if v == 1 and vers.get(i) != AGENT_VERSION)
    return (f"<div class=card><h2>Monitoring agent</h2><p>Latest agent is <b>v{AGENT_VERSION}</b>. "
            f"{behind} online machine{'s' if behind != 1 else ''} need{'s' if behind == 1 else ''} updating.</p>"
            f"<form method=post action=/actions/agent-all style='margin:6px 0 12px'><input type=hidden name=csrf value='{CSRF}'>"
            f"<input type=hidden name=back value=agents><input type=hidden name=c value='{esc(cust)}'>"
            "<button>Update agents on all online machines now</button></form>"
            f"<table><tr><th>Machine</th><th>Agent</th><th></th></tr>{rows}</table>"
            + ("<p class=muted>Machines also pick up the new agent from the share at their next restart.</p></div>"
               + agent_share_card(cust, up) if not workgroup else
               "<p class=muted>No domain here, so there's no file share or startup policy: the button above has each PC download the "
               "agent from the hub's GitHub release (Settings &gt; Hub upkeep &gt; Updates from GitHub) and install it, keeping its "
               "Prometheus address and WinRM settings. PCs without an admin account on the hub are skipped.</p></div>"))


def programs_rows(cust, inst, hid, name):
    """Machine > Fix it: the installed programs, each with Uninstall (hub 2.36.0). Suggested removals first."""
    import software
    try:
        progs = software.programs(cust, inst)
    except Exception:
        return ""
    if not progs:
        return "<p class=muted>Installed programs appear here once the agent has reported them.</p>"
    rows, nsug = [], 0
    inv = _first_val(f'max(monitoring_inventory_timestamp_seconds{{customer="{cust}",instance="{inst}"}})')
    for n in sorted(progs, key=lambda n: (not software.suggestion(n), n.lower())):
        e = progs[n]
        why_keep, why_go = software.protected(n), software.suggestion(n)
        nsug += bool(why_go)
        conf = f"Uninstall {n} from {name}? It runs silently as SYSTEM; open copies of it close."
        act = (f"<span class=muted title='{esc(why_keep)}'>kept</span>" if why_keep else
               f"<form method=post action=/actions/fix style='display:inline' onsubmit=\"return confirm({_js(conf)})\">{hid}"
               f"<input type=hidden name=back value=fix><input type=hidden name=fix value=uninstall-program>"
               f"<input type=hidden name=program value='{esc(n)}'><button class=sec style='min-height:30px;padding:3px 10px;font-size:13px'>Uninstall</button></form>")
        rows.append(f"<tr class=pr data-n='{esc(n.lower())}'><td>{esc(n)}"
                    + (f" <span class='badge warn' title='{esc(why_go)}'>suggest removing</span><div class=muted>{esc(why_go)}</div>" if why_go else "")
                    + f"</td><td>{esc(', '.join(sorted(e['versions']))[:40])}</td><td class=muted>{esc(e['publisher'][:40])}</td><td>{act}</td></tr>")
    return (f"<details{' open' if nsug else ''} style='margin-top:10px'><summary><b>Installed programs ({len(progs)})</b>"
            + (f" <span class='badge warn'>{nsug} suggested to remove</span>" if nsug else "") + "</summary>"
            + _filter_box() + "<div style='overflow-x:auto;max-height:520px;overflow-y:auto'><table><tr><th>Program</th><th>Version</th><th>Publisher</th><th></th></tr>"
            + "".join(rows) + "</table></div><p class=muted>"
            + (f"As of the machine's last inventory, {_ago(inv)} (it runs nightly, at startup and after an uninstall). " if inv else "")
            + "Uninstalls run silently as SYSTEM. Programs that can only be removed by "
            "clicking through their own uninstaller are reported, not forced. Monitoring, Sophos, RustDesk, WireGuard, runtimes, "
            "drivers and Windows parts are kept.</p></details>")


def _filter_box(ph="Filter by name"):
    return (f"<input class=fxi placeholder='{ph}' style='margin:8px 0;max-width:320px' "
            "oninput=\"var v=this.value.toLowerCase();this.parentNode.querySelectorAll('tr.pr').forEach(function(r){r.style.display=r.dataset.n.indexOf(v)<0?'none':''})\">")


def programs_card(cust):
    """Customer > All PCs: every program on the PCs, suggested removals first, uninstall from all at once."""
    import software
    try:
        progs = software.programs(cust)
    except Exception:
        return ""
    if not progs:
        return ""
    ws = {l.get("instance", "") for l, _ in _safe_prom(f'up{{customer="{cust}",job="windows",role="workstation"}}')}
    hidc = (f"<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=c value='{esc(cust)}'><input type=hidden name=back value=pcs>")

    def row(n, e):
        pcs = sorted(m.split(":")[0] for m in e["machines"] if m in ws)
        srvs = sorted({m.split(":")[0] for m in e["machines"] if m not in ws})
        why_keep, why_go = software.protected(n), software.suggestion(n)
        conf = f"Uninstall {n} from {len(pcs)} PC{'s' if len(pcs) != 1 else ''} ({', '.join(pcs[:8])}{'...' if len(pcs) > 8 else ''})? Each runs silently; open copies close."
        act = ("<span class=muted>kept</span>" if why_keep else "" if not pcs else
               f"<form method=post action=/actions/uninstall-all style='display:inline' onsubmit=\"return confirm({_js(conf)})\">{hidc}"
               f"<input type=hidden name=program value='{esc(n)}'><button class=sec style='min-height:30px;padding:3px 10px;font-size:13px'>"
               f"Uninstall from {len(pcs)} PC{'s' if len(pcs) != 1 else ''}</button></form>")
        where = esc(", ".join(pcs[:6]) + (f" and {len(pcs) - 6} more PCs" if len(pcs) > 6 else ""))
        if srvs:
            where += (("<br>" if pcs else "") + f"<span class=muted>{'Servers' if len(srvs) != 1 else 'Server'}: </span>"
                      + esc(", ".join(srvs)))
        allm = " ".join(pcs + srvs).lower()
        return (f"<tr class=pr data-n='{esc(n.lower() + ' ' + allm)}' title='{esc(', '.join(pcs + srvs))}'><td>{esc(n)}<div class=muted>{esc(e['publisher'][:50])}</div>"
                + (f"<div class=muted><span class='badge warn'>suggest removing</span> {esc(why_go)}</div>" if why_go else "")
                + f"</td><td>{where}</td><td>{act}</td></tr>")
    sug = sorted(n for n in progs if software.suggestion(n) and not software.protected(n))
    top = ("<p>Suggested to remove:</p><div style='overflow-x:auto'><table><tr><th>Program</th><th>On</th><th></th></tr>"
           + "".join(row(n, progs[n]) for n in sug) + "</table></div>") if sug else "<p>Nothing on the PCs looks worth removing.</p>"
    allp = "".join(row(n, progs[n]) for n in sorted(progs, key=str.lower) if not n.startswith(__import__("docs").NOISE_SW))
    return (f"<div class=card id=programs><h2>Installed programs</h2>{top}"
            f"<details style='margin-top:10px'><summary><b>All programs ({len(progs)})</b></summary>{_filter_box('Filter by program or machine')}"
            f"<div style='overflow-x:auto;max-height:560px;overflow-y:auto'><table><tr><th>Program</th><th>On</th><th></th></tr>{allp}</table></div></details>"
            "<p class=muted>Uninstalls run silently as SYSTEM, one PC at a time. Servers are left out here (use the server's Fix it tab). "
            "The hub keeps the monitoring, Sophos, RustDesk, WireGuard, runtimes, drivers and Windows parts.</p></div>")


def pcs_tab(cust):
    """Customer > All PCs: settings pushed to every PC at once."""
    return (f"<div class=card><h2>Wake-on-LAN</h2><p class=muted>Turns on Wake-on-LAN in Windows on every PC and laptop "
            "(the BIOS setting still has to be done by hand).</p>"
            f"<form method=post action=/actions/wol-all><input type=hidden name=c value='{esc(cust)}'><input type=hidden name=back value=pcs>"
            f"<input type=hidden name=csrf value='{CSRF}'><button class=sec>Set up Wake-on-LAN on all PCs</button></form></div>"
            + _power_use(cust) + programs_card(cust) + power_card(cust) + cpu_temp_card(cust) + slim_card(cust)
            + eventlogs_card(cust))


def eventlogs_card(cust):
    """Customer > All PCs: clear Event Viewer's main logs on every PC at once (hub 2.45.0)."""
    conf = ("Clear Application, System, Setup and the other main event logs (not Security) on every online PC and laptop? "
            "Each PC keeps a copy for 14 days. Servers are left out.")
    return (f"""<div class=card id=eventlogs><h2>Event logs</h2><p>Empties Event Viewer's main logs (Application, System, Setup and the
other classic logs, not Security) on every online PC and laptop, so problems from now on stand out. Each PC saves a copy to
C:\\ProgramData\\monitoring\\eventlog-backup first and keeps it 14 days. The hub's crash and blue screen counts start again from zero.</p>
<form method=post action=/actions/eventlogs-all onsubmit="return confirm({_js(conf)})">
<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=c value='{esc(cust)}'><input type=hidden name=back value=pcs>
<button class=sec>Clear event logs on all PCs</button></form>
<p class=muted>Servers, and the Security log, only from a machine's own Fix it tab.</p></div>""")


def _power_use(cust):
    try:
        import power
        return power.card(cust, CSRF)
    except Exception:
        logging.exception("power card failed")
        return ""



def remote_tab(cust):
    """Customer > Remote access: laptop VPN and RustDesk."""
    return wg_card(cust) + rustdesk_card(cust)


def wg_card(cust):
    import wgvpn
    from urllib.parse import quote
    st, laps, gws = wgvpn.settings(cust), wgvpn.laptops(cust), wgvpn.gateways(cust)
    hidc = (f"<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=c value='{esc(cust)}'>"
            "<input type=hidden name=back value=remote>")
    key_badge = "<span class='badge ok'>saved</span>" if wgvpn.ready(cust) else "<span class='badge warn'>needed</span>"
    gw = ("".join(f"<li>{esc(g['site'].title())}: router {esc(g['gateway'])} <span class=muted>({esc(g['mac'])})</span></li>" for g in gws)
          if gws else "<li class=muted>Not found yet: it's done automatically the first time a laptop is set up.</li>")
    rows = ""
    for m, r in sorted(laps.items()):
        btn = (f"<form method=post action=/actions/wgvpn style='display:inline'>{hidc}<input type=hidden name=op value={'unmark' if r.get('router') else 'mark'}>"
               f"<input type=hidden name=m value='{esc(cust)}|{esc(m)}'><button class=sec style='min-height:30px;padding:3px 10px;font-size:13px'>"
               f"{'Undo' if r.get('router') else 'Done'}</button></form>")
        rows += (f"<tr><td><a href='/machine?m={quote(cust + '|' + m)}&tab=fix'>{esc(m)}</a></td><td>{esc(r['ip'])}</td>"
                 f"<td style='font-family:monospace;font-size:12px;word-break:break-all'>{esc(r['pubkey'])}</td>"
                 + "<td>" + ("<span class='badge ok'>added</span>" if r.get("router") else "<span class='badge warn'>add it</span>") + f" {btn}</td></tr>")
    table = (f"<h3>Laptops <span class=badge>{len(laps)}</span></h3><p class=muted>On the main DrayTek: VPN and Remote Access &gt;&gt; "
             "Remote Dial-in User &gt; a free index: tick <b>Enable this account</b>, Username = the laptop name, Allowed Dial-In "
             "Type <b>WireGuard</b> only, paste the <b>peer public key</b>, tick <b>Assign Static IP Address</b> and enter the "
             "VPN address. Then press Done here so you know it's on the router.</p>"
             f"<div class=tw><table><tr><th>Laptop</th><th>VPN address</th><th>Peer public key (for the router)</th><th>Router</th></tr>{rows}</table></div>"
             if laps else "<p class=muted>No laptops set up yet.</p>")
    allf = (f"""<form method=post action=/actions/wgvpn style='margin-top:12px' onsubmit="return confirm({_js('Set up the always-on VPN on every online laptop? Each takes a minute or two. Their old L2TP connection keeps working.')})">{hidc}
<input type=hidden name=op value=all><button>Set up the VPN on all laptops</button></form>""" if wgvpn.ready(cust) else "")
    chk = " checked" if st.get("riverside") else ""
    return (f"""<div class=card id=wgvpn><h2>Laptop VPN (WireGuard)</h2>
<p class=muted>An always-on VPN for laptops: starts at boot (before anyone logs in), pauses itself at the main office and Riverside,
and each laptop has its own key. The old L2TP VPN keeps working until you switch it off.</p>
<p>Main router's WireGuard public key {key_badge}</p>
<form method=post action=/actions/wgvpn autocomplete=off>{hidc}<input type=hidden name=op value=settings>
<label class=fl>Main router's WireGuard public key <span class=muted>(main DrayTek: VPN and Remote Access &gt;&gt; WireGuard &gt; Server Public Key; leave empty to keep the saved one)</span>
<input name=server_key placeholder='{'(saved)' if wgvpn.ready(cust) else '44 characters ending in ='}'></label>
<div class=grid2>
<label class=fl>Office public address<input name=endpoint value='{esc(st['endpoint'])}'></label>
<label class=fl>Port<input name=port value='{esc(st['port'])}'></label>
<label class=fl>Laptop VPN addresses from <span class=muted>(outside the DHCP and L2TP ranges)</span><input name=pool_start value='{esc(st['pool_start'])}'></label>
<label class=fl>to<input name=pool_end value='{esc(st['pool_end'])}'></label>
<label class=fl>DNS servers (the DCs)<input name=dns value='{esc(st['dns'])}'></label>
<label class=fl>Domain<input name=domain value='{esc(st['domain'])}'></label></div>
<label style='display:flex;gap:8px;align-items:center;margin:8px 0'><input type=checkbox name=riverside value=1{chk}> Also reach the Riverside office's PCs (192.168.70.x) over the VPN
<span class=muted>(leave off unless needed: it clashes with any home network that uses the same range)</span></label>
<button class=sec>Save</button></form>
<h3>Office networks</h3><ul>{gw}</ul>
<form method=post action=/actions/wgvpn>{hidc}<input type=hidden name=op value=learn><button class=sec>Find the office routers again</button></form>
{table}{allf}</div>""")


def agent_share_card(cust, up):
    import agent_publish as P
    import github_update as G
    s = P.settings(cust)
    host = s.get("host") or P.guess_host(cust)
    servers = sorted(i for (c, i), v in up.items() if c == cust)
    try:
        roles = {l.get("instance"): l.get("role", "") for l, _ in prom(f'up{{customer="{cust}",job="windows"}}')}
        servers = [i for i in servers if roles.get(i) != "workstation"] or servers
    except Exception:
        pass
    opts = "".join(f"<option value='{esc(i)}'{' selected' if i == host else ''}>{esc(i)}</option>" for i in servers)
    if s.get("published") == AGENT_VERSION:
        st = f"<p><span class='badge ok'>on the share</span> Agent v{AGENT_VERSION} was put on the share {_since(s.get('at'))} by {esc(s.get('by', ''))}.</p>"
    else:
        st = (f"<p>The hub can copy agent <b>v{AGENT_VERSION}</b> from GitHub onto the share itself, then update every online machine.</p>"
              + (f"<div class='notice err'>Last try: {esc(s['last_error'])}</div>" if s.get("last_error") else ""))
    gh = "" if G.configured() else "<p class=muted>Needs the GitHub token first (Settings > Hub upkeep > Updates from GitHub).</p>"
    return f"""<div class=card><h2>Agent on the file share</h2>{st}{gh}
<form method=post action=/actions/agent-publish onsubmit="return confirm({_js(f'Put agent v{AGENT_VERSION} on the share and update every online machine?')})">
<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=c value='{esc(cust)}'><input type=hidden name=back value=agents>
<button>Put agent v{AGENT_VERSION} on the share and update all</button></form>
<details style='margin-top:8px'{'' if host else ' open'}><summary class=muted>File server and automatic updates</summary>
<form method=post action=/actions/agent-share><input type=hidden name=csrf value='{CSRF}'><input type=hidden name=c value='{esc(cust)}'><input type=hidden name=back value=agents>
<p>File server that holds the agent share: <select name=host><option value=''>(pick one)</option>{opts}</select></p>
<p>Agent folder on that server <span class=muted>(only if the hub can't work it out from the share name)</span>:
<input name=path class=fxi value='{esc(s.get('path', ''))}' placeholder='e.g. D:\\Data\\Shared\\IT\\step4-agent-windows\\agent'></p>
<p><label class=chk><input type=checkbox name=auto value=1{' checked' if s.get('auto') else ''}> Automatically: after the hub updates to a new version,
put the new agent on the share and update all online machines (you get an email each time)</label></p>
<button class=sec>Save</button></form></details></div>"""


def cpu_temp_card(cust):
    try:
        on = {l.get("instance"): v for l, v in prom(f'max by (instance) (last_over_time(monitoring_cpu_temperature_enabled{{customer="{cust}"}}[1h]))')}
        t = {l.get("instance"): v for l, v in prom(f'max by (instance) (monitoring_cpu_temperature_celsius{{customer="{cust}"}})')}
    except Exception:
        on, t = {}, {}
    n_on = sum(1 for v in on.values() if v == 1)
    hot = sorted((i for i, v in t.items() if v >= 80), key=lambda i: -t[i])
    hl = ("<p>Running hot: " + ", ".join(f"{esc(i)} ({t[i]:.0f}&deg;C)" for i in hot) + "</p>") if hot else ""
    return f"""<div class=card><h2>CPU temperature and power</h2><p>{n_on} PC{'s' if n_on != 1 else ''} report their CPU temperature and power use.</p>{hl}
<form method=post action=/actions/cputemp-all onsubmit="return confirm({_js('Turn on CPU temperature on every online desktop PC? It installs the small signed PawnIO driver on each; nothing restarts.')})">
<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=c value='{esc(cust)}'><input type=hidden name=back value=pcs>
<button class=sec>Turn on for all PCs</button></form>
<p class=muted>Servers and VMs are left out. One machine at a time: Machines > Fix it > Turn on CPU temperature and power.</p></div>"""


def power_card(cust):
    try:
        rows = prom(f'max by (instance) (last_over_time(monitoring_power_high_performance{{customer="{cust}"}}[2d])) '
                    f'unless on (instance) max by (instance) (last_over_time(monitoring_is_laptop{{customer="{cust}"}}[2d])) == 1')
        plans = {l.get("instance"): l.get("plan", "") for l, _ in prom(f'last_over_time(monitoring_power_plan_info{{customer="{cust}"}}[2d])')}
    except Exception:
        rows, plans = [], {}
    low = sorted(l.get("instance", "") for l, v in rows if v == 0)
    ok = sum(1 for _, v in rows if v == 1)
    lst = (f"<p>Still saving power: {', '.join(esc(i.split(':')[0]) + (' (' + esc(plans[i]) + ')' if plans.get(i) else '') for i in low)}</p>"
           if low else ("<p class=muted>Machines report their power plan from agent 1.3.0 onwards.</p>" if not rows else ""))
    return (f"""<div class=card><h2>Power plans</h2><p>{ok} of {len(rows)} desktops and servers run on <b>High performance</b> (laptops are left alone).</p>{lst}
<form method=post action=/actions/power-all onsubmit="return confirm({_js('Switch every online desktop PC and server (not laptops) to the High performance power plan? Sleep and screen-off times are kept.')})">
<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=c value='{esc(cust)}'><input type=hidden name=back value=pcs>
<button class=sec>Switch all desktops and servers to High performance</button></form>
<p class=muted>To keep it that way for good, also set the Group Policy described in INSTALL-GUIDE Part O.</p></div>""")


def slim_card(cust):
    import slim
    try:
        rows = prom(f'max by (customer, instance) (last_over_time(monitoring_windows_slim_version{{customer="{cust}"}}[2d])) '
                    f'and on (customer, instance) up{{customer="{cust}",job="windows",role="workstation"}}')
    except Exception:
        rows = []
    todo = sorted(l.get("instance", "").split(":")[0] for l, v in rows if v < slim.SLIM_VERSION)
    ok = sum(1 for _, v in rows if v >= slim.SLIM_VERSION)
    lst = (f"<p>Not done yet: {esc(', '.join(todo))}</p>" if todo
           else ("<p class=muted>Machines report this from agent 1.3.1 onwards.</p>" if not rows else ""))
    return (f"""<div class=card><h2>Slim down Windows</h2><p>{ok} of {len(rows)} PCs and laptops are slimmed down: telemetry, widgets,
Edge background running, Bing in Start, Copilot, Recall, Xbox and unused services off, consumer apps removed.</p>{lst}
<form method=post action=/actions/slim-all onsubmit="return confirm({_js('Slim down Windows on every online PC and laptop (servers are skipped)? Consumer apps (Xbox, Solitaire, Clipchamp, News...) are removed for all users. Nothing restarts.')})">
<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=c value='{esc(cust)}'><input type=hidden name=back value=pcs>
<button class=sec>Slim down all PCs</button></form>
<p class=muted>Frees a few hundred MB of memory and some background CPU and network on PCs; it won't fix a PC that's short of RAM.
Search, printing, OneDrive, the Store, work Teams, Outlook and WhatsApp are untouched. Undo per machine: Fix it > Other fixes. Servers aren't included here: slim one from its Fix tab and it gets a smaller, server-safe set.
To keep it that way for good, also set the Group Policies in INSTALL-GUIDE Part Q.</p></div>""")

def rustdesk_card(cust):
    import rustdesk
    st = rustdesk.settings(cust)
    ok = lambda b: "<span class='badge ok'>saved</span>" if b else "<span class='badge warn'>not set</span>"
    when_ = (f" Last changed by {esc(st['saved_by'])} on {datetime.fromtimestamp(st['saved_at']):%d %b %H:%M}."
             if st.get("saved_at") else "")
    hidc = (f"<input type=hidden name=csrf value='{CSRF}'><input type=hidden name=c value='{esc(cust)}'>"
            "<input type=hidden name=back value=remote>")
    ready = st["config"] and st["password"]
    allf = (f"""<form method=post action=/actions/rustdesk style='margin-top:12px' onsubmit="return confirm({_js('Install RustDesk where it is missing and apply your server settings and permanent password on every online machine in this group? Each takes up to a few minutes.')})">{hidc}
<input type=hidden name=op value=all><select name=scope style='width:auto;max-width:100%'><option value=pcs>PCs and laptops</option>
<option value=all>PCs, laptops and servers (not domain controllers)</option></select> <button>Set up RustDesk on all</button></form>"""
            if ready else "<p class=muted>Save both to switch on the set-up buttons (here and on each machine's Fix it tab).</p>")
    return (f"""<div class=card id=rustdesk><h2>RustDesk (remote control)</h2>
<p class=muted>Your own RustDesk server's settings and the permanent password the hub puts on every machine it sets up.
Both are kept on the hub only (readable by root), never shown again, logged or emailed.{when_}</p>
<p>Server settings {ok(st['config'])} &nbsp; Permanent password {ok(st['password'])}</p>
<form method=post action=/actions/rustdesk autocomplete=off>{hidc}<input type=hidden name=op value=settings>
<label class=fl>Server config string <span class=muted>(in RustDesk on a PC that's already set up: Settings &gt; Network &gt; ID/Relay server &gt; Export server config; leave empty to keep the saved one)</span>
<textarea name=config rows=3 style='width:100%;font-family:monospace' placeholder='{'(saved, paste a new one to replace it)' if st['config'] else 'paste the exported string here'}'></textarea></label>
<label class=fl>Permanent password <span class=muted>(8 to 64 characters, no spaces or quotes; leave empty to keep the saved one)</span>
<input type=password name=pw autocomplete=new-password></label>
<label class=fl>Same password again<input type=password name=pw2 autocomplete=new-password></label>
<button class=sec>Save</button></form>{allf}</div>""")


SET_TABS = [("autoheal", "Auto-heal"), ("ignored", "Ignored alerts"), ("customers", "Customers"), ("health", "Hub health"), ("hub", "Hub upkeep"), ("queries", "Technical queries")]


def settings_page(q, msg="", prom_ui=""):
    tab = q.get("tab", "autoheal")
    if tab not in dict(SET_TABS):
        tab = "autoheal"
    h = ["<h1>Settings</h1><p class=sub>How the hub behaves, and the hub itself.</p>",
         subtabs("/settings?x=1", SET_TABS, tab), notice(msg)]
    if tab == "autoheal":
        h.append(demote(autoheal_page()))
    elif tab == "ignored":
        h.append(demote(silences_page()))
        try:
            ms = {(l.get("customer"), l.get("instance")) for l, _ in _safe_prom('up{job=~"windows|linux|pve"}')}
            h.append(expected_off.settings_card(CSRF, [m for m in ms if m[0] and m[1]]))
        except Exception:
            logging.exception("switched-off card failed")
    elif tab == "customers":
        import onboard
        from urllib.parse import quote as _q
        cl = customers()
        UPQ = 'up{{customer="{c}"}}'
        if cl:
            h.append("<div class=card><h2>Your customers</h2><table><tr><th>Customer</th><th>Machines</th><th></th></tr>" + "".join(
                f"<tr><td><b>{esc(cust_label(c))}</b> <span class=muted>({esc(c)})</span></td>"
                f"<td>{len(_safe_prom(UPQ.format(c=c)))}</td>"
                f"<td><a href='/customer?c={_q(c)}&tab=agents'>Agents</a> · <a href='/?c={_q(c)}'>Overview</a></td></tr>" for c in cl)
                + "</table><p class=muted>Display names come from CUSTOMER_NAMES in /etc/alert-assistant/config.env (e.g. bwl=Brightwell Ltd).</p></div>")
        h.append(onboard.page(CSRF, cl))
    elif tab == "health":
        try:
            import setup_check
            h.append(setup_check.card(sys.modules[__name__]))
        except Exception:
            logging.exception("set-up checklist failed")
        h.append(hub_health())
        h.append(healthtest_card())
    elif tab == "hub":
        h.append(hub_upkeep(q))
    else:
        h.append(demote(quick_links(prom_ui)))
    return "".join(h)


OLD_ROUTES = {  # old path -> (new path, extra query)
    "/actions": ("/machine", "tab=fix"), "/admins": ("/machine", "tab=access"),
    "/investigate": ("/machine", "tab=health"), "/live": ("/machine", "tab=health&live=1"),
    "/ad": ("/customer", "tab=ad"), "/cve": ("/customer", "tab=security"), "/reports": ("/customer", "tab=reports"),
    "/autoheal": ("/settings", "tab=autoheal"), "/silences": ("/settings", "tab=ignored"), "/queries": ("/settings", "tab=queries"),
}


def back_url(q, msg):
    from urllib.parse import quote
    b, m = q.get("back", ""), q.get("m", "")
    c = q.get("c") or m.split("|")[0]
    msg = quote(str(msg)[:3000])
    if b in ("ad", "patch", "agents", "pcs", "remote", "security", "reports", "activity-c"):
        return f"/customer?c={quote(c)}&tab={b}&msg={msg}"
    if b == "overview":
        return f"/?c={quote(c)}&msg={msg}" if c else f"/?msg={msg}"
    if b == "chat":
        return f"/chat?msg={msg}" if msg else "/chat"
    if b == "phone":
        return f"/settings?tab=hub&phone={quote(m)}&msg={msg}#phones"
    if b in ("settings", "autoheal", "ignored", "hub", "customers"):
        return f"/settings?tab={'health' if b == 'settings' else b}&msg={msg}"
    if "|" in m:
        tab = {"admins": "access"}.get(b, b if b in dict(MACHINE_TABS) else "fix")
        return f"/machine?m={quote(m)}&tab={tab}&msg={msg}"
    return f"/?msg={msg}"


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
        if self.path.startswith("/sd/"):
            return self._sd()
        if self._redirected():
            return
        if urlparse(self.path).path.startswith("/api/"):
            return __import__("api").handle(self, sys.modules[__name__])
        if urlparse(self.path).path == "/login":
            return self._login()
        if urlparse(self.path).path.startswith("/fonts/"):
            return self._font()
        if not self._authed():
            return
        u = urlparse(self.path)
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
        m_on = re.fullmatch(r"/onboard/([a-z][a-z0-9-]{1,29})\.sh", u.path)
        if m_on:
            import onboard
            data = onboard.installer(m_on.group(1))
            if data is None:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/x-shellscript")
            self.send_header("Content-Disposition", f"attachment; filename=site-install-{m_on.group(1)}.sh")
            self.send_header("Cache-Control", "no-store")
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

    def _sd(self):
        """Prometheus http_sd for the site (hub 2.25.0): machines the hub added. Bearer token, no web login, no https redirect."""
        import discovery
        m = re.fullmatch(r"/sd/([a-z0-9-]{1,40})/(windows|linux)", urlparse(self.path).path)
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
        if self._redirected():
            return
        if urlparse(self.path).path.startswith("/api/"):
            return __import__("api").handle(self, sys.modules[__name__])
        if urlparse(self.path).path == "/login":
            return self._login()
        if urlparse(self.path).path == "/logout":
            return self._logout()
        if not self._authed():
            return
        import actions as A
        from urllib.parse import quote
        n = int(self.headers.get("Content-Length", 0) or 0)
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
                                    + (" Badges clear within a few minutes." if any(r.endswith(": started") for r in res) else ""))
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
            if path == "/actions/healthtest":
                import healthtest
                ok = healthtest.start(sys.modules[__name__], user, q.get("machines") == "1")
                raise A.ActionError("Health test started. It takes about a minute: this page refreshes by itself."
                                    if ok else "A health test is already running.")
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
            elif path == "/actions/firmware":
                import firmware
                msg = (firmware.approve if q.get("op") == "approve" else firmware.cancel)(cust, inst, user)
            elif path == "/actions/fix":
                import fixes
                params = {k: q.get(k, "").strip() for k in ("service", "volume", "vm", "process", "member", "package", "account", "nic", "fresh", "program", "confirm", "logs") if q.get(k)}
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
            healthtest.start(sys.modules[__name__], "hub")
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


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    serve()
