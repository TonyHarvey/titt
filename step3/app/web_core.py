"""Shared parts of the hub's web page: settings, CSS, the page shell, Prometheus/Alertmanager helpers, machine matching
(MachineMap) and small HTML helpers. Everything else builds on this.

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
--bad-soft:#fef3f2;--ok-text:#067647;--warn-text:#b54708;--bad-text:#b42318;--shadow:0 1px 2px rgba(16,24,40,.06),0 1px 3px rgba(16,24,40,.08);--r:14px}
@media (prefers-color-scheme:dark){:root{--bg:#0b1220;--card:#131c2e;--text:#e6e9f0;--muted:#94a3b8;
--line:#243047;--accent:#2dd4bf;--accent-soft:#0d2f2c;--primary:#2dd4bf;--on-primary:#101828;--ink:#060b16;--ink2:#131c2e;--ok-soft:#052e1c;--warn-soft:#3a2604;--bad-soft:#3b0d0c;--ok-text:#32d583;--warn-text:#fdb022;--bad-text:#f97066;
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
.sub{color:var(--muted);margin:0 0 18px}.ok-text{color:var(--ok-text)}.warn-text{color:var(--warn-text)}.bad-text{color:var(--bad-text)}.muted{color:var(--muted);font-size:13px}
.card{background:var(--card);border:1px solid var(--line);border-radius:var(--r);box-shadow:var(--shadow);padding:18px;margin-bottom:16px}
.card>h3:first-child,.card>h2:first-child{margin-top:0}.card>h3:first-child{font-family:var(--head);font-size:19px;letter-spacing:-.01em;margin-bottom:12px}
details.tool{border-top:1px solid var(--line);padding:10px 0}details.tool:last-child{padding-bottom:0}details.tool>summary{cursor:pointer}details.tool[open]>summary{margin-bottom:8px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:16px}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:var(--r);box-shadow:var(--shadow);padding:14px 16px}
.kpi .l{color:var(--muted);font-size:13px}.kpi .v{font-size:26px;font-weight:700;line-height:1.2}
.kpi.ok .v{color:var(--ok-text)}.kpi.warn .v{color:var(--warn-text)}.kpi.bad .v{color:var(--bad-text)}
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
.links{display:flex;flex-wrap:wrap;gap:4px 14px;margin-top:12px;font-size:14px;font-weight:500}.links>*{overflow-wrap:normal}
.badge{display:inline-block;padding:2px 9px;border-radius:99px;font-size:12px;font-weight:600;background:var(--accent-soft);color:var(--accent);white-space:nowrap;max-width:100%;overflow:hidden;text-overflow:ellipsis;vertical-align:middle}
.badge.ok{background:var(--ok-soft);color:var(--ok-text)}.badge.warn{background:var(--warn-soft);color:var(--warn-text)}.badge.bad{background:var(--bad-soft);color:var(--bad-text)}
.alert>.badge:first-child{min-width:24px;text-align:center}.badge.mute{background:var(--bg);color:var(--muted);box-shadow:inset 0 0 0 1px var(--line)}
.tags{display:flex;flex-wrap:wrap;gap:6px;margin-top:10px}
.nrow{display:flex;justify-content:space-between;gap:8px;font-size:13px;margin-top:8px;align-items:center}.nrow .l{color:var(--muted)}.nrow .v{text-align:right;font-variant-numeric:tabular-nums}
.alert{display:flex;gap:12px;align-items:flex-start;padding:10px 0;border-bottom:1px solid var(--line)}.alert:last-child{border:0}
.alert .what{flex:1;min-width:0}.alert .when{color:var(--muted);font-size:13px;white-space:nowrap}
.phead{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;flex-wrap:wrap}.custpick label{display:flex;gap:8px;align-items:center;white-space:nowrap;font-size:13px;color:var(--muted,#64748b)}.custpick select{min-width:160px}
.notice{padding:12px 14px;border-radius:10px;background:var(--accent-soft);margin-bottom:16px}
.err{color:var(--bad-text)}.notice.err{background:var(--bad-soft)}
.empty{color:var(--muted);text-align:center;padding:18px}.grid+.card{margin-top:16px}h3.sect{margin:18px 0 10px;display:flex;align-items:center;gap:8px}
.tw{overflow-x:auto;-webkit-overflow-scrolling:touch;margin:0 -4px}
table{border-collapse:collapse;width:100%;font-size:14px}td,th{padding:8px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.03em;white-space:nowrap}
tr:last-child td{border-bottom:0}
.bar{background:var(--line);height:8px;border-radius:99px;overflow:hidden;min-width:60px}.bar span{display:block;height:8px;background:var(--warn);border-radius:99px}
.tm{position:relative;height:440px;border-radius:10px;overflow:hidden;background:var(--line);margin-bottom:14px}
.tm a,.tm i{position:absolute;display:block;overflow:hidden;color:#fff;box-shadow:inset 0 0 0 1px rgba(0,0,0,.22);background-image:linear-gradient(135deg,rgba(255,255,255,.22),rgba(0,0,0,.14))}
.tm a:hover{filter:brightness(1.18);text-decoration:none}.tm i{pointer-events:none;font-style:normal}
.tm .tl{position:absolute;left:6px;top:4px;right:4px;z-index:1;font-size:12px;font-weight:600;line-height:1.3;text-shadow:0 1px 2px rgba(0,0,0,.7);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.tm .tl small{display:block;font-weight:500;font-size:11.5px}
.sw{display:inline-block;width:10px;height:10px;border-radius:3px;margin-right:6px;vertical-align:-1px;flex:none}
.crumbs{font-size:14px;margin:0 0 10px;overflow-wrap:anywhere}.crumbs a{font-weight:600}
.legend{display:flex;flex-wrap:wrap;gap:4px 14px;font-size:12.5px;color:var(--muted);margin:-4px 0 12px}
.drv{display:grid;grid-template-columns:70px minmax(80px,1fr) 150px 130px auto;gap:6px 14px;align-items:center;padding:8px 0;border-bottom:1px solid var(--line)}.drv:last-child{border:0}
.drv.on b a{color:var(--text)}.drv form{margin:0}
@media(max-width:640px){.tm{height:300px}.drv{grid-template-columns:52px 1fr auto}.hide-s{display:none}}
form.f{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;align-items:end}
label.fl{display:flex;flex-direction:column;gap:4px;font-size:13px;color:var(--muted);font-weight:500}
label.blk{display:block;margin:0 0 12px;font-size:13px;color:var(--muted);font-weight:500}label.blk>br{display:none}label.blk>input,label.blk>select{display:block;margin-top:4px}
input,select,button,textarea{font:inherit;font-size:16px;color:var(--text)}
input:not([type=checkbox]),select,textarea{width:100%;padding:9px 11px;border:1px solid var(--line);border-radius:10px;background:var(--card);min-height:42px}
input:focus,select:focus,textarea:focus{outline:2px solid var(--accent);outline-offset:-1px}
.chk{display:flex;align-items:center;gap:8px;min-height:42px;font-size:14px}input[type=checkbox]{width:18px;height:18px}
button{padding:9px 18px;border:1px solid transparent;border-radius:10px;background:var(--primary);color:var(--on-primary);font-size:15px;font-weight:600;line-height:1.5;cursor:pointer;min-height:42px}
button:hover{filter:brightness(1.08)}button.sec{background:var(--card);color:var(--text);border-color:var(--line)}button.sec:hover{background:var(--bg);filter:none}button.danger{background:#d92d20}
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
a.btn{display:inline-flex;align-items:center;justify-content:center;padding:9px 18px;border:1px solid transparent;border-radius:10px;font-size:15px;line-height:1.5;background:var(--primary);color:var(--on-primary);font-weight:600;min-height:42px}
a.btn.sec{background:var(--card);color:var(--text);border-color:var(--line)}a.btn.sec:hover{background:var(--bg);filter:none}a.btn:hover{text-decoration:none;filter:brightness(1.08)}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(440px,100%),1fr));gap:0 16px}
form.fx,div.fx{display:flex;align-items:center;gap:10px;padding:10px 0;border-bottom:1px solid var(--line);margin:0}form.fx:last-child,div.fx:last-child{border:0}
.fxt{flex:1;min-width:0}.fxt .muted{font-size:13px}input.fxi,select.fxi{width:150px;flex:none}
.mlist{display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:8px}
a.mrow{display:flex;align-items:center;gap:10px;padding:10px 12px;border:1px solid var(--line);border-radius:10px;color:var(--text)}
a.mrow:hover{text-decoration:none;background:var(--bg)}a.mrow .muted{flex:1;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.m .t a{color:var(--text)}
details.card>summary{cursor:pointer;list-style-position:inside}details.card[open]>summary{margin-bottom:6px}
/* medium widths (laptops, tablets): tighter header so the search box isn't squeezed; below 1080px it gets its own row */
@media (max-width:1180px) and (min-width:761px){.hbar{gap:12px}nav a{padding:8px 9px}}
@media (max-width:1080px) and (min-width:761px){.hbar{flex-wrap:wrap;row-gap:8px}form.search{order:9;flex:1 1 100%;margin-left:0}}
@media (max-width:760px){
 .hbar{padding:10px 14px}main{padding:14px 12px 96px}h1{font-size:21px}
 nav{position:fixed;bottom:0;left:0;right:0;background:var(--card);border-top:1px solid var(--line);justify-content:space-around;padding:6px 4px calc(6px + env(safe-area-inset-bottom));gap:0}
 html,body{overflow-x:hidden}main{overflow-wrap:anywhere}
 /* hub 2.61.2: 'anywhere' lets a table column shrink to one letter (Uninstall, off on purpose? stacked letter by letter).
    Cells only break long words when the column can't grow; words never split mid-word, wide tables scroll in .tw. */
 td,th{overflow-wrap:break-word}td button,td a.btn,td .badge,td a.badge{white-space:nowrap}
 .tw:has(>table.stack){margin:0}table.stack,table.stack tbody{display:block}table.stack tr.h,table.stack tr:has(>th){display:none}
 table.stack tr{display:flex;flex-wrap:wrap;align-items:flex-end;gap:6px 16px;padding:10px 4px;border-bottom:1px solid var(--line)}
 table.stack tr:last-child{border-bottom:0}table.stack td{display:block;padding:0;border:0;min-width:0}
 table.stack td:first-child{flex:1 1 100%}table.stack td:last-child:not([data-l]){margin-left:auto}table.stack td:empty{display:none}
 table.stack td[data-l]::before{content:attr(data-l);display:block;color:var(--muted);font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.03em}
 nav{width:100vw;box-sizing:border-box}
 nav a{flex-direction:column;gap:2px;font-size:11px;padding:6px 2px;flex:1 1 0;min-width:0;text-align:center;color:var(--muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-weight:500}nav a:hover{background:var(--bg);color:var(--text)}nav a.on{background:var(--accent-soft);color:var(--accent)}nav svg{width:22px;height:22px}
 .card{padding:14px}.kpi .v{font-size:22px}.kpis{grid-template-columns:repeat(2,1fr)}
 form.f{grid-template-columns:1fr!important}form.f button{width:100%}
 form.search{flex:1 1 auto}.brand .ver{display:none}
 form.fx{flex-wrap:wrap}form.fx:has(.fxi) .fxt{flex-basis:100%}input.fxi,select.fxi{flex:1 1 140px;width:auto}
 .mhead .btns{width:100%}.mhead .btns>*{flex:1;justify-content:center;white-space:nowrap;padding-left:10px;padding-right:10px}.mhead .btns button{width:100%}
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
    return names.get(c) or _typed_names().get(c) or (c.upper() if len(c) <= 3 else c.title())


_NAMES = {"at": 0, "names": {}}


def _typed_names():
    """Names typed on Add a customer (hub 2.71.0), read at most every 30 seconds."""
    if time.time() - _NAMES["at"] > 30:
        try:
            import onboard
            _NAMES["names"] = dict(onboard.settings().get("names") or {})
        except Exception:
            _NAMES["names"] = {}
        _NAMES["at"] = time.time()
    return _NAMES["names"]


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


def section(title, n, cards, problems, extra="", key=""):
    """A foldable Overview section: open when something in it needs a look, folded to one line when all is well."""
    state = (f"<span class='badge warn'>{problems} need{'s' if problems == 1 else ''} a look</span>" if problems
             else "<span class='badge ok'>all healthy</span>")
    fid = "fold-" + re.sub(r"[^a-z0-9]+", "-", (key + " " + title).lower()).strip("-")
    return (f"<details class=fold id='{fid}'{' open data-p=1' if problems else ''}><summary><h3 class=sect>{esc(title)} <span class=badge>{n}</span> {state}"
            f"</h3></summary>{extra and '<div class=foldx>' + extra + '</div>'}<div class=grid>{cards}</div></details>")


LFS = 'job="linux",fstype!~"tmpfs|devtmpfs|overlay|squashfs|ramfs|fuse.*|nsfs|efivarfs",mountpoint!~"/boot.*"'


AUTOHEAL_TITLES = {  # fix titles without the machine-specific part
    "restart-service": "Restart a stopped service", "disk-cleanup": "Free up space on the drive",
    "start-vm": "Start the stopped VM", "firewall-on": "Turn the firewall back on",
    "delete-checkpoint": "Delete old VM checkpoints", "remove-local-admin": "Remove the account from local Administrators",
    "repair-disk": "Repair disk errors", "unlock-account": "Unlock the AD account"}


# ------------------------------------------------------------------------------------------- Today (hub 2.39.0)
def _hm(t):
    """A unix time as 'Mon 21:40' (UK), or '21:40' when it's today."""
    d = datetime.fromtimestamp(t, UK)
    return f"{d:%H:%M}" if d.date() == datetime.now(UK).date() else f"{d:%a %H:%M}"


def _dur(secs):
    secs = max(0, int(secs))
    return f"{secs // 60} min" if secs < 3600 else f"{secs / 3600:.1f} h".replace(".0 h", " h")


CRIT_BADGE = " <span class='badge bad'>critical</span>"


def _findings_list(fs):
    tone = {"critical": "bad", "warning": "warn", "info": ""}
    return "".join(f"<div class=alert><span class='badge {tone.get(f['severity'], '')}'>{esc(f['severity'])}</span>"
                   f"<div class=what><b>{esc(f['title'])}</b><div class=muted>{esc(f.get('detail', ''))}</div></div></div>" for f in fs)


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


DURATIONS = [("4", "4 hours"), ("24", "1 day"), ("168", "7 days"), ("720", "30 days"), ("87600", "Permanently")]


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


def table(dd, cols):
    if not dd:
        return "<p class=muted>Nothing notable.</p>"
    head = "<tr><th></th>" + "".join(f"<th>{esc(c.replace('_', ' '))}</th>" for c in cols) + "</tr>"
    rows = "".join("<tr><td>" + esc(k) + "</td>" + "".join(f"<td>{esc(v.get(c, ''))}</td>" for c in cols) + "</tr>"
                   for k, v in dd.items())
    return f"<table>{head}{rows}</table>"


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


def A_CONF():
    import actions
    return actions.CONF_FILE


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
    try:       # hub 2.65.0: Proxmox and Linux hosts can be found too
        import web_linux
        ms = list(ms) + [(c, i) for c, i, _ in web_linux.hosts() if (c, i) not in set(ms)]
    except Exception:
        pass
    if "|" in t:
        return [m for m in ms if f"{m[0]}|{m[1]}".lower() == t]
    exact = [m for m in ms if m[1].split(":")[0].lower() == t or m[1].lower() == t]
    return exact or [m for m in ms if t in m[1].lower()]


def _rustdesk_id(cust, inst):
    try:
        rd = [l.get("id", "") for l, _ in prom(
            f'last_over_time(monitoring_remote_access_info{{customer="{cust.replace(chr(34), "")}",'
            f'instance="{inst.replace(chr(34), "")}",tool="rustdesk"}}[90d])')]
    except Exception:
        rd = []
    return next((i for i in rd if re.fullmatch(r"\d{6,12}", i)), None)


MACHINE_TABS = [("health", "Health"), ("perf", "Performance"), ("fix", "Fix it"), ("space", "Disk space"), ("logs", "Logs"), ("access", "Users & access"), ("activity", "Activity")]


def _off_tag(cust, inst, down, qs):
    """Machine page header (hub 2.55.0): the switched-off setting is one click away, before it's ever off."""
    e = expected_off.get(cust, inst)
    link = f"/machine?m={qs}&tab=fix#switched-off"
    if e and e.get("via"):
        return "" if down else f"<a class='badge mute' href='{link}' title='{esc(expected_off.label(e))}'>follows host {esc(e['via'])}</a>"
    if e:
        return "" if down else f"<a class='badge mute' href='{link}' title='{esc(expected_off.label(e))}'>switched off on purpose</a>"
    return f"<a class='badge mute' href='{link}' title='Mark it if it is turned off regularly, so being off doesn&#39;t alert'>off on purpose?</a>"


def _kpi(label, value, sub="", tone_=""):
    return (f"<div class='kpi {tone_}'><div class=l>{label}</div><div class=v>{value}</div>"
            + (f"<div class=muted style='font-size:12.5px;margin-top:2px'>{sub}</div>" if sub else "") + "</div>")


def _first_val(q):
    try:
        r = prom(q)
        return r[0][1] if r else None
    except Exception:
        return None


def _first(text):
    s = str(text).split(". ")[0].strip()
    return s if s.endswith(".") else s + "."


def _safe_prom(q):
    try:
        return prom(q)
    except Exception:
        return []


def customers():
    import actions as A
    try:
        cs = set(store.read(A.CONF_FILE))
    except Exception:
        cs = set()
    return sorted(cs | {c for c, _ in machines_cached()})


CUST_TABS = [("patch", "Patch nights"), ("network", "Network"), ("security", "Security"), ("pcs", "All PCs"), ("remote", "Remote access"),
             ("agents", "Agents"), ("ad", "Active Directory"), ("reports", "Reports"), ("docs", "Documentation"),
             ("activity", "Activity")]


def _filter_box(ph="Filter by name"):
    return (f"<input class=fxi placeholder='{ph}' style='margin:8px 0;max-width:320px' "
            "oninput=\"var v=this.value.toLowerCase();this.parentNode.querySelectorAll('tr.pr').forEach(function(r){r.style.display=r.dataset.n.indexOf(v)<0?'none':''})\">")


def _power_use(cust):
    try:
        import power
        return power.card(cust, CSRF)
    except Exception:
        logging.exception("power card failed")
        return ""


SET_TABS = [("autoheal", "Auto-heal"), ("ignored", "Ignored alerts"), ("customers", "Customers"), ("health", "Hub health"), ("hub", "Hub upkeep"), ("queries", "Technical queries")]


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
    if b in ("ad", "patch", "agents", "pcs", "remote", "security", "reports", "activity-c", "network"):
        return f"/customer?c={quote(c)}&tab={b}&msg={msg}"
    if b == "overview":
        return f"/?c={quote(c)}&msg={msg}" if c else f"/?msg={msg}"
    if b == "chat":
        return f"/chat?msg={msg}" if msg else "/chat"
    if b == "logs":
        return f"/settings?tab=hub&msg={msg}#logs"
    if b == "phone":
        return f"/settings?tab=hub&phone={quote(m)}&msg={msg}#phones"
    if b in ("settings", "autoheal", "ignored", "hub", "customers"):
        return f"/settings?tab={'health' if b == 'settings' else b}&msg={msg}"
    if "|" in m and b == "space":
        vol = re.sub(r"[^A-Za-z:]", "", q.get("volume", ""))[:2]
        return f"/machine?m={quote(m)}&tab=space" + (f"&vol={vol}" if vol else "") + f"&msg={msg}"
    if "|" in m and b == "firewall":
        return f"/machine?m={quote(m)}&tab=fix&fw=1&msg={msg}#firewall"
    if "|" in m:
        tab = {"admins": "access"}.get(b, b if b in dict(MACHINE_TABS) else "fix")
        return f"/machine?m={quote(m)}&tab={tab}&msg={msg}"
    return f"/?msg={msg}"


# names from the other page modules, imported last so the modules can use each other's functions
from web_actions import (  # noqa: E402
    _live_html,
)
