"""Machine > Performance (hub 2.60.0): CPU, memory, disk and network graphs, live mode and saved recordings.

Part of the web page; the data, the live sampler and the recordings are in perf.py. The graphs are drawn in the browser
(plain SVG, no library) from JSON the page carries, so hovering, the shared crosshair and live updates need no reloads.
"""
import json
import logging
import time
from datetime import datetime
from urllib.parse import quote

import perf as P
from common import esc

RANGE_TABS = [("live", "Live")] + [(k, v[2]) for k, v in P.RANGES.items()]

PERF_CSS = """
.pbar{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin-bottom:14px}
.seg{display:inline-flex;max-width:100%;overflow-x:auto;border:1px solid var(--line);border-radius:10px;overflow:hidden;background:var(--card)}
.seg a{white-space:nowrap;padding:8px 14px;color:var(--muted);font-weight:600;font-size:14px;border-right:1px solid var(--line)}
.seg a:last-child{border-right:0}.seg a.on{background:var(--accent-soft);color:var(--accent)}.seg a:hover{text-decoration:none;color:var(--text)}
.pbar .sp{flex:1}
.pgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(460px,100%),1fr));gap:16px;margin-bottom:16px}
.pchart{margin:0}.pchart h2{display:flex;align-items:baseline;gap:10px;flex-wrap:wrap;margin-bottom:2px}
.pchart .now{font-family:var(--head);font-size:22px;font-weight:700;color:var(--text)}
.pchart .st{font-size:13px;color:var(--muted);margin-bottom:6px}
.pchart .lg{display:flex;gap:14px;font-size:13px;color:var(--muted);margin-bottom:4px;flex-wrap:wrap}
.pchart .lg i{display:inline-block;width:14px;height:3px;border-radius:2px;vertical-align:middle;margin-right:5px}
.pchart .lg i.pk{height:8px;opacity:.35}.pchart .lg i.cmp{background:none!important;border-top:2px dashed;height:0}
svg.pc{width:100%;height:170px;display:block;touch-action:pan-y;cursor:crosshair}
svg.pc .grid{stroke:var(--line);stroke-width:1}svg.pc text{fill:var(--muted);font-size:11px;font-family:inherit}
svg.pc .ln{fill:none;stroke-width:2;stroke-linejoin:round;stroke-linecap:round}
svg.pc .pk{stroke-width:0;opacity:.22}svg.pc .cmp{fill:none;stroke-width:1.5;stroke-dasharray:5 4;opacity:.75}
svg.pc .rs{stroke:var(--muted);stroke-dasharray:2 3}svg.pc .xh{stroke:var(--text);stroke-width:1;opacity:.5}
svg.pc .tip{fill:var(--text);font-size:12px;font-weight:600}svg.pc .tipbg{fill:var(--card);opacity:.92}
svg.pc .pin{stroke:var(--accent);stroke-width:2}
:root{--s1:#257de0;--s2:#f47230}
@media (prefers-color-scheme:dark){:root{--s1:#338ced;--s2:#e76624}}
.livebar{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:14px;font-size:14px}
.dot{width:10px;height:10px;border-radius:50%;background:var(--muted);display:inline-block}
.dot.on{background:var(--ok);box-shadow:0 0 0 0 rgba(18,183,106,.6);animation:pulse 1.6s infinite}
@keyframes pulse{0%{box-shadow:0 0 0 0 rgba(18,183,106,.55)}70%{box-shadow:0 0 0 8px rgba(18,183,106,0)}100%{box-shadow:0 0 0 0 rgba(18,183,106,0)}}
@media (prefers-reduced-motion:reduce){.dot.on{animation:none}}
#pinbox{display:none}#pinbox.on{display:block}
table.procs td.n{font-variant-numeric:tabular-nums;text-align:right;white-space:nowrap}
table.procs .bar{min-width:60px}
@media (min-width:641px){.show-s{display:none}}
@media (max-width:640px){.seg a{padding:8px 10px;font-size:13.5px}.pbar .sp{display:none}}
.savef{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px;align-items:end;margin-top:10px}
"""


def _uk(t):
    from web_core import UK
    return datetime.fromtimestamp(t, UK)


def _pjson(d):
    return json.dumps(d, separators=(",", ":")).replace("</", "<\\/")


def _recordings_card(cust, inst, sel, csrf, open_id=""):
    recs = P.recordings(cust, inst)
    if not recs:
        return ("<div class=card><h2>Saved recordings</h2><p class=muted style='margin:0'>None yet. Press <b>Save</b> above "
                "to keep what the graphs show (for example during a slow spell, or before and after a change). Saved "
                "recordings are kept on the hub, so they stay after the hub's history moves on.</p></div>")
    rows = []
    for r in recs[:50]:
        kind = "live" if r.get("kind") == "live" else dict(RANGE_TABS).get(r.get("kind"), r.get("kind", ""))
        span = f"{_uk(r['start']):%d %b %H:%M} to {_uk(r['end']):%d %b %H:%M}" if r.get("start") else ""
        hl = ' style="background:var(--accent-soft)"' if r['id'] == open_id else ''   # no backslash in f-string (Python 3.11)
        rows.append(
            f"<tr{hl}>"
            f"<td><a href='/machine?m={quote(sel)}&tab=perf&rec={r['id']}'><b>{esc(r['name'])}</b></a>"
            + (f"<div class=muted style='font-size:13px'>{esc(r['note'])}</div>" if r.get("note") else "")
            + f"<div class='muted show-s' style='font-size:12.5px'>{esc(span)}</div></td><td><span class='badge{' ok' if kind == 'live' else ''}'>{esc(kind)}</span></td>"
            f"<td class='muted hide-s'>{esc(span)}</td><td class='hide-s muted'>saved {_uk(r['saved']):%d %b %H:%M}</td>"
            f"<td style='white-space:nowrap'><a class='btn sec' href='/perf-rec.csv?id={r['id']}'>CSV</a> "
            f"<form method=post action=/perf-delete style='display:inline' onsubmit=\"return confirm('Delete this recording?')\">"
            f"<input type=hidden name=csrf value='{csrf}'><input type=hidden name=m value='{esc(sel)}'>"
            f"<input type=hidden name=id value='{r['id']}'><button class=sec title='Delete'>Delete</button></form></td></tr>")
    return (f"<div class=card id=saved><h2>Saved recordings</h2><table>{''.join(rows)}</table>"
            "<p class=muted style='margin-bottom:0'>Open one to see its graphs again, or to lay today's graphs over it "
            "(<b>Compare with now</b>). CSV opens in Excel.</p></div>")


def perf_tab(q, sel, cust, inst, csrf, down=False):
    rec = None
    if q.get("rec"):
        rec = P.get_recording(q["rec"])
        if not rec or rec.get("customer") != cust or rec.get("machine") != inst:
            rec = None
    rng = q.get("r", "1h")
    if rng not in dict(RANGE_TABS):
        rng = "1h"
    if rng == "live" and down:
        rng = "1h"
    base = f"/machine?m={quote(sel)}&tab=perf"
    if rec:
        data = dict(rec, live=False, range="rec")
        seg = (f"<a class='btn sec' href='{base}'>&larr; Back to the graphs</a>"
               f"<span><b>{esc(rec['name'])}</b> <span class=muted>{_uk(rec['start']):%d %b %H:%M} to {_uk(rec['end']):%d %b %H:%M}</span></span>")
        tools = (f"<span class=sp></span><button class=sec id=cmpBtn type=button>Compare with now</button>"
                 f"<a class='btn sec' href='/perf-rec.csv?id={rec['id']}'>Download CSV</a>")
    else:
        try:
            data = P.history(cust, inst, rng, live=(rng == "live"))
        except Exception as e:
            logging.exception("perf history failed")
            return f"<div class='notice err'>Couldn't read the history: {esc(e)}</div>"
        seg = "<div class=seg>" + "".join(
            f"<a href='{base}&r={k}' class='{'on' if k == rng else ''}'>{esc(t)}</a>"
            for k, t in RANGE_TABS if not (k == "live" and down)) + "</div>"
        tools = ("<span class=sp></span><button class=sec id=csvBtn type=button>Download CSV</button>"
                 "<button id=saveBtn type=button>Save</button>")
    h = [f"<style>{PERF_CSS}</style>", f"<div class=pbar>{seg}{tools}</div>"]
    if not rec:
        h.append("<div class=card id=savebox style='display:none'><h2>Save these graphs</h2>"
                 "<p class=muted style='margin:0'>Keeps every point on the graphs and the busiest programs, under a name. "
                 + ("In live mode it saves the last 5 minutes, so save while it's happening." if rng == "live" else "")
                 + "</p><div class=savef><label class=fl>Name<input id=svName maxlength=80 placeholder='e.g. slow after lunch'></label>"
                 "<label class=fl>Note (optional)<input id=svNote maxlength=300 placeholder='what was going on'></label>"
                 "<button id=svGo type=button>Save recording</button></div><p id=svMsg class=muted style='margin:8px 0 0'></p></div>")
    if rng == "live" and not rec:
        h.append("<div class=livebar><span class=dot id=ldot></span><span id=lstat>Starting…</span>"
                 "<button class=sec id=lbtn type=button style='min-height:34px;padding:4px 14px'>Pause</button></div>")
    elif down and not rec:
        h.append("<p class=muted>The machine is offline, so live mode is off. The graphs show what the hub last knew.</p>")
    h.append("<div id=pinbox class='notice'></div><div class=pgrid id=charts></div>")
    procs = ("<div class=card id=procs><h2>Busiest programs <span class=muted style='font-size:14px;font-weight:500' id=procsWhen></span></h2>"
             "<div id=procsBody></div></div>")
    h.append(procs)
    foot = []
    if not rec:
        if rng == "live":
            foot.append("Live: the machine is sampled every second (CPU, memory, disk and network), a few seconds at a time, "
                        "over the job channel or WinRM. It stops by itself after 5 minutes. The grey part on the left is the "
                        "hub's own history.")
        else:
            foot.append(f"From the hub's history: one point every {_step_text(data['step'])}"
                        + (", with the peak in each step shaded behind CPU and memory" if data["step"] >= 300 else "")
                        + ". Hover to read values; click a moment to look back at what was busy then.")
    foot.append("Dotted lines are restarts.")
    h.append(f"<p class=muted>{' '.join(foot)}</p>")
    h.append(_recordings_card(cust, inst, sel, csrf, rec["id"] if rec else ""))
    cfg = {"m": sel, "csrf": csrf, "mode": "rec" if rec else rng,
           "liveMax": P.LIVE_MAX_S, "liveWindow": P.LIVE_WINDOW}
    h.append(f"<script>window.PERF={_pjson(data)};window.PCFG={_pjson(cfg)};</script><script>{PERF_JS}</script>")
    return "".join(h)


def _step_text(s):
    return f"{s} seconds" if s < 60 else f"{s // 60} minute{'s' if s >= 120 else ''}" if s < 3600 else f"{s // 3600} hour{'s' if s >= 7200 else ''}"


PERF_JS = r"""
(function(){
var D=window.PERF,C=window.PCFG,box=document.getElementById('charts'),NS='http://www.w3.org/2000/svg';
var MON=['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
var LIVEKEY={cpu:['cpu',0],mem:['mem',0],dr:['disk',0],dw:['disk',1],busy:['busy',0],nin:['net',0],nout:['net',1]};
var hoverT=null,pinT=null,cmp=null,charts={};
function p2(n){return (n<10?'0':'')+n}
function uk(t){var d=new Date(t*1000);try{var s=d.toLocaleString('en-GB',{timeZone:'Europe/London',hour12:false,year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit'});var m=s.match(/(\d+)\/(\d+)\/(\d+),?\s+(\d+):(\d+):(\d+)/);if(m)return{d:+m[1],mo:+m[2]-1,y:+m[3],h:+m[4],mi:+m[5],s:+m[6]}}catch(e){}return{d:d.getDate(),mo:d.getMonth(),y:d.getFullYear(),h:d.getHours(),mi:d.getMinutes(),s:d.getSeconds()}}
function tfmt(t,span,sec){var u=uk(t),hm=p2(u.h)+':'+p2(u.mi)+(sec?':'+p2(u.s):'');return span>86400*1.5?u.d+' '+MON[u.mo]+(span<=86400*8?' '+hm:''):hm}
function tlong(t){var u=uk(t);return u.d+' '+MON[u.mo]+' '+p2(u.h)+':'+p2(u.mi)+':'+p2(u.s)}
function fmt(v,unit){if(v==null||isNaN(v))return '-';var a=Math.abs(v),s=a>=100?v.toFixed(0):a>=10?v.toFixed(1):a>=1?v.toFixed(1):v.toFixed(2);if(unit==='%'||unit==='°C')s=(a>=10?v.toFixed(0):v.toFixed(1));return s+(unit==='%'?'%':unit==='°C'?'°C':' '+unit)}
function el(n,a,p){var e=document.createElementNS(NS,n);for(var k in a)e.setAttribute(k,a[k]);if(p)p.appendChild(e);return e}
function colour(i,s){return s.cmp?'var(--muted)':i===0?'var(--s1)':'var(--s2)'}
function span(){return D.end-D.start}
function gapLimit(){return D.live?20:Math.max(D.step*2.5,45)}
function valAt(pts,t){if(!pts.length)return null;var lo=0,hi=pts.length-1;if(t<pts[0][0]-gapLimit()||t>pts[hi][0]+gapLimit())return null;while(hi-lo>1){var m=(lo+hi)>>1;if(pts[m][0]<=t)lo=m;else hi=m}var a=pts[lo],b=pts[hi];var p=Math.abs(a[0]-t)<=Math.abs(b[0]-t)?a:b;return Math.abs(p[0]-t)<=gapLimit()?p[1]:null}
function stats(pts){var n=0,s=0,mx=null;for(var i=0;i<pts.length;i++){if(pts[i][0]<D.start)continue;n++;s+=pts[i][1];if(mx==null||pts[i][1]>mx)mx=pts[i][1]}return n?{avg:s/n,max:mx}:null}
function build(){box.innerHTML='';charts={};D.charts.forEach(function(c){
 var card=document.createElement('div');card.className='card pchart';
 card.innerHTML='<h2>'+esc(c.title)+' <span class=now></span></h2><div class=st></div><div class=lg></div>';
 var svg=el('svg',{'class':'pc',role:'img','aria-label':c.title+' graph'},card);box.appendChild(card);
 charts[c.key]={c:c,card:card,svg:svg};
 ['mousemove','touchmove'].forEach(function(ev){svg.addEventListener(ev,function(e){var r=svg.getBoundingClientRect(),x=(e.touches?e.touches[0].clientX:e.clientX)-r.left;hoverT=tAt(x,r.width);overlay()},{passive:true})});
 svg.addEventListener('mouseleave',function(){hoverT=null;overlay()});
 svg.addEventListener('click',function(e){var r=svg.getBoundingClientRect();pinT=tAt(e.clientX-r.left,r.width);overlay();pin()});
});draw()}
var PADL=40,PADR=8,PADT=10,PADB=20;
function tAt(x,w){return D.start+(Math.max(PADL,Math.min(w-PADR,x))-PADL)/(w-PADL-PADR)*span()}
function seriesOf(c){var s=c.series.slice();if(cmp&&cmp[c.key])s=s.concat(cmp[c.key]);return s}
function nice(v){if(v<=1)return 1;var p=Math.pow(10,Math.floor(Math.log10(v))),f=v/p;return (f<=1?1:f<=2?2:f<=2.5?2.5:f<=5?5:10)*p}
function draw(){for(var k in charts){var o=charts[k],c=o.c,svg=o.svg,w=svg.clientWidth||600,h=170;svg.setAttribute('viewBox','0 0 '+w+' '+h);while(svg.firstChild)svg.removeChild(svg.firstChild);
 var S=seriesOf(c),mx=0;S.forEach(function(s){s.pts.forEach(function(p){if(p[0]>=D.start&&p[1]>mx)mx=p[1]})});
 var top=c.max||nice(mx*1.1);o.top=top;
 var X=function(t){return PADL+(t-D.start)/span()*(w-PADL-PADR)},Y=function(v){return PADT+(1-Math.max(0,Math.min(v,top))/top)*(h-PADT-PADB)};o.X=X;o.Y=Y;o.w=w;o.h=h;
 [0,.5,1].forEach(function(f){var y=Y(top*f);el('line',{'class':'grid',x1:PADL,x2:w-PADR,y1:y,y2:y},svg);var t=el('text',{x:PADL-6,y:y+4,'text-anchor':'end'},svg);var av=top*f;t.textContent=(av>=10||av===0?av.toFixed(0):String(+av.toFixed(2)))+(c.unit==='%'?'%':c.unit==='°C'?'°':'')});
 var u=el('text',{x:4,y:PADT+4},svg);u.textContent='';
 var n=w<500?3:5;for(var i=0;i<n;i++){var t=D.start+span()*i/(n-1),tx=el('text',{x:X(t),y:h-5,'text-anchor':i===0?'start':i===n-1?'end':'middle'},svg);tx.textContent=tfmt(t,span(),D.live)}
 if(D.live&&D.liveFrom){var lx=X(D.liveFrom);if(lx>PADL)el('rect',{x:PADL,y:PADT,width:Math.min(lx,w-PADR)-PADL,height:h-PADT-PADB,fill:'var(--bg)',opacity:.7},svg)}
 (D.restarts||[]).forEach(function(t){if(t>=D.start&&t<=D.end){var x=X(t);el('line',{'class':'rs',x1:x,x2:x,y1:PADT,y2:h-PADB},svg)}});
 var lin=0;S.forEach(function(s){var idx=s.peak?0:(s.cmp?s.of:lin++);var segs=[],cur=[],last=null;s.pts.forEach(function(p){if(p[0]<D.start-gapLimit())return;if(last!=null&&p[0]-last>gapLimit()){if(cur.length)segs.push(cur);cur=[]}cur.push(p);last=p[0]});if(cur.length)segs.push(cur);
  segs.forEach(function(sg){if(s.peak){var avg=c.series[0].pts,lo=sg.map(function(p){var v=valAt(avg,p[0]);return [p[0],v==null?p[1]:Math.min(v,p[1])]}).reverse();var d='M'+sg.concat(lo).map(function(p){return X(p[0]).toFixed(1)+','+Y(p[1]).toFixed(1)}).join('L')+'Z';el('path',{'class':'pk',d:d,fill:'var(--s1)'},svg)}
   else if(sg.length===1){el('circle',{cx:X(sg[0][0]),cy:Y(sg[0][1]),r:2.5,fill:s.cmp?'var(--muted)':colour(idx,s)},svg)}
   else el('path',{'class':s.cmp?'cmp':'ln',d:'M'+sg.map(function(p){return X(p[0]).toFixed(1)+','+Y(p[1]).toFixed(1)}).join('L'),stroke:s.cmp?(idx===0?'var(--s1)':'var(--s2)'):colour(idx,s)},svg)})});
 o.ov=el('g',{},svg);
 // header: latest value, average and peak over the range, legend
 var main=c.series.filter(function(s){return !s.peak}),lastv=main.map(function(s){var p=s.pts[s.pts.length-1];return p&&p[0]>=D.end-gapLimit()*2?p[1]:null});
 o.card.querySelector('.now').textContent=C.mode==='rec'?'':main.length>1?main.map(function(s,i){return s.name+' '+fmt(lastv[i],c.unit)}).join(' · '):fmt(lastv[0],c.unit);
 var st=[];main.forEach(function(s){var z=stats(s.pts),pk=c.series.filter(function(x){return x.peak})[0],zp=pk?stats(pk.pts):null;if(z)st.push((main.length>1?s.name+': ':'')+'average '+fmt(z.avg,c.unit)+', highest '+fmt(Math.max(z.max,zp?zp.max:0),c.unit))});
 o.card.querySelector('.st').textContent=st.join(' · ')||'No data for this period.';
 var lg=[];if(main.length>1||S.length>main.length){lin=0;S.forEach(function(s){var idx=s.peak?0:(s.cmp?s.of:lin++);lg.push('<span><i class="'+(s.peak?'pk':s.cmp?'cmp':'')+'" style="'+(s.cmp?'border-color:'+(idx===0?'var(--s1)':'var(--s2)'):'background:'+(s.peak?'var(--s1)':colour(idx,s)))+'"></i>'+(s.peak?'Highest in each '+(D.step>=3600?(D.step/3600)+' h':(D.step/60)+' min'):esc(s.name))+'</span>')})}
 o.card.querySelector('.lg').innerHTML=lg.join('');}
 overlay()}
function overlay(){for(var k in charts){var o=charts[k],g=o.ov;if(!g)continue;while(g.firstChild)g.removeChild(g.firstChild);
 if(pinT!=null){var px=o.X(pinT);el('line',{'class':'pin',x1:px,x2:px,y1:PADT,y2:o.h-PADB},g)}
 if(hoverT==null)continue;var x=o.X(hoverT);el('line',{'class':'xh',x1:x,x2:x,y1:PADT,y2:o.h-PADB},g);
 var lin=0,parts=[];seriesOf(o.c).forEach(function(s){if(s.peak)return;var idx=s.cmp?s.of:lin++;var v=valAt(s.pts,hoverT);if(v!=null){el('circle',{cx:x,cy:o.Y(v),r:3.5,fill:s.cmp?'var(--muted)':colour(idx,s),stroke:'var(--card)','stroke-width':1.5},g)}parts.push((seriesOf(o.c).length>1?s.name+' ':'')+fmt(v,o.c.unit))});
 var txt=tfmt(hoverT,span(),true)+'  '+parts.join('  ');var t=el('text',{'class':'tip',x:0,y:PADT+12},g);t.textContent=txt;var bw=t.getComputedTextLength?t.getComputedTextLength():txt.length*6.5;
 var tx=x+10;if(tx+bw>o.w-PADR)tx=x-10-bw;if(tx<PADL)tx=PADL+2;t.setAttribute('x',tx);var bg=el('rect',{'class':'tipbg',x:tx-4,y:PADT,width:bw+8,height:17,rx:4},g);g.insertBefore(bg,t)}}
function pin(){var pb=document.getElementById('pinbox');if(pinT==null){pb.className='notice';return}
 var parts=[];D.charts.forEach(function(c){c.series.forEach(function(s){if(s.peak)return;var v=valAt(s.pts,pinT);if(v!=null)parts.push(c.title.replace(/ \(.*\)/,'')+(c.series.filter(function(x){return!x.peak}).length>1?' '+s.name.toLowerCase():'')+' '+fmt(v,c.unit))})});
 var h='<b>'+tlong(pinT)+'</b>: '+esc(parts.join(', ')||'no data at that moment')+'.';
 if(C.mode!=='live'){var w=span()>86400*2?'1h':'15m',back=w==='1h'?1800:450,u=uk(pinT-back);
  h+=' <a href="/machine?m='+encodeURIComponent(C.m)+'&tab=health&t='+u.y+'-'+p2(u.mo+1)+'-'+p2(u.d)+'T'+p2(u.h)+':'+p2(u.mi)+'&w='+w+'&ai=1#investigate">Look back at what was busy then</a> ·'}
 h+=' <a href="#" id=unpin>Clear</a>';pb.innerHTML=h;pb.className='notice on';document.getElementById('unpin').onclick=function(e){e.preventDefault();pinT=null;pin();overlay()}}
function bar(v){return '<div class=bar><span style="width:'+Math.max(1,Math.min(100,v)).toFixed(0)+'%"></span></div>'}
function esc(s){return String(s).replace(/[&<>"']/g,function(c){return'&#'+c.charCodeAt(0)+';'})}
function procs(){var b=document.getElementById('procsBody'),w=document.getElementById('procsWhen'),P=D.procs||{};
 if(P.live&&P.live.length){w.textContent=C.mode==='rec'?'(at the end of the recording)':'(the last few seconds)';
  var cores=(D.facts||{}).cores,mem=(D.facts||{}).memGB;b.innerHTML='<table class=procs><tr><th>program</th><th style="text-align:right">CPU</th><th></th><th style="text-align:right">memory</th><th class=hide-s style="text-align:right">copies</th></tr>'+P.live.slice().sort(function(a,b){return b.cpu-a.cpu||b.mem-a.mem}).map(function(p){return '<tr><td>'+esc(p.n)+'</td><td class=n>'+p.cpu.toFixed(1)+'%</td><td style="width:30%">'+bar(p.cpu)+'</td><td class=n>'+p.mem.toFixed(2)+' GB'+(mem?' <span class=muted>('+(100*p.mem/mem).toFixed(0)+'%)</span>':'')+'</td><td class="n hide-s">'+(p.k||1)+'</td></tr>'}).join('')+'</table><p class=muted style="margin-bottom:0">CPU is the share of the whole machine'+(cores?' ('+cores+' threads)':'')+'. Memory is the working set, added up over every copy of the program.</p>';return}
 if((P.cpu&&P.cpu.length)||(P.mem&&P.mem.length)){w.textContent=C.mode==='rec'?'(over the recording)':'(over this period)';
  var t=function(rows,head,f,bf){return '<div><h3 style="margin:4px 0 6px;font-size:15px">'+head+'</h3><table class=procs>'+rows.map(function(p){return '<tr><td>'+esc(p.n)+'</td><td class=n>'+f(p.v)+'</td><td style="width:30%">'+bar(bf(p.v))+'</td></tr>'}).join('')+'</table></div>'};
  var mx=Math.max.apply(null,(P.mem||[]).map(function(p){return p.v}).concat([0.01]));
  b.innerHTML='<div class=grid2>'+(P.cpu&&P.cpu.length?t(P.cpu,'Average CPU',function(v){return v.toFixed(1)+'%'},function(v){return v}):'')+(P.mem&&P.mem.length?t(P.mem,'Most memory at any point',function(v){return v.toFixed(2)+' GB'},function(v){return 100*v/mx}):'')+'</div>';return}
 w.textContent='';b.innerHTML=C.mode==='live'?'<p class=muted style="margin:0">Waiting for the first samples…</p>':'<p class=muted style="margin:0">The hub has no per-program figures for this machine (the agent\'s process collector is off). Live mode shows them.</p>'}
// ---------- live
var L={on:false,until:0,errs:0,busy:false};
function liveStat(t,on){document.getElementById('lstat').innerHTML=t;document.getElementById('ldot').className='dot'+(on?' on':'');document.getElementById('lbtn').textContent=on?'Pause':'Keep watching'}
function addSamples(r){var t0=null;r.samples.forEach(function(s){if(t0==null)t0=s.t;for(var k in LIVEKEY){if(s[k]==null)continue;var m=LIVEKEY[k],c=charts[m[0]];if(!c)continue;var ser=c.c.series[m[1]];if(ser){var pts=ser.pts;while(pts.length&&pts[pts.length-1][0]>=s.t)pts.pop();pts.push([s.t,s[k]])}}});
 if(t0!=null&&!D.liveFrom)D.liveFrom=t0;var last=r.samples.length?r.samples[r.samples.length-1].t:Date.now()/1000;D.end=last;D.start=last-C.liveWindow;
 D.charts.forEach(function(c){c.series.forEach(function(s){while(s.pts.length&&s.pts[0][0]<D.start-60)s.pts.shift()})});
 D.procs={live:r.procs,cpu:[],mem:[]};D.facts={cores:r.cores||(D.facts||{}).cores,memGB:r.memGB||(D.facts||{}).memGB};draw();procs()}
function liveGo(){if(!L.on||L.busy)return;if(Date.now()>L.until){L.on=false;liveStat('Paused after 5 minutes, so a forgotten tab doesn\'t keep the machine busy.',false);return}
 if(document.hidden){setTimeout(liveGo,1000);return}
 L.busy=true;var body=new URLSearchParams({csrf:C.csrf,m:C.m});
 fetch('/perf-live',{method:'POST',body:body,credentials:'same-origin'}).then(function(r){return r.json()}).then(function(r){L.busy=false;
  if(r.error){L.errs++;liveStat('<span class=err>'+esc(r.error)+'</span>'+(L.errs<3?' Trying again…':''),false);if(L.errs<3)setTimeout(liveGo,4000);else L.on=false;return}
  L.errs=0;addSamples(r);var left=Math.max(0,Math.round((L.until-Date.now())/60000));liveStat('Live, sampled every second over '+(r.via==='WinRM'?'':'the ')+esc(r.via==='WinRM'?'WinRM':'job channel')+'. Stops by itself in '+(left<1?'under a minute':left+' min')+'.',true);setTimeout(liveGo,0)})
 .catch(function(e){L.busy=false;L.errs++;liveStat('<span class=err>Lost touch with the hub.</span>',false);if(L.errs<3)setTimeout(liveGo,4000);else L.on=false})}
function liveStart(){L.on=true;L.errs=0;L.until=Date.now()+C.liveMax*1000;liveStat('Asking the machine for samples…',true);liveGo()}
if(C.mode==='live'){document.getElementById('lbtn').onclick=function(){if(L.on){L.on=false;liveStat('Paused.',false)}else liveStart()};liveStart()}
else if(C.mode!=='rec'&&(C.mode==='1h'||C.mode==='6h')){setInterval(function(){if(document.hidden)return;fetch('/perf-data?m='+encodeURIComponent(C.m)+'&r='+C.mode,{credentials:'same-origin'}).then(function(r){return r.json()}).then(function(d){if(d&&d.charts){D=window.PERF=d;draw();procs()}}).catch(function(){})},60000)}
// ---------- save, CSV, compare
function csv(){var cols=[],rows={};D.charts.forEach(function(c){c.series.forEach(function(s){var col=c.title+(c.series.length>1?' - '+s.name:'')+' ('+c.unit+')';cols.push(col);s.pts.forEach(function(p){if(p[0]<D.start)return;(rows[p[0]]=rows[p[0]]||{})[col]=p[1]})})});
 var q=function(s){s=String(s);return /[",\n]/.test(s)?'"'+s.replace(/"/g,'""')+'"':s},out=[['time (UK)','unix time'].concat(cols).map(q).join(',')];
 Object.keys(rows).map(Number).sort(function(a,b){return a-b}).forEach(function(t){var u=uk(t);out.push([u.y+'-'+p2(u.mo+1)+'-'+p2(u.d)+' '+p2(u.h)+':'+p2(u.mi)+':'+p2(u.s),t].concat(cols.map(function(c){return rows[t][c]==null?'':rows[t][c]})).map(q).join(','))});
 var a=document.createElement('a');a.href=URL.createObjectURL(new Blob([out.join('\r\n')],{type:'text/csv'}));a.download=(C.m.split('|')[1]||'machine').split(':')[0]+'-performance.csv';document.body.appendChild(a);a.click();a.remove()}
var cb=document.getElementById('csvBtn');if(cb)cb.onclick=csv;
var sb=document.getElementById('saveBtn');if(sb)sb.onclick=function(){var b=document.getElementById('savebox');b.style.display=b.style.display==='none'?'block':'none';if(b.style.display==='block')document.getElementById('svName').focus()};
var sg=document.getElementById('svGo');if(sg)sg.onclick=function(){var msg=document.getElementById('svMsg');msg.textContent='Saving…';sg.disabled=true;
 var data={charts:D.charts.map(function(c){return{key:c.key,title:c.title,unit:c.unit,max:c.max,series:c.series.map(function(s){return{name:s.name,peak:!!s.peak,pts:s.pts.filter(function(p){return p[0]>=D.start})}})}}),restarts:D.restarts,procs:D.procs,facts:D.facts,live:!!D.live,range:D.range,step:D.live?1:D.step};
 fetch('/perf-save',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify({csrf:C.csrf,m:C.m,name:document.getElementById('svName').value,note:document.getElementById('svNote').value,data:data})})
 .then(function(r){return r.json()}).then(function(r){sg.disabled=false;if(r.error){msg.innerHTML='<span class=err>'+esc(r.error)+'</span>';return}
  msg.innerHTML='Saved as <b>'+esc(r.name)+'</b>. <a href="/machine?m='+encodeURIComponent(C.m)+'&tab=perf&rec='+r.id+'">Open it</a>'+(C.mode==='live'?' (live mode keeps running here)':'')+'.'}).catch(function(){sg.disabled=false;msg.innerHTML='<span class=err>Couldn\'t reach the hub.</span>'})};
var cpb=document.getElementById('cmpBtn');if(cpb)cpb.onclick=function(){if(cmp){cmp=null;cpb.textContent='Compare with now';draw();return}
 cpb.disabled=true;cpb.textContent='Loading…';fetch('/perf-data?m='+encodeURIComponent(C.m)+'&span='+Math.round(D.end-D.start),{credentials:'same-origin'}).then(function(r){return r.json()}).then(function(d){cpb.disabled=false;
  if(!d.charts){cpb.textContent='Compare with now';return}var shift=D.start-d.start;cmp={};d.charts.forEach(function(c){var i=0;cmp[c.key]=c.series.filter(function(s){return!s.peak}).map(function(s){return{name:s.name+' (now)',cmp:true,of:i++,pts:s.pts.map(function(p){return[p[0]+shift,p[1]]})}})});
  cpb.textContent='Hide the comparison';draw()}).catch(function(){cpb.disabled=false;cpb.textContent='Compare with now'})};
var rt;window.addEventListener('resize',function(){clearTimeout(rt);rt=setTimeout(draw,150)});
build();procs();
})();
"""
