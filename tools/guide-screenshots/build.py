import markdown, re
import os, sys
G = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "docs", "guides") + "/"
OUT = sys.argv[1] if len(sys.argv) > 1 else "guides.html"
def md(f):
    s = open(G + f).read()
    s = re.sub(r"^# .*\n", "", s, count=1)
    s = s.replace("](USER-GUIDE.md)", "](#use)").replace("](INSTALL.md)", "](#install)")
    s = s.replace("[INSTALL-GUIDE.md](../../INSTALL-GUIDE.md)", "INSTALL-GUIDE.md in the repository")
    h = markdown.markdown(s, extensions=["tables", "fenced_code", "md_in_html"])
    h = re.sub(r"<h2>(Step \d+[^<]*|\d+\. [^<]*)</h2>", lambda m: "<h2>" + re.sub(r"^(Step \d+|\d+)\.?", r"<span class=n>\1</span>", m.group(1)) + "</h2>", h)
    h = h.replace("<table>", "<div class=scroll><table class=stack>").replace("</table>", "</table></div>")
    h = re.sub(r"<pre><code([^>]*)>", r"<div class=code><button class=copy type=button>Copy</button><pre><code\1>", h).replace("</code></pre>", "</code></pre></div>")
    h = re.sub(r'<p><img alt="([^"]*)" src="([^"]*)" /></p>', r'<figure><img src="\2" alt="\1" loading=lazy><figcaption>\1</figcaption></figure>', h)
    return h
ins, use = md("INSTALL.md"), md("USER-GUIDE.md")
html = f"""<!DOCTYPE html><html lang=en><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>TITT guides</title>
<meta name="claude:search" content="Two illustrated how-to guides for TITT, a self-hosted monitoring hub for small Windows networks: a step-by-step install guide and a day-to-day user guide. Each step has a screenshot of the hub with numbered pink rings on what to click. Like a quick-start manual or getting-started handbook.">
<link rel=preconnect href="https://fonts.googleapis.com"><link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700&family=Space+Grotesk:wght@600;700&family=JetBrains+Mono&display=swap" rel=stylesheet>
<style>
:root{{color-scheme:light dark;--bg:light-dark(#F6F7F9,#0B1220);--card:light-dark(#fff,#131C2E);--ink:light-dark(#101828,#E6EAF0);--mute:light-dark(#475467,#A3AEC2);--line:light-dark(#E4E7EC,#26324A);--teal:#14B8A6;--tealt:light-dark(#0F766E,#5EEAD4);--pink:#E11D74}}
:root[data-theme=light]{{color-scheme:light}}:root[data-theme=dark]{{color-scheme:dark}}
*{{box-sizing:border-box;min-width:0}}
body{{margin:0;background:var(--bg);color:var(--ink);font:16.5px/1.6 Inter,system-ui,sans-serif;overflow-x:clip}}
header{{background:#101828;color:#fff}}
.top{{max-width:1040px;margin:auto;padding:44px 20px 0;display:grid;gap:18px}}
.brand{{display:flex;align-items:center;gap:12px;font:700 20px 'Space Grotesk',sans-serif;letter-spacing:.02em}}
.brand svg{{width:42px;height:42px}}
.top h1{{font:700 clamp(32px,5vw,50px)/1.05 'Space Grotesk',sans-serif;margin:6px 0 0}}
.top p{{color:#B8C2D3;max-width:62ch;margin:0}}
nav{{display:flex;gap:6px;margin-top:10px;flex-wrap:wrap}}
nav a{{color:#fff;text-decoration:none;padding:14px 22px;border-radius:12px 12px 0 0;font-weight:600;background:#1D2939}}
nav a.on{{background:var(--bg);color:var(--ink)}}
main{{max-width:1040px;margin:auto;padding:30px 20px 80px}}
section[hidden]{{display:none}}
h2{{font:700 26px/1.2 'Space Grotesk',sans-serif;margin:56px 0 12px;display:flex;align-items:center;gap:12px}}
h2 .n{{flex:none;background:var(--teal);color:#101828;border-radius:10px;padding:2px 12px;font-size:18px}}
h3{{font-family:'Space Grotesk',sans-serif}}
p,li{{max-width:72ch}}
a{{color:var(--tealt)}}
figure{{margin:20px 0 8px;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:10px;box-shadow:0 6px 24px rgba(16,24,40,.08)}}
figure img{{width:100%;height:auto;display:block;border-radius:8px}}
figure img[src$="phone.png"]{{max-width:300px;margin:auto}}
figure.big{{overflow-x:auto}}figure.big img{{width:1100px;max-width:none}}figure{{cursor:zoom-in}}
figcaption{{font-size:13px;color:var(--mute);padding:8px 4px 0}}
p>img{{display:block;max-width:300px;width:100%;margin:16px auto;border-radius:14px}}
blockquote{{margin:20px 0;padding:14px 18px;background:light-dark(#E6FFFB,#0E2A2A);border-left:5px solid var(--teal);border-radius:10px}}
blockquote p,blockquote ul{{margin:.3em 0}}
.code{{position:relative;margin:14px 0}}
pre{{background:#101828;color:#D1FAE5;padding:18px 20px;border-radius:12px;overflow-x:auto;font:15px/1.5 'JetBrains Mono',monospace;margin:0}}
code{{font-family:'JetBrains Mono',monospace;font-size:.9em;overflow-wrap:anywhere}}
p code,li code,td code{{background:light-dark(#EEF2F6,#1D2939);padding:1px 6px;border-radius:5px}}
.copy{{position:absolute;right:8px;top:8px;background:var(--teal);color:#101828;border:0;border-radius:8px;padding:8px 14px;font:600 14px Inter;cursor:pointer;min-height:36px}}
.scroll{{overflow-x:auto}}
table{{border-collapse:collapse;width:100%;background:var(--card);border-radius:12px;overflow:hidden;border:1px solid var(--line);margin:14px 0}}
th,td{{text-align:left;padding:10px 14px;border-bottom:1px solid var(--line);vertical-align:top}}
th{{background:light-dark(#F2F4F7,#1D2939);font-size:14px}}
hr{{border:0;border-top:1px solid var(--line);margin:40px 0}}
.next{{display:inline-block;margin-top:30px;background:#101828;color:#fff;padding:14px 22px;border-radius:12px;text-decoration:none;font-weight:600}}
@media(max-width:600px){{table{{font-size:13px}}.stack thead{{display:none}}.stack tr{{display:grid;padding-block:10px}}.stack td{{display:flow-root;border:0;padding:3px 10px;padding-inline-start:8em;text-align:start}}.stack td::before{{content:attr(data-l);float:inline-start;width:7.5em;margin-inline-start:-8em;white-space:normal;font-weight:600}}.stack td:empty{{display:none}}h2{{font-size:22px}}}}
</style><script>new MutationObserver(()=>{{for(const c of document.querySelectorAll('.stack td:not([data-l])')){{let i=0,p=c;while(p=p.previousElementSibling)i+=p.colSpan;c.dataset.l=c.closest('table').rows[0].cells[i]?.textContent||''}}}}).observe(document,{{childList:true,subtree:true}})</script></head><body>
<header><div class=top>
<div class=brand><svg viewBox="0 0 64 64"><rect width="64" height="64" rx="15" fill="#14b8a6"/><path d="M12 22H25L28.5 13 33 31 36.5 22H52" fill="none" stroke="#101828" stroke-width="6" stroke-linecap="round" stroke-linejoin="round"/><path d="M32 31V52" stroke="#101828" stroke-width="8" stroke-linecap="round"/></svg>TITT · Tony's IT Tool</div>
<h1 id=title>Set up TITT in 9 steps</h1>
<p id=lede>From nothing to your first customer's PCs on screen in about an hour. Pink numbered rings show what to click.</p>
<nav><a href="#install" id=t-install>Install guide</a><a href="#use" id=t-use>User guide</a></nav>
</div></header>
<main>
<section id=s-install>{ins}<a class=next href="#use">Next: the user guide →</a></section>
<section id=s-use hidden>{use}<a class=next href="#install">← Back to the install guide</a></section>
<p style="color:var(--mute);font-size:13px;margin-top:40px">Screenshots are from the real hub (v2.56.1) with made-up customers. Version-specific details may move slightly in newer versions.</p>
</main>
<script>{{
const T={{install:["Set up TITT in 9 steps","From nothing to your first customer's PCs on screen in about an hour. Pink numbered rings show what to click."],use:["Using TITT day to day","Five minutes a day is enough. TITT watches every machine, fixes the small things by itself, and tells you about the rest."]}};
function show(){{const v=location.hash==="#use"?"use":"install";for(const k of ["install","use"]){{document.getElementById("s-"+k).hidden=k!==v;document.getElementById("t-"+k).classList.toggle("on",k===v)}}document.getElementById("title").textContent=T[v][0];document.getElementById("lede").textContent=T[v][1];}}
addEventListener("hashchange",()=>{{show();scrollTo(0,0)}});show();
for(const f of document.querySelectorAll("figure"))f.addEventListener("click",()=>{{if(innerWidth<900)f.classList.toggle("big")}});
for(const b of document.querySelectorAll(".copy"))b.addEventListener("click",async()=>{{try{{await navigator.clipboard.writeText(b.nextElementSibling.textContent.trim());b.textContent="Copied"}}catch(e){{b.textContent="Select and copy"}}setTimeout(()=>b.textContent="Copy",1800)}});
}}</script></body></html>"""
open(OUT, "w").write(html)
