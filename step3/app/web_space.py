"""Machine > Disk space (hub 2.59.0): what's using the space on each drive, WinDirStat-style.

Part of the web page; the scan itself, the advice and the treemap layout are in diskspace.py.
"""
import json
import logging
import time
from datetime import datetime
from urllib.parse import quote

import diskspace as D
from common import esc, prom

W = 1000.0      # the treemap is laid out in a 1000 x H box and drawn in percent, so it scales to any screen
H = 440.0


def _when(t):
    return datetime.fromtimestamp(t, UK).strftime("%d %b %H:%M") if t else "-"


def _ago_t(t):
    s = max(0, time.time() - (t or 0))
    return "just now" if s < 90 else f"{s / 60:.0f} min ago" if s < 3600 else f"{s / 3600:.0f} h ago" if s < 86400 else f"{s / 86400:.0f} days ago"


def _vols(cust, inst):
    try:
        size = {l["volume"]: v for l, v in prom(f'windows_logical_disk_size_bytes{{customer="{cust}",instance="{inst}",{HV}}}')}
        free = {l["volume"]: v for l, v in prom(f'windows_logical_disk_free_bytes{{customer="{cust}",instance="{inst}",{HV}}}')}
    except Exception:
        size, free = {}, {}
    return sorted(((v, size[v], free.get(v)) for v in size if D.VOLUME_RE.match(v.upper())), key=lambda x: x[0])


def _laptop(cust, inst):
    try:
        return any(v == 1 for _, v in prom(f'max(last_over_time(monitoring_is_laptop{{customer="{cust}",instance="{inst}"}}[2d]))'))
    except Exception:
        return False


def _link(sel, vol, path=None):
    return f"/machine?m={quote(sel)}&tab=space&vol={quote(vol)}" + (f"&p={quote(path)}" if path else "")


def _scan_form(hid, vol, label, primary=False):
    return (f"<form method=post action=/actions/diskscan>{hid}<input type=hidden name=back value=space>"
            f"<input type=hidden name=volume value='{esc(vol)}'><button{'' if primary else ' class=sec'}>{esc(label)}</button></form>")


def space_tab(q, sel, cust, inst, hid, down=False):
    vols = _vols(cust, inst)
    names = [v for v, _, _ in vols]
    vol = (q.get("vol") or "").upper()
    states = {v: D.get(cust, inst, v) for v in names}
    if vol and vol not in states and D.VOLUME_RE.match(vol):
        states[vol] = D.get(cust, inst, vol)
    if vol not in states:      # default: the fullest drive
        vol = max(vols, key=lambda r: 1 - (r[2] or 0) / (r[1] or 1))[0] if vols else ""
    h = ["<div class=card><h2>Drives</h2>"]
    if not vols:
        h.append("<p class=muted>The hub has no drive sizes for this machine yet.</p>")
    for v, size, free in vols:
        st = states[v]
        pct = 100 * (1 - (free or 0) / size) if size else 0
        t = (st.get("cur") or {}).get("t")
        last = ("<span class=muted>scanning now…</span>" if st["busy"] else
                f"<span class=muted>scanned {_ago_t(t)}</span>" if t else "<span class=muted>not scanned yet</span>")
        h.append(f"<div class='drv{' on' if v == vol else ''}'><b><a href='{_link(sel, v)}'>{esc(v)}</a></b>"
                 f"<div class=track title='{pct:.0f}% used'><span class='{tone(pct, *T_DISK)}' style='width:{max(min(pct, 100), 2):.0f}%'></span></div>"
                 f"<span class='muted hide-s'>{D.size_text(free or 0)} free of {D.size_text(size)}</span><span class=hide-s>{last}</span>"
                 + ("" if st["busy"] or down else _scan_form(hid, v, "Scan again" if t else "Scan")) + "</div>")
    h.append("<p class=muted style='margin-bottom:0'>A scan lists every folder and file on the drive (like WinDirStat) without changing "
             "anything. It runs on the machine as a low-priority background task: most PCs take under a minute, a big file "
             "server 10 minutes or more. The hub also scans a drive by itself when a low disk space alert fires.</p></div>")
    if not vol:
        return "".join(h)
    st = states[vol]
    doc = st.get("cur")
    if st["busy"]:
        r = st.get("running") or {}
        h.append(f"<div class=notice><b>Scanning {esc(vol)}…</b> started {_ago_t(r.get('at'))}"
                 + (" by a low disk space alert" if r.get("auto") else "") + ". This page updates by itself when it's done.</div>"
                 f"""<script>(function(){{var u='/disk-scan-status?m={quote(sel)}&vol={quote(vol)}';
function p(){{fetch(u,{{credentials:'same-origin',cache:'no-store'}}).then(function(r){{return r.text()}}).then(function(t){{
if(t.trim()==='0'){{var l=new URL(location.href);l.searchParams.delete('msg');location.replace(l.toString());}}else setTimeout(p,5000);}})
.catch(function(){{setTimeout(p,10000)}});}}setTimeout(p,5000);}})();</script>""")
    if st.get("error") and (st.get("err_at", 0) > (doc or {}).get("t", 0)):
        h.append(f"<div class='notice err'><b>The last scan of {esc(vol)} didn't work</b> ({_ago_t(st.get('err_at'))}): {esc(st['error'])}</div>")
    if not doc:
        if not st["busy"]:
            h.append(f"<div class='card empty'>{esc(vol)} hasn't been scanned yet.<div style='margin-top:12px;display:flex;justify-content:center'>"
                     f"{'' if down else _scan_form(hid, vol, 'Scan ' + vol + ' now', True)}</div></div>")
        return "".join(h)
    try:
        h.append(_result(q, sel, cust, inst, vol, doc, st.get("prev"), hid))
    except Exception as e:
        logging.exception("disk space page failed")
        h.append(f"<div class='notice err'>Couldn't show the scan: {esc(e)}</div>")
    return "".join(h)


def _result(q, sel, cust, inst, vol, doc, prev, hid):
    scan = doc["scan"]
    tree = scan["tree"]
    used = doc.get("size", 0) - doc.get("free", 0)
    h = [f"<div class=kpis>", kpi("Used when scanned", D.size_text(used)), kpi("Free when scanned", D.size_text(doc.get("free", 0))),
         kpi("Files", f"{tree.get('f', 0):,}"), kpi("Scanned", _ago_t(doc.get("t"))), "</div>",
         f"<p class=muted>Scanned {_when(doc.get('t'))} in {doc.get('secs', 0):.0f} seconds. "
         f"Folders and files of {D.size_text(doc.get('threshold', 0))} or more are shown one by one; smaller ones are added up.</p>"]
    # what you can do
    tips = D.suggestions(doc, _laptop(cust, inst))
    if tips:
        rows, more = [], []
        for i, t in enumerate(tips):
            go = f" <a href='{_link(sel, vol, t['path'])}'>Show</a>" if t.get("path") and D.find(tree, t["path"]) and not D.find(tree, t["path"]).get("k") else ""
            btn = ""
            if t.get("fix"):
                fx, params, label, confirm = t["fix"]
                oc = f' onsubmit="return confirm({_js(confirm)})"' if confirm else ""
                btn = (f"<form method=post action=/actions/fix{oc}>{hid}<input type=hidden name=back value=space><input type=hidden name=fix value={fx}>"
                       + "".join(f"<input type=hidden name={esc(k)} value='{esc(v)}'>" for k, v in params.items())
                       + ("" if "volume" in params else f"<input type=hidden name=volume value='{esc(vol)}'>")
                       + f"<button class=sec>{esc(label)}</button></form>")
            (rows if i < 8 or t.get("fix") else more).append(f"<div class=alert><span class='badge {t['tone']}' style='min-width:74px;text-align:center'>{D.size_text(t['size'])}</span>"
                        f"<div class=what><b>{esc(t['title'])}</b>{go}<div class=muted>{esc(t['text'])}</div></div>{btn}</div>")
        if more:
            rows.append(f"<details><summary class=muted style='cursor:pointer;padding:8px 0'>{len(more)} smaller thing"
                        f"{'s' if len(more) != 1 else ''} to know about</summary>{''.join(more)}</details>")
        h.append("<div class=card><h2>What you can do</h2>" + "".join(rows)
                 + "<p class=muted style='margin-bottom:0'>Buttons only remove things Windows or the hub can safely rebuild or "
                   "that are clearly unused. Personal files are only pointed out. Scan again afterwards to see the difference.</p></div>")
    # what grew
    if prev:
        g = D.growth(prev, doc)
        pu = prev.get("size", 0) - prev.get("free", 0)
        days = (doc.get("t", 0) - prev.get("t", 0)) / 86400
        span = f"{days:.0f} days" if days >= 1.5 else f"{days * 24:.0f} hours"
        head = (f"Since the scan on {_when(prev.get('t'))} ({span} earlier), used space went from {D.size_text(pu)} to "
                f"{D.size_text(used)} ({'+' if used >= pu else '-'}{D.size_text(abs(used - pu))}).")
        body = ("<table><tr><th>folder or file</th><th>grew by</th><th>now</th></tr>" + "".join(
            f"<tr><td style='overflow-wrap:anywhere'>{_plink(sel, vol, tree, p)}{' <span class=badge>new</span>' if new else ''}</td>"
            f"<td style='white-space:nowrap'><b>+{D.size_text(d)}</b></td><td style='white-space:nowrap'>{D.size_text(now)}</td></tr>"
            for p, d, now, new in g) + "</table>") if g else "<p class=muted style='margin-bottom:0'>Nothing grew by a noticeable amount.</p>"
        h.append(f"<div class=card><h2>What grew</h2><p>{esc(head)}</p>{body}</div>")
    # treemap
    path = q.get("p") or tree.get("n", "")
    node = D.find(tree, path)
    if node is None or node.get("k"):
        path, node = tree.get("n", ""), tree
    h.append("<div class=card><h2>What's using the space</h2>" + _crumbs(sel, vol, tree, path) + _treemap(sel, vol, path, node)
             + _legend(node) + _list(sel, vol, path, node, tree) + "</div>")
    # biggest files and kinds of files
    vms = {k.lower(): v for k, v in (doc.get("vms") or {}).items()}
    files = D.all_files(scan)[:25]
    if files:
        h.append("<div class=card><h2>Biggest files</h2><div class=tw><table><tr><th>file</th><th>size</th><th>last changed</th></tr>" + "".join(
            f"<tr><td style='overflow-wrap:anywhere'><span class=sw style='background:{D.category(_ext(p))[1]}'></span><b>{esc(p.rsplit(chr(92), 1)[-1])}</b>"
            + (f" <span class=badge>VM {esc(vms[p.lower()])}</span>" if p.lower() in vms else "")
            + f"<div class=muted>{esc(p.rsplit(chr(92), 1)[0])}</div></td><td style='white-space:nowrap'>{D.size_text(s)}</td>"
            f"<td style='white-space:nowrap' class=muted>{_when(m) if m else '-'}</td></tr>" for p, s, m in files) + "</table></div></div>")
    cats = D.by_category(scan)
    if cats:
        top = max(c[1] for c in cats) or 1
        exts = sorted((scan.get("ext") or {}).items(), key=lambda x: -x[1][0])[:12]
        h.append("<div class=card><h2>Kinds of files</h2><div class=tw><table>" + "".join(
            f"<tr><td style='white-space:nowrap'><span class=sw style='background:{col}'></span>{esc(name)}</td>"
            f"<td style='width:45%'><div class=bar><span style='width:{max(100 * b / top, 1):.0f}%;background:{col}'></span></div></td>"
            f"<td style='white-space:nowrap'>{D.size_text(b)}</td><td class=muted style='white-space:nowrap'>{n:,} files</td></tr>"
            for name, b, n, col in cats) + "</table></div>"
            "<p class=muted style='margin-bottom:0'>Most space by file ending: " + esc(", ".join(
                f".{e or '(none)'} {D.size_text(v[0])}" for e, v in exts)) + "</p></div>")
    denied = scan.get("denied", 0)
    hidden = D.unseen(doc)
    notes = []
    if hidden > 0.02 * doc.get("size", 1):
        notes.append(f"{D.size_text(hidden)} in use isn't in any folder the scan could see (file system tables, shadow copies"
                     + (f", {denied} folder{'s' if denied != 1 else ''} it couldn't open" if denied else "") + ").")
    if scan.get("cloud"):
        notes.append(f"{scan['cloud']:,} OneDrive files are online-only and take no space here, so they aren't counted.")
    notes.append("WinSxS and some Windows folders look bigger than they are: they share files with System32, which a folder scan counts twice.")
    h.append("<p class=muted>" + " ".join(esc(n) for n in notes) + "</p>")
    return "".join(h)


def _ext(p):
    n = p.rsplit("\\", 1)[-1]
    return n.rsplit(".", 1)[-1].lower() if "." in n else ""


def _plink(sel, vol, tree, p):
    n = D.find(tree, p)
    if n is not None and not n.get("k"):
        return f"<a href='{_link(sel, vol, p)}'>{esc(p)}</a>"
    return esc(p)


def _crumbs(sel, vol, tree, path):
    root = tree.get("n", "")
    parts = path[len(root):].strip("\\").split("\\") if path != root else []
    out = [f"<a href='{_link(sel, vol)}'>{esc(root)}</a>"]
    cur = root
    for i, p in enumerate(parts):
        cur += "\\" + p
        out.append(esc(p) if i == len(parts) - 1 else f"<a href='{_link(sel, vol, cur)}'>{esc(p)}</a>")
    return "<div class=crumbs>" + " &rsaquo; ".join(out) + f" <span class=muted>&nbsp;{D.size_text(D.find(tree, path)['s'] if D.find(tree, path) else 0)}</span></div>"


def _rest(node):
    """Space in this folder not in any child shown: its own files plus folders too small to list."""
    return max(0, node.get("s", 0) - sum(c.get("s", 0) for c in node.get("c") or []))


def _pieces(node):
    """[(child or None for 'the rest', size)] largest first, for laying out."""
    out = [(c, c["s"]) for c in node.get("c") or [] if c.get("s", 0) > 0]
    r = _rest(node)
    if r > 0:
        out.append((None, r))
    return sorted(out, key=lambda x: -x[1])


def _colour(n):
    if n is None:
        return "#98a2b3"
    return D.category(n.get("x"))[1]


def _tip(n, size):
    if n is None:
        return f"Files here and smaller folders: {D.size_text(size)}"
    return (f"{n['n']}: {D.size_text(size)}" + ("" if n.get("k") else f", {n.get('f', 0):,} files")
            + f" (mostly {D.category(n.get('x'))[0].lower()})")


def _treemap(sel, vol, path, node):
    pcs = _pieces(node)
    if not pcs:
        return "<div class=empty>This folder is empty.</div>"
    rects = D.squarify([s for _, s in pcs], 0, 0, W, H)
    out = ["<div class=tm>"]
    pct = lambda x, y, w, h: f"left:{100 * x / W:.3f}%;top:{100 * y / H:.3f}%;width:{100 * w / W:.3f}%;height:{100 * h / H:.3f}%"
    for (n, size), (x, y, w, h) in zip(pcs, rects):
        if w < 0.5 or h < 0.5:
            continue
        col = _colour(n)
        drill = n is not None and not n.get("k") and n.get("c")
        href = _link(sel, vol, path + "\\" + n["n"]) if drill else None
        label = ""
        if w > 70 and h > 34:
            label = (f"<span class=tl>{esc(n['n'] if n else 'Smaller items')}<small>{D.size_text(size)}</small></span>")
        inner = []
        if n is not None and n.get("c") and w > 40 and h > 40:      # one level further in, so it looks like the drive
            top = 34 if label else 0
            sub = _pieces(n)
            for (cn, cs), (cx, cy, cw, ch) in zip(sub, D.squarify([s for _, s in sub], 0, 0, w, h - top)):
                if cw < 2 or ch < 2:
                    continue
                inner.append(f"<i style='left:{100 * cx / w:.3f}%;top:{100 * (cy + top) / h:.3f}%;width:{100 * cw / w:.3f}%;"
                             f"height:{100 * ch / h:.3f}%;background-color:{_colour(cn)}'></i>")
        tag = "a" if href else "i"
        out.append(f"<{tag}{f' href={chr(39)}{esc(href)}{chr(39)}' if href else ''} title='{esc(_tip(n, size))}' "
                   f"style='{pct(x, y, w, h)};background-color:{col};pointer-events:auto'>{''.join(inner)}{label}</{tag}>")
    out.append("</div>")
    return "".join(out)


def _legend(node):
    seen = []
    for n, _ in _pieces(node):
        for c in [n] + ((n or {}).get("c") or []):
            name = "Smaller items" if c is None else D.category(c.get("x"))[0]
            col = "#98a2b3" if c is None else D.category(c.get("x"))[1]
            if (name, col) not in seen:
                seen.append((name, col))
    return "<div class=legend>" + "".join(f"<span><span class=sw style='background:{c}'></span>{esc(n)}</span>" for n, c in seen) + \
        "<span>Click a box to look inside it.</span></div>"


def _list(sel, vol, path, node, tree):
    pcs = _pieces(node)[:40]
    tot = node.get("s", 0) or 1
    rows = []
    for n, size in pcs:
        if n is None:
            name = "<span class=muted>Files here and smaller folders</span>"
        elif n.get("k"):
            name = f"{esc(n['n'])} <span class=muted>(file)</span>"
        else:
            name = f"<a href='{_link(sel, vol, path + chr(92) + n['n'])}'>{esc(n['n'])}</a>" if n.get("c") else esc(n["n"])
        rows.append(f"<tr><td style='overflow-wrap:anywhere'><span class=sw style='background:{_colour(n)}'></span>{name}</td>"
                    f"<td style='white-space:nowrap'>{D.size_text(size)}</td>"
                    f"<td class=hide-s style='width:30%'><div class=bar><span style='width:{max(100 * size / tot, 1):.0f}%;background:var(--accent)'></span></div></td>"
                    f"<td class=muted style='white-space:nowrap'>{100 * size / tot:.0f}%</td>"
                    f"<td class='muted hide-s' style='white-space:nowrap'>{'' if n is None or n.get('k') else format(n.get('f', 0), ',') + ' files'}</td></tr>")
    return "<div class=tw><table><tr><th>name</th><th>size</th><th class=hide-s>share</th><th>%</th><th class=hide-s>files</th></tr>" + "".join(rows) + "</table></div>"


# names from the other page modules, imported last so the modules can use each other's functions
from web_core import (  # noqa: E402
    HV, T_DISK, UK, _js, kpi, tone,
)
