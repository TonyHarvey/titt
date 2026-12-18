"""Every hub page, as data the TITT app draws with native controls (hub 2.43.0).

The phone app has hand-made screens for Today, Alerts, Machines and a machine. Everything else (customer tabs,
settings, Ask, reports, fix and ignore pages, ...) comes through here, so the app always has every feature the
web page has, the day it ships:

  GET  /api/v1/page?path=/customer?c=bwl&tab=security   -> {"path", "title", "blocks": [...]}
  POST /api/v1/form {"action": "/actions/...", "fields": {...}}  -> runs the form, then returns the page it leads to
  GET  /api/v1/file?path=/reports/file?name=...           -> a download (PDF, markdown, script), as the bytes

How: the request is replayed inside the hub through the web page's own request handler, signed in with the phone's
own session, so the same sign-in, checks, CSRF protection and audit log apply. The HTML in <main> is then turned
into blocks: card, h, p (spans), notice, kpis, tabs, table, form, details, pre. Nothing is sent to other machines.
"""
import io
import re
from email.message import Message
from html.parser import HTMLParser
from urllib.parse import parse_qs, urlencode, urlparse

VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
SKIP = {"script", "style", "svg", "noscript", "template", "head", "canvas", "iframe"}
INLINE = {"a", "b", "strong", "span", "code", "em", "i", "small", "u", "abbr", "time", "kbd", "label", "sup", "sub", "mark", "s"}
FIELD_TAGS = {"input", "select", "textarea", "button"}
# pages that are files rather than pages
FILE_PATHS = ("/reports/file", "/docs.md", "/docs.html", "/hub.crt", "/github/agent.zip", "/onboard/", "/phone-vpn/",
              "/site-join/", "/pc-setup/", "/snapshots/", "/wifi-gpo.ps1", "/perf-rec.csv")
# hub 2.79.0: form parts the web page shows or hides with a script, by the value of another field:
# attribute -> (the field it follows, the values that show it; None = the attribute's own space-separated values)
SHOW_IF = {"data-k": ("kind", None), "data-r": ("remote", ["list"])}
NO_GET = ("/login", "/logout", "/sd/", "/api/", "/site/")
NO_POST = ("/login", "/logout", "/api/", "/actions/hub-upgrade")
MAX_BLOCKS = 1500


# ------------------------------------------------------------------ a small, forgiving DOM
class Node:
    __slots__ = ("tag", "attrs", "kids", "parent")

    def __init__(self, tag, attrs=None, parent=None):
        self.tag, self.attrs, self.kids, self.parent = tag, dict(attrs or {}), [], parent

    def cls(self):
        return set((self.attrs.get("class") or "").split())

    def text(self):
        out = []
        for k in self.kids:
            if isinstance(k, str):
                out.append(k)
            elif k.tag not in SKIP and k.tag not in ("select", "textarea"):
                out.append("\n" if k.tag == "br" else k.text())
        return "".join(out)

    def find_all(self, pred):
        for k in self.kids:
            if isinstance(k, Node):
                if pred(k):
                    yield k
                yield from k.find_all(pred)


class _Builder(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.root = Node("root")
        self.cur = self.root

    def handle_starttag(self, tag, attrs):
        if tag == "p" and self.cur.tag == "p":         # <p> closes an open <p>
            self.cur = self.cur.parent
        if tag in ("li", "option", "tr", "td", "th") and self.cur.tag == tag:
            self.cur = self.cur.parent
        n = Node(tag, attrs, self.cur)
        self.cur.kids.append(n)
        if tag not in VOID:
            self.cur = n

    def handle_startendtag(self, tag, attrs):
        self.cur.kids.append(Node(tag, attrs, self.cur))

    def handle_endtag(self, tag):
        n = self.cur
        while n is not None and n.tag != tag:
            n = n.parent
        if n is not None and n.parent is not None:
            self.cur = n.parent

    def handle_data(self, data):
        self.cur.kids.append(data)


def parse(html):
    b = _Builder()
    b.feed(html)
    b.close()
    return b.root


def main_of(html):
    m = re.search(r"<main>(.*)</main>", html, re.S)
    return m.group(1) if m else html


# ------------------------------------------------------------------ DOM -> blocks
def _clean(t):
    return re.sub(r"[ \t\r\f\v]+", " ", re.sub(r"\s*\n\s*", "\n", t or "")).strip()


def _tone(cls):
    for t in ("bad", "err", "warn", "ok"):
        if t in cls:
            return {"err": "bad"}.get(t, t)
    return ""


def _confirm(n):
    for a in ("onsubmit", "onclick"):
        m = re.search(r"confirm\((['\"])(.*?)\1\)", n.attrs.get(a) or "", re.S)
        if m:
            return m.group(2).replace("\\'", "'").replace("\\n", "\n")
    return n.attrs.get("data-confirm", "")


_COLOUR = re.compile(r"#[0-9A-Fa-f]{3,8}")


def _style_of(n):
    out = {}
    for part in ((n.attrs.get("style") or "") if n is not None else "").split(";"):
        if ":" in part:
            k, v = part.split(":", 1)
            out[k.strip().lower()] = v.strip()
    return out


def _pct(v):
    m = re.fullmatch(r"(-?[0-9.]+)%", (v or "").strip())
    return float(m.group(1)) if m else None


class Conv:
    def __init__(self, root=None):
        self.count = 0
        # controls that belong to a form elsewhere on the page (<select form=ahform>)
        self.outside = {}
        self.lists = {}         # <datalist id=...> -> suggestions for <input list=...> (hub 2.79.0)
        if root is not None:
            for d in root.find_all(lambda x: x.tag == "datalist" and x.attrs.get("id")):
                vals = []
                for o in d.find_all(lambda x: x.tag == "option"):
                    v = o.attrs.get("value") or _clean(o.text())
                    if v and v not in vals:
                        vals.append(v)
                self.lists[d.attrs["id"]] = vals[:300]
            for n in root.find_all(lambda x: x.tag in FIELD_TAGS and x.attrs.get("form")):
                self.outside.setdefault(n.attrs["form"], []).append(n)

    @staticmethod
    def _gap(out, sep):
        """Browsers space side-by-side links, badges and label/value pairs with CSS; plain text needs a real gap."""
        if out and out[-1]["text"] and not out[-1]["text"][-1].isspace() and out[-1]["text"] != "\n":
            out.append({"text": sep})

    # inline content -> spans
    def spans(self, n, style=None, out=None):
        style = dict(style or {})
        out = [] if out is None else out
        if isinstance(n, str):
            if n.strip() or (n and out):
                out.append({"text": n, **style})
            return out
        if n.tag in SKIP:
            return out
        c = n.cls()
        if n.tag == "br":
            out.append({"text": "\n", **style})
            return out
        if n.tag in ("b", "strong", "h3", "h4"):
            style["bold"] = True
        if n.tag in ("code", "kbd") or "mono" in c:
            style["code"] = True
        if n.tag == "a" and n.attrs.get("href"):
            self._gap(out, " · " if out and out[-1].get("href") and "badge" not in c and "badge" not in out[-1] else " ")
            style["href"] = n.attrs["href"]
            if "btn" in c:
                style["button"] = True
        if "sw" in c:       # a colour swatch (Disk space legend and folder list)
            col = _style_of(n).get("background") or _style_of(n).get("background-color") or ""
            if _COLOUR.fullmatch(col):
                self._gap(out, "   ")
                out.append({"text": "\u25a0 ", "color": col})
            return out
        if "badge" in c:
            t = _clean(n.text())
            if t:
                self._gap(out, " ")
                out.append({"text": t, "badge": _tone(c) or "plain", **({"href": n.attrs["href"]} if n.tag == "a" and n.attrs.get("href") else {})})
            return out
        if "muted" in c or n.tag == "small":
            style["muted"] = True
        if "err" in c:
            style["tone"] = "bad"
        if "v" in c:
            self._gap(out, ": ")
        elif out and n.tag in ("span", "div", "b", "strong") and (n.attrs.get("class") or n.tag == "div"):
            self._gap(out, " ")
        for k in n.kids:
            self.spans(k, style, out)
        return out

    @staticmethod
    def tidy(sp):
        out = []
        for s in sp:
            if out and {k: v for k, v in out[-1].items() if k != "text"} == {k: v for k, v in s.items() if k != "text"} and "badge" not in s:
                out[-1]["text"] += s["text"]
            else:
                out.append(dict(s))
        for s in out:
            s["text"] = re.sub(r"[ \t\r\f\v]+", " ", re.sub(r"[ \t]*\n[ \t]*", "\n", s["text"]))
        while out and not out[0]["text"].strip() and "badge" not in out[0]:
            out.pop(0)
        while out and not out[-1]["text"].strip() and "badge" not in out[-1]:
            out.pop()
        if out:
            out[0]["text"] = out[0]["text"].lstrip()
            out[-1]["text"] = out[-1]["text"].rstrip()
        return out

    def is_block(self, n):
        if isinstance(n, str):
            return False
        if n.tag in SKIP:
            return False
        if n.tag in FIELD_TAGS:
            return True
        if n.tag in INLINE:
            c = n.cls()
            # an inline element that holds a block (a form, a table) counts as a block
            return any(self.is_block(k) for k in n.kids if isinstance(k, Node))
        return True

    def blocks(self, n, muted=False):
        """Children of a block container -> blocks."""
        out, run = [], []

        def flush():
            acc = []
            for k in run:
                self.spans(k, None, acc)
            sp = self.tidy(acc)
            if sp:
                if muted:
                    for s in sp:
                        s.setdefault("muted", True)
                out.append({"t": "p", "spans": sp})
            run.clear()
        for k in n.kids:
            if self.is_block(k):
                flush()
                for x in self.block(k):
                    # side-by-side meter rows (CPU, Memory, Disk) become one block of bars
                    if x["t"] == "meters" and out and out[-1]["t"] == "meters":
                        out[-1]["items"].extend(x["items"])
                    elif x["t"] == "table" and out and out[-1]["t"] == "filter":
                        x["filter"] = out.pop()["placeholder"]     # app 1.6.0 draws a filter box over the table
                        out.append(x)
                    else:
                        out.append(x)
            else:
                run.append(k)
        flush()
        return out

    def block(self, n):
        self.count += 1
        if self.count > MAX_BLOCKS or n.tag in SKIP:
            return []
        c, t = n.cls(), n.tag
        if t in ("h1", "h2", "h3", "h4", "h5"):
            sp = self.tidy(self.spans(n))
            return [{"t": "h", "level": int(t[1]), "text": _clean(n.text()), "spans": sp}] if sp else []
        if t == "form":
            return [self.form(n)]
        if t in FIELD_TAGS:      # a lone field outside a form: drawn with the form it belongs to
            if n.attrs.get("form"):
                return []
            if t == "input" and "querySelectorAll('tr.pr')" in (n.attrs.get("oninput") or ""):
                return [{"t": "filter", "placeholder": n.attrs.get("placeholder") or "Filter"}]
            txt = _clean(n.text())
            return [{"t": "p", "spans": [{"text": txt, "muted": True}]}] if txt and t == "button" else []
        if t == "table":
            return [self.table(n)]
        if t == "pre":
            return [{"t": "pre", "text": n.text().strip("\n")}]
        if t == "hr":
            return [{"t": "hr"}]
        if t in ("ul", "ol"):
            out = []
            for i, li in enumerate(k for k in n.kids if isinstance(k, Node) and k.tag == "li"):
                inner = self.blocks(li)
                if inner and inner[0]["t"] == "p":
                    inner[0]["bullet"] = f"{i + 1}." if t == "ol" else "•"
                out.extend(inner)
            return out
        if t == "details":
            summ = next((k for k in n.kids if isinstance(k, Node) and k.tag == "summary"), None)
            title = _clean(summ.text()) if summ else "More"
            rest = Node("div")
            rest.kids = [k for k in n.kids if k is not summ]
            return [{"t": "details", "title": title, "card": "card" in c, "open": "open" in n.attrs, "blocks": self.blocks(rest)}]
        if "kpis" in c:
            items = []
            for k in n.find_all(lambda x: "kpi" in x.cls()):
                v = next(k.find_all(lambda x: "v" in x.cls()), None)
                lab = next(k.find_all(lambda x: "l" in x.cls()), None)
                sub = next(k.find_all(lambda x: "s" in x.cls() or "sub" in x.cls()), None)
                items.append({"value": _clean(v.text()) if v else "", "label": _clean(lab.text()) if lab else _clean(k.text()),
                              "sub": _clean(sub.text()) if sub else "", "tone": _tone(k.cls())})
            return [{"t": "kpis", "items": items}]
        if c & {"stabs", "subtabs", "tabs"}:
            links = [k for k in n.find_all(lambda x: x.tag == "a" and x.attrs.get("href"))]
            return [{"t": "tabs", "items": [{"label": _clean(a.text()), "href": a.attrs["href"], "on": "on" in a.cls()} for a in links]}]
        if "notice" in c:
            return [{"t": "notice", "tone": "bad" if "err" in c else _tone(c) or "ok", "spans": self.tidy(self.spans(n))}]
        if "card" in c or t == "section":
            kids = self.blocks(n)
            title = None
            if kids and kids[0]["t"] == "h":
                title = kids.pop(0)["text"]
            return [{"t": "card", "title": title, "tone": _tone(c), "blocks": kids}] if kids or title else []
        if "empty" in c:
            txt = _clean(n.text())
            return [{"t": "p", "spans": [{"text": txt, "muted": True}]}] if txt else []
        if "tm" in c:
            return [self.treemap(n)]
        if "track" in c:     # a usage bar (Disk space > Drives)
            sp = next(n.find_all(lambda x: x.tag == "span"), None)
            w = _pct(_style_of(sp).get("width")) if sp is not None else None
            return [{"t": "bar", "pct": w or 0, "tone": _tone(sp.cls()) if sp is not None else "", "label": n.attrs.get("title", "")}]
        if t == "a" and n.attrs.get("href"):
            # a whole tile that is one link (Overview's customer tiles): a card whose "Open" line is the link
            href = n.attrs["href"]
            kids = self.blocks(n)
            opener = next((b for b in kids if b["t"] == "p" and "".join(x["text"] for x in b["spans"]).startswith("Open")), None)
            if opener:
                for x in opener["spans"]:
                    x["href"] = href
            else:
                kids.append({"t": "p", "spans": [{"text": "Open \u2192", "href": href}]})
            title = None
            first = kids[0] if kids and kids[0]["t"] == "p" else None
            if first and first["spans"] and first["spans"][0].get("bold"):
                title = first["spans"].pop(0)["text"].strip()
                first["spans"] = self.tidy(first["spans"])
                if not first["spans"]:
                    kids.pop(0)
            # "href" makes the whole card open the link in app 1.2.2+; the Open line keeps it working in older apps
            return [{"t": "card", "title": title, "tone": _tone(c), "href": href, "blocks": kids}]
        if "meter" in c:
            lab = next(n.find_all(lambda x: "l" in x.cls()), None)
            val = next(n.find_all(lambda x: "n" in x.cls()), None)
            bar = next(n.find_all(lambda x: "track" in x.parent.cls() if isinstance(x.parent, Node) else False), None)
            m = re.search(r"width:\s*([\d.]+)%", (bar.attrs.get("style") or "") if bar is not None else "")
            vt = _clean(val.text()) if val is not None else ""
            pct = float(re.sub(r"[^\d.]", "", vt) or 0) if re.search(r"\d", vt) else None
            return [{"t": "meters", "items": [{"label": _clean(lab.text()) if lab is not None else "", "value": vt,
                                               "pct": pct if pct is not None else (float(m.group(1)) if m else None),
                                               "tone": _tone(bar.cls()) if bar is not None else ""}]}]
        if "m" in c and t == "div":
            # a machine card on Overview: its name is the card title and opens the machine, its status sits beside it
            head = next((k for k in n.kids if isinstance(k, Node) and "t" in k.cls()), None)
            name = next(head.find_all(lambda x: x.tag == "a" and x.attrs.get("href")), None) if head is not None else None
            if name is not None:
                st = next(head.find_all(lambda x: "badge" in x.cls()), None)
                rest = Node("div")
                rest.kids = [k for k in n.kids if k is not head]
                return [{"t": "card", "title": _clean(name.text()), "href": name.attrs["href"], "tone": _tone(c),
                         "badge": _clean(st.text()) if st is not None else "", "badgeTone": _tone(st.cls()) if st is not None else "",
                         "compact": True, "blocks": self.blocks(rest)}]
        if "nrow" in c:
            lab = next(n.find_all(lambda x: "l" in x.cls()), None)
            val = next(n.find_all(lambda x: "v" in x.cls()), None)
            if lab is not None and val is not None:
                sp = [{"text": _clean(lab.text()) + ": ", "muted": True}] + self.spans(val, {"bold": True})
                return [{"t": "p", "spans": self.tidy(sp)}]
            return self.blocks(n)
        if "alert" in c or "mrow" in c:
            return [{"t": "row", "blocks": self.blocks(n)}]
        return self.blocks(n, muted="muted" in c)

    def treemap(self, n):
        """Disk space's treemap (absolutely placed boxes in percent) -> boxes the app draws the same way."""
        items = []
        for box in (k for k in n.kids if isinstance(k, Node) and k.tag in ("a", "i")):
            st = _style_of(box)
            x, y, w, h = (_pct(st.get(k)) for k in ("left", "top", "width", "height"))
            if None in (x, y, w, h):
                continue
            lab = next(box.find_all(lambda z: "tl" in z.cls()), None)
            small = next(lab.find_all(lambda z: z.tag == "small"), None) if lab is not None else None
            kids = []
            for i in (k for k in box.kids if isinstance(k, Node) and k.tag == "i"):
                s2 = _style_of(i)
                v = [_pct(s2.get(k)) for k in ("left", "top", "width", "height")]
                if None not in v:
                    kids.append({"x": v[0], "y": v[1], "w": v[2], "h": v[3], "color": s2.get("background-color", "")})
            items.append({"x": x, "y": y, "w": w, "h": h, "color": st.get("background-color", ""),
                          "label": _clean(lab.text()[: len(lab.text()) - len(small.text())]) if lab is not None and small is not None
                          else (_clean(lab.text()) if lab is not None else ""),
                          "size": _clean(small.text()) if small is not None else "", "tip": box.attrs.get("title", ""),
                          "href": box.attrs.get("href") if box.tag == "a" else None, "kids": kids[:60]})
        return {"t": "treemap", "aspect": 0.44, "items": items[:200]}

    def table(self, n):
        head, rows = [], []
        for tr in n.find_all(lambda x: x.tag == "tr"):
            cells = [k for k in tr.kids if isinstance(k, Node) and k.tag in ("td", "th")]
            if cells and all(k.tag == "th" for k in cells) and not rows and not head:
                head = [_clean(k.text()) for k in cells]
                continue
            rows.append([self.blocks(k) for k in cells])
        return {"t": "table", "head": head, "rows": rows[:400]}

    def form(self, f):
        fields, buttons = [], []
        hidden = {}
        seen = set()

        def label_of(ctrl):
            p = ctrl.parent
            while p is not None and p is not f:
                if p.tag == "label":
                    # the label's own words, without the options of a select inside it
                    words = []
                    for k in p.kids:
                        if isinstance(k, str):
                            words.append(k)
                        elif k.tag not in FIELD_TAGS and k.tag not in SKIP:
                            words.append(k.text())
                    return _clean("".join(words))
                p = p.parent
            lid = ctrl.attrs.get("id")
            if lid:
                lab = next(f.find_all(lambda x: x.tag == "label" and x.attrs.get("for") == lid), None)
                if lab:
                    return _clean(lab.text())
            got = ctrl.attrs.get("placeholder") or ctrl.attrs.get("aria-label") or ctrl.attrs.get("title") or ""
            if not got and ctrl.parent is not None:
                # bare words around a box ("Electricity price <input> pence per kWh"): the words before, units after
                kids = ctrl.parent.kids
                i = kids.index(ctrl)
                before = _clean(kids[i - 1]) if i > 0 and isinstance(kids[i - 1], str) else ""
                after = _clean(kids[i + 1]) if i + 1 < len(kids) and isinstance(kids[i + 1], str) else ""
                got = f"{before} ({after})" if before and after else before or after
            return got

        def add(x, show):
            if show:
                x["show"] = show
            fields.append(x)

        def walk(n, parent_show=None):
            for k in n.kids:
                if isinstance(k, str):
                    continue
                if k.tag in SKIP:
                    continue
                show = parent_show
                for a, (fld, vals) in SHOW_IF.items():
                    if k.attrs.get(a) is not None:
                        show = {"field": fld, "values": vals if vals is not None else k.attrs[a].split()}
                if k.tag == "input":
                    typ = (k.attrs.get("type") or "text").lower()
                    name = k.attrs.get("name", "")
                    if typ == "hidden":
                        if name:
                            hidden[name] = k.attrs.get("value", "")
                    elif typ in ("submit", "button", "image"):
                        buttons.append({"label": k.attrs.get("value") or "Submit", "name": name, "value": k.attrs.get("value", ""),
                                        "danger": "danger" in k.cls(), "secondary": "sec" in k.cls(), "confirm": _confirm(k)})
                    elif typ == "radio":
                        grp = next((x for x in fields if x.get("name") == name and x["type"] == "radio"), None)
                        if grp is None:
                            grp = {"type": "radio", "name": name, "label": "", "options": [], "value": ""}
                            add(grp, show)
                        opt = {"value": k.attrs.get("value", "on"), "label": label_of(k)}
                        # a choice drawn as a card (Add a customer's "where"): its bold title, and the rest under it
                        lab = k.parent if k.parent is not None and k.parent.tag == "label" else None
                        b = next(lab.find_all(lambda x: x.tag in ("b", "strong")), None) if lab is not None else None
                        if b is not None:
                            opt["label"] = _clean(b.text())
                            after = b.parent.kids[b.parent.kids.index(b) + 1:]
                            sub = " · ".join(t for t in (_clean(x if isinstance(x, str) else x.text()) for x in after) if t)
                            if sub:
                                opt["sub"] = sub
                        if "disabled" in k.attrs:
                            opt["disabled"] = True
                        grp["options"].append(opt)
                        if "checked" in k.attrs:
                            grp["value"] = k.attrs.get("value", "on")
                    else:
                        x = {"type": typ, "name": name, "label": label_of(k), "value": k.attrs.get("value", ""),
                             "checked": "checked" in k.attrs, "on": k.attrs.get("value", "on"),
                             "placeholder": k.attrs.get("placeholder", ""), "required": "required" in k.attrs,
                             "min": k.attrs.get("min", ""), "max": k.attrs.get("max", "")}
                        if self.lists.get(k.attrs.get("list")):
                            x["suggest"] = self.lists[k.attrs["list"]]
                        add(x, show)
                elif k.tag == "select":
                    opts, val = [], None
                    for o in k.find_all(lambda x: x.tag == "option"):
                        v = o.attrs.get("value", _clean(o.text()))
                        opts.append({"value": v, "label": _clean(o.text())})
                        if "selected" in o.attrs and val is None:
                            val = v
                    add({"type": "select", "name": k.attrs.get("name", ""), "label": label_of(k), "options": opts,
                         "value": val if val is not None else (opts[0]["value"] if opts else ""),
                         "multiple": "multiple" in k.attrs,
                         # a picker that sends its form as soon as it changes (customer pickers): app 1.6.0 does the same
                         "autosubmit": "submit()" in (k.attrs.get("onchange") or "")}, show)
                elif k.tag == "textarea":
                    add({"type": "textarea", "name": k.attrs.get("name", ""), "label": label_of(k), "value": k.text(),
                         "placeholder": k.attrs.get("placeholder", "")}, show)
                elif k.tag == "button":
                    if (k.attrs.get("type") or "submit").lower() != "submit":
                        continue
                    buttons.append({"label": _clean(k.text()) or k.attrs.get("aria-label") or k.attrs.get("title") or "Submit",
                                    "name": k.attrs.get("name", ""), "value": k.attrs.get("value", ""),
                                    "danger": "danger" in k.cls(), "secondary": "sec" in k.cls(), "confirm": _confirm(k)})
                elif k.tag == "label" and any(isinstance(x, Node) and x.tag in FIELD_TAGS for x in k.find_all(lambda x: True)):
                    if any(x.tag == "input" and (x.attrs.get("type") or "").lower() == "radio" for x in k.kids if isinstance(x, Node)):
                        # its words are the option's own label: don't repeat them as text under the choices
                        holder = Node("div")
                        holder.kids = [x for x in k.kids if isinstance(x, Node) and x.tag in FIELD_TAGS]
                        walk(holder, show)
                    else:
                        walk(k, show)
                elif k.tag in ("p", "div", "span", "small", "b", "h3", "h4", "a", "table", "ul", "li", "details", "summary", "pre", "code", "td", "tr", "th", "tbody", "thead", "label", "em", "strong", "fieldset", "legend"):
                    has_field = any(True for _ in k.find_all(lambda x: x.tag in FIELD_TAGS))
                    if has_field:
                        walk(k, show)
                    else:
                        sp = self.tidy(self.spans(k))
                        if sp and id(k) not in seen:
                            seen.add(id(k))
                            add({"type": "info", "spans": sp}, show)
        walk(f)
        for ctrl in self.outside.get(f.attrs.get("id", ""), []):
            holder = Node("div")
            holder.kids = [ctrl]
            walk(holder)
        if not buttons:
            buttons.append({"label": "Submit", "name": "", "value": "", "danger": False, "secondary": False, "confirm": ""})
        hidden.pop("csrf", None)
        return {"t": "form", "action": f.attrs.get("action", ""), "method": (f.attrs.get("method") or "get").lower(),
                "upload": (f.attrs.get("enctype") or "").startswith("multipart"), "hidden": hidden, "fields": fields,
                "buttons": buttons, "confirm": _confirm(f)}


def to_blocks(html):
    root = parse(main_of(html))
    c = Conv(root)
    blocks = c.blocks(root)
    title = next((b["text"] for b in blocks if b["t"] == "h" and b["level"] == 1), "")
    return title, blocks


# ------------------------------------------------------------------ replay a request through the web page
class _Server:
    server_name = "titt-app"
    server_port = 0


def replay(W, token, method, path, body=b"", ctype="application/x-www-form-urlencoded"):
    """Run one request through the hub's own web handler, signed in with the phone's session. Returns (status, headers, body)."""
    h = W.Handler.__new__(W.Handler)
    h.client_address = ("127.0.0.1", 0)
    h.server = _Server()
    h.request_version = "HTTP/1.1"
    h.command = method
    h.path = path
    h.requestline = f"{method} {path} HTTP/1.1"
    h.close_connection = True
    msg = Message()
    msg["Host"] = "localhost"
    msg["Cookie"] = f"hub_session={token}"
    msg["User-Agent"] = "TITT app"
    if method == "POST":
        msg["Content-Type"] = ctype
        msg["Content-Length"] = str(len(body))
    h.headers = msg
    h.rfile = io.BytesIO(body)
    h.wfile = io.BytesIO()
    (h.do_POST if method == "POST" else h.do_GET)()
    raw = h.wfile.getvalue()
    head, _, data = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split()[1]) if lines and len(lines[0].split()) > 1 else 500
    hdrs = {}
    for ln in lines[1:]:
        k, _, v = ln.partition(":")
        hdrs[k.strip().lower()] = v.strip()
    return status, hdrs, data


def _safe_path(p, deny):
    if not p or not p.startswith("/") or p.startswith("//") or "\\" in p or any(p.startswith(d) for d in deny):
        return None
    return p


def _msg(location):
    q = parse_qs(urlparse(location).query)
    return (q.get("msg") or [""])[0]


def page(W, token, path, hops=3):
    path = _safe_path(path, NO_GET)
    if not path:
        return {"error": "That page can't be opened in the app."}
    if any(path.startswith(f) for f in FILE_PATHS):
        return {"path": path, "file": True}
    for _ in range(hops):
        status, hdrs, data = replay(W, token, "GET", path)
        if status in (301, 302, 303, 307, 308) and hdrs.get("location", "").startswith("/"):
            path = hdrs["location"]
            if path.startswith("/login"):
                return {"error": "Signed out. Sign in again.", "status": 401}
            continue
        break
    if status >= 300 and status not in (400, 404, 500):
        return {"error": f"The hub answered {status}.", "status": status}
    ctype = hdrs.get("content-type", "")
    if "text/html" not in ctype:
        return {"path": path, "file": True}
    html = data.decode("utf-8", "replace")
    title, blocks = to_blocks(html)
    out = {"path": path, "title": title, "blocks": blocks, "status": status}
    out.update(_refresh(path, main_of(html)))
    return out


def _refresh(path, html):
    """Pages that update themselves in a browser (a scan, a test or a set-up step running) ask the app to reload them:
    {"refresh": seconds} and, where the page moved on to a new address, {"path": that address} (app 1.6.0 follows it)."""
    if "/disk-scan-status" in html:      # a disk scan is running: the web page polls; the app reloads (app 1.4.0)
        return {"refresh": 8}
    m = re.search(r"var job=(\"[\w-]{8,40}\")", html)
    if m and "/live-result" in html:     # Live check: the page started a job; reloading the same address would start another
        import json
        job = json.loads(m.group(1))
        q = parse_qs(urlparse(path).query)
        q["job"] = [job]
        return {"refresh": 4, "path": urlparse(path).path + "?" + urlencode([(k, v) for k, vs in q.items() for v in vs])}
    m = re.search(r"setTimeout\(function\(\)\{[^}]*location\.reload\(\)\},\s*(\d+)\)", html)
    if m:                                # the network test, Add a customer's progress
        return {"refresh": max(3, int(m.group(1)) // 1000)}
    m = re.search(r"setTimeout\(function\(\)\{location\.href='(/[^']*)'\},\s*(\d+)\)", html)
    if m:                                # Settings > Hub health: the health test is running, then its result opens
        return {"refresh": max(3, int(m.group(2)) // 1000), "next": m.group(1)}
    return {}


def form(W, token, action, fields):
    action = _safe_path(action, NO_POST)
    if not action:
        raise ValueError("That button can't be used from the app.")
    pairs = []
    for k, v in (fields or {}).items():
        if k == "csrf":
            continue
        for x in (v if isinstance(v, list) else [v]):
            pairs.append((str(k)[:80], str(x)[:20000]))
    pairs.append(("csrf", W.CSRF))
    status, hdrs, data = replay(W, token, "POST", action, urlencode(pairs).encode())
    loc = hdrs.get("location", "")
    if status in (301, 302, 303, 307, 308) and loc.startswith("/"):
        if loc.startswith("/login"):
            return {"error": "Signed out. Sign in again.", "status": 401}
        out = page(W, token, loc)
        out["message"] = _msg(loc)
        return out
    if "text/html" in hdrs.get("content-type", ""):
        title, blocks = to_blocks(data.decode("utf-8", "replace"))
        return {"path": action, "title": title, "blocks": blocks, "status": status}
    return {"error": f"The hub answered {status}.", "status": status}


def get_form(W, token, action, fields):
    """A GET form (search, filters, pickers): build the address and open it."""
    action = _safe_path(action or "/", NO_GET) or "/"
    q = urlencode([(k, x) for k, v in (fields or {}).items() for x in (v if isinstance(v, list) else [v])])
    return page(W, token, action + ("&" if "?" in action else "?") + q if q else action)


def file(W, token, path):
    path = _safe_path(path, NO_GET)
    if not path:
        return None
    status, hdrs, data = replay(W, token, "GET", path)
    if status != 200:
        return None
    name = re.search(r'filename="?([^";]+)', hdrs.get("content-disposition", ""))
    return hdrs.get("content-type", "application/octet-stream"), (name.group(1) if name else path.rsplit("/", 1)[-1].split("?")[0] or "file"), data
