"""Disk space tab (hub 2.59.0): the real scanner on a made-up drive, the hub's reading of it, and the page.

python3 step3/tests/test_diskspace.py      (pwsh on PATH or PWSH=/path/to/pwsh for the scanner checks; skipped without)
Sparse files stand in for big ones, so the test uses almost no disk.
"""
import base64
import gzip
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(HERE, "..", "app")
TMP = tempfile.mkdtemp(prefix="diskscan-test-")
os.environ.update(STATE_DIR=os.path.join(TMP, "state"), CONFIG_DIR=os.path.join(TMP, "state"))
os.makedirs(os.environ["STATE_DIR"])
sys.path.insert(0, APP)
PWSH = os.environ.get("PWSH") or shutil.which("pwsh")
GB = 1 << 30
fails = []


def check(ok, what):
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        fails.append(what)


def mk(root, rel, size, mtime=None):
    p = os.path.join(root, *rel.split("/"))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.truncate(size)
    if mtime:
        os.utime(p, (mtime, mtime))


def drive(root):
    mk(root, "hiberfil.sys", 12 * GB)
    mk(root, "pagefile.sys", 8 * GB)
    for i in range(30):
        mk(root, f"Windows/WinSxS/pkg{i}/f.dll", 300 << 20)
    mk(root, "Windows/SoftwareDistribution/Download/x/kb.msu", 2 * GB)
    mk(root, "Windows/Logs/CBS/CBS.log", 900 << 20)
    mk(root, "Windows.old/Windows/big.dll", 14 * GB)
    mk(root, "$Recycle.Bin/S-1-5-21-1/$RABC.zip", 4 * GB)
    mk(root, "Users/bob/Downloads/setup.iso", 6 * GB)
    mk(root, "Users/bob/AppData/Local/Microsoft/Outlook/bob.ost", 11 * GB)
    mk(root, "Users/bob/AppData/Local/Temp/a.tmp", 300 << 20)
    mk(root, "Users/carol/AppData/Local/Microsoft/Outlook/carol@acme.ost", 5 * GB)
    mk(root, "Users/dave/AppData/Local/Microsoft/Outlook/dave@acme.ost", 3 * GB)
    mk(root, "Users/erin/AppData/Local/Microsoft/Outlook/erin@acme.ost", 4 * GB)
    mk(root, "SQL/Sage_log.ldf", 14 * GB)
    mk(root, "Backups/old.bak", 3 * GB, time.time() - 90 * 86400)
    mk(root, "Hyper-V/APP01.vhdx", 40 * GB)
    mk(root, "Hyper-V/APP01_1.avhdx", 9 * GB)
    for i in range(50):
        mk(root, f"Users/alice/Documents/f{i}.docx", 1 << 20)
    os.makedirs(os.path.join(root, "Elsewhere"), exist_ok=True)
    mk(root, "Elsewhere/huge.bin", 50 * GB)
    os.symlink(os.path.join(root, "Elsewhere"), os.path.join(root, "Users", "link"))     # a junction: not followed


def scan(root, out):
    import diskspace as D
    script = os.path.join(TMP, "DiskScan.ps1")
    with open(script, "w") as f:
        f.write(D.scanner())
    r = subprocess.run([PWSH, "-NoProfile", "-File", script, "-Drive", "C", "-OutDir", out, "-Root", root],
                       capture_output=True, text=True, timeout=300)
    if r.returncode:
        raise RuntimeError(r.stdout + r.stderr)
    p = os.path.join(out, "diskscan-C.json")
    with open(p, encoding="utf-8-sig") as f:
        d = json.load(f)

    def fix(n):       # make it look like a Windows drive, as the real script reports it there
        n["n"] = "C:" if n["n"] == root.rstrip("/") else n["n"]
        for c in n.get("c") or []:
            fix(c)
    fix(d["scan"]["tree"])
    for f in d["scan"]["top"]:
        f["p"] = "C:" + f["p"][len(root.rstrip("/")):].replace("/", "\\")
    d.update(size=256 * GB, sysdrive=True, drive="C:", vms={"C:\\Hyper-V\\APP01_1.avhdx": "APP01"},
             profiles={"C:\\Users\\bob": time.time() - 86400, "C:\\Users\\carol": time.time() - 45 * 86400,
                       "C:\\Users\\dave": time.time() - 200 * 86400, "C:\\Users\\erin": time.time() - 99 * 86400},
             signedin=["c:\\users\\erin"])
    d["free"] = d["size"] - d["scan"]["tree"]["s"] - 2 * GB
    with open(p, "w") as f:
        json.dump(d, f)
    return p


def main():
    import diskspace as D
    import fixes

    # treemap layout: fills the box, no overlaps out of bounds
    rects = D.squarify([50, 30, 10, 5, 3, 2], 0, 0, 1000, 440)
    area = sum(w * h for _, _, w, h in rects)
    check(abs(area - 440000) < 1 and all(x >= -0.01 and y >= -0.01 and x + w <= 1000.01 and y + h <= 440.01 for x, y, w, h in rects),
          "squarify fills the whole box and stays inside it")
    check(abs(rects[0][2] * rects[0][3] / 440000 - 0.5) < 0.001, "each box's area matches its share")

    # alert links and the new fixes
    lab = {"alertname": "DiskSpaceLow", "customer": "acme", "instance": "PC1", "volume": "C:"}
    check(any("tab=space&vol=C:" in l for _, l in fixes.alert_extras(lab)), "a low disk alert links to the Disk space tab")
    check(not any("tab=space" in l for _, l in fixes.alert_extras({**lab, "alertname": "MachineDown"})), "other alerts don't")
    check(not D.auto_scan({**lab, "alertname": "MachineDown"}), "only disk alerts start a scan")
    for f in ("empty-recycle-bin", "remove-windows-old", "hibernate-off", "clear-outlook-cache"):
        check(f in fixes.FIXES and fixes.preview(f, {"volume": "D:"}), f"fix {f} exists and has a preview")
    check("AddDays(-60)" in fixes.preview("clear-outlook-cache", {"days": "60"}).replace("$days = 60", "AddDays(-60)")
          and "-Filter *.ost" in fixes.preview("clear-outlook-cache", {}) and ".pst" not in fixes.preview("clear-outlook-cache", {}).split('"Left alone')[0].replace("never .pst", ""),
          "the Outlook cache fix uses the chosen days and only .ost files")
    for bad in ("7", "30; rm", "x"):
        try:
            fixes.preview("clear-outlook-cache", {"days": bad})
            check(False, f"days={bad!r} is refused")
        except Exception:
            check(True, f"days={bad!r} is refused")
    try:
        fixes.preview("empty-recycle-bin", {"volume": "C:; rm"})
        check(False, "a bad drive is refused")
    except Exception:
        check(True, "a bad drive is refused")

    if not PWSH:
        print("SKIP: no pwsh, so the scanner itself isn't run")
    else:
        for name in ("empty-recycle-bin", "remove-windows-old", "hibernate-off", "clear-outlook-cache"):
            p = os.path.join(TMP, name + ".ps1")
            with open(p, "w") as f:
                f.write(fixes.preview(name, {"volume": "C:"}))
        for s, name in ((D.start_script("C:"), "start"), (D.poll_script("C:"), "poll"), (D.scanner(), "scanner")):
            p = os.path.join(TMP, name + ".ps1")
            with open(p, "w") as f:
                f.write(s)
        parse = subprocess.run([PWSH, "-NoProfile", "-Command",
                                "Get-ChildItem '" + TMP + "' -Filter *.ps1 | ForEach-Object { $e = $null; "
                                "[void][Management.Automation.Language.Parser]::ParseFile($_.FullName, [ref]$null, [ref]$e); "
                                "if ($e) { $_.Name + ': ' + $e[0].Message } }"], capture_output=True, text=True)
        check(parse.stdout.strip() == "", "every script sent to the machine parses " + parse.stdout.strip())

        root, out = os.path.join(TMP, "c"), os.path.join(TMP, "pd")
        os.makedirs(out)
        drive(root)
        t0 = time.time()
        p = scan(root, out)
        with open(p) as f:
            doc = json.load(f)
        tree = doc["scan"]["tree"]
        flat = D.flatten(tree)
        check(time.time() - t0 < 120, "the scan finishes quickly")
        check("c:\\elsewhere\\huge.bin" in flat and "c:\\users\\link" not in flat and tree["s"] < 250 * GB,
              "junctions/links are not followed (nothing counted twice)")
        check(doc["scan"]["links"] >= 1, "links are counted as skipped")
        check(flat["c:\\windows\\winsxs"][1]["s"] == 30 * (300 << 20), "folder sizes add up")
        check(doc["scan"]["top"][0]["s"] == 50 * GB, "biggest files are listed, biggest first")
        check(flat["c:\\users"][1].get("x") == "ost", "each folder knows its main kind of file")
        check("c:\\users\\alice\\documents\\f1.docx" not in flat, "small files are added up, not listed")

        # the poll script's gzip+base64 round trip, as the hub reads it
        ps = D.poll_script("C:").replace('"$env:ProgramData\\monitoring"', f"'{out}'").replace("\\diskscan-", "/diskscan-")
        r = subprocess.run([PWSH, "-NoProfile", "-Command", ps], capture_output=True, text=True)
        got = json.loads(gzip.decompress(base64.b64decode(r.stdout.strip()[7:])).decode("utf-8-sig"))
        check(r.stdout.startswith("RESULT ") and got["scan"]["tree"]["s"] == tree["s"], "the result comes back intact")

        tips = {t["title"]: t for t in D.suggestions(doc)}
        want = ["Hibernation file", "Previous Windows (Windows.old)", "Recycle Bins", "Temp files, update downloads and old logs",
                "SQL transaction log: Sage_log.ldf", "Outlook mailbox cache: bob.ost", "Old backup file: old.bak",
                "Hyper-V checkpoints of APP01", "bob's Downloads", "Windows component store (WinSxS)", "Page file"]
        check(all(w in tips for w in want), "suggestions find the usual space hogs: " + ", ".join(w for w in want if w not in tips))
        check(tips["Recycle Bins"]["fix"][0] == "empty-recycle-bin" and tips["Hibernation file"]["fix"][0] == "hibernate-off",
              "safe ones come with a button")
        check(tips["bob's Downloads"]["fix"] is None and tips["Outlook mailbox cache: bob.ost"]["fix"] is None,
              "personal files are only pointed out")
        oc = tips.get("Outlook caches of people who haven't signed in for 30 days") or {}
        check(oc.get("fix", [None])[0] == "clear-outlook-cache" and oc.get("size") == 8 * GB and "carol" in oc.get("text", "")
              and "dave" in oc.get("text", "") and "erin" not in oc.get("text", "") and "bob" not in oc.get("text", ""),
              "Outlook caches of people away 30+ days get one Clear button (not someone signed in now, not recent users)")
        check("Outlook mailbox cache: erin@acme.ost" in tips and "Outlook mailbox cache: carol@acme.ost" not in tips,
              "a signed-in user's cache is still only advice")
        check(D.suggestions(doc, laptop=True) and not any(t["fix"] and t["fix"][0] == "hibernate-off" for t in D.suggestions(doc, laptop=True)),
              "no 'turn off hibernation' on a laptop")

        # what grew
        prev = json.loads(json.dumps(doc))
        prev["t"] -= 3 * 86400
        mk(root, "SQL/Sage_log.ldf", 21 * GB)
        mk(root, "Users/bob/Videos/rec.mp4", 5 * GB)
        with open(scan(root, out)) as f:
            cur = json.load(f)
        g = {p: (d, new) for p, d, _, new in D.growth(prev, cur)}
        check(set(g) == {"C:\\SQL\\Sage_log.ldf", "C:\\Users\\bob\\Videos\\rec.mp4"},
              "what grew names the files, not every folder above them: " + ", ".join(g))
        check(g["C:\\SQL\\Sage_log.ldf"][0] == 7 * GB and g["C:\\Users\\bob\\Videos\\rec.mp4"][1], "with how much, and what's new")

        # the hub side end to end (scan started from the page, result saved, page drawn)
        import actions as A
        import common
        import investigate_web as W

        def fake_ps(c, m, script):
            if "Register-ScheduledTask" in script:
                return "STARTED"
            return "RESULT " + base64.b64encode(gzip.compress(json.dumps(cur).encode())).decode()

        def fake_prom(q, *a):
            if "windows_logical_disk_size_bytes" in q:
                return [({"volume": "C:"}, 256 * GB)]
            if "windows_logical_disk_free_bytes" in q:
                return [({"volume": "C:"}, cur["free"])]
            return []
        A._ps, A.machine_ip, D.POLL_EVERY = fake_ps, (lambda c, m: "10.0.0.5"), 0.05
        W.patch("prom", fake_prom)
        common.prom = fake_prom
        import web_space
        web_space.prom = fake_prom
        msg = D.start("acme", "PC1", "C:", "tester")
        check("Scanning C:" in msg, "Scan starts in the background")
        for _ in range(100):
            if not D.get("acme", "PC1", "C:")["busy"]:
                break
            time.sleep(0.05)
        st = D.get("acme", "PC1", "C:")
        check(st.get("cur", {}).get("scan") and not st.get("error"), "the result is saved")
        check(not D.auto_scan(lab), "an alert right after a scan doesn't scan again")
        html = web_space.space_tab({"vol": "C:"}, "acme|PC1", "acme", "PC1", "<input type=hidden name=csrf value=x>")
        check("class=tm" in html and "What you can do" in html and "Biggest files" in html and "Kinds of files" in html,
              "the tab shows the treemap, suggestions, biggest files and kinds of files")
        html = web_space.space_tab({"vol": "C:", "p": "C:\\Users"}, "acme|PC1", "acme", "PC1", "")
        check("&rsaquo; Users" in html and ">bob<" in html, "clicking a box opens that folder")
        html = web_space.space_tab({"vol": "C:", "p": "C:\\..\\nope"}, "acme|PC1", "acme", "PC1", "")
        check("class=tm" in html, "an unknown folder falls back to the whole drive")

    shutil.rmtree(TMP, ignore_errors=True)
    print("\n" + ("FAILED: " + "; ".join(fails) if fails else "All disk space checks passed."))
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
