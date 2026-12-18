"""What's using the space on a Windows drive (hub 2.59.0): a WinDirStat-style breakdown on the machine's Disk space tab.

How it works
* "Scan" (or a low-disk alert firing) copies diskscan.ps1 to C:\\ProgramData\\monitoring\\DiskScan.ps1 on the machine and
  runs it as a SYSTEM scheduled task at low priority, so a big file server can take as long as it needs (the job channel
  and WinRM both stop a single command after about 2 minutes). The script only reads: it walks the drive (not following
  junctions, not counting OneDrive online-only files) and writes diskscan-<drive>.json.
* A hub thread checks back every 15 seconds and, when the file is there, copies it (gzip + base64) into hub.db.
  The previous scan is kept, so the page can say what grew in between.
* suggestions() turns the result into plain advice, with a button where a safe fix exists. Personal files (Downloads,
  Outlook files, profiles) are only pointed out.

State: STATE_DIR/diskscan-<hash>.json (in hub.db) per customer + machine + drive: {cur, prev, running, error}.
"""
import base64
import gzip
import hashlib
import json
import logging
import os
import re
import threading
import time

import actions as A
import store

log = logging.getLogger("diskspace")

HERE = os.path.dirname(os.path.abspath(__file__))
VOLUME_RE = re.compile(r"^[A-Z]:$")
DISK_ALERTS = {"DiskSpaceLow", "DiskSpaceCritical", "DiskWillFillWithin7Days"}
POLL_EVERY = 15             # seconds between "is it done?" checks
MAX_RUN = 65 * 60           # the task's own limit is 1 hour
AUTO_GAP = 6 * 3600         # an alert doesn't start another scan within 6 hours of the last one
GB = 1 << 30
_threads = {}
_lock = threading.Lock()


# ---------------------------------------------------------------- scripts sent to the machine
def scanner():
    with open(os.path.join(HERE, "diskscan.ps1"), encoding="utf-8") as f:
        return f.read()


def _drive(vol):
    vol = (vol or "").strip().upper()
    if not VOLUME_RE.match(vol):
        raise A.ActionError("Pick a drive letter, for example C:.")
    return vol[0]


def task_name(d):
    return f"Monitoring disk scan {d}"


def start_script(vol):
    d = _drive(vol)
    b64 = base64.b64encode(scanner().encode("utf-8")).decode("ascii")
    return (r"""$d = '__D__'; $dir = "$env:ProgramData\monitoring"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
if (-not (Test-Path -LiteralPath "$($d):\")) { throw "There's no drive $($d): on this machine." }
$task = '__TASK__'
$t = Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
if ($t -and $t.State -eq 'Running') { 'RUNNING'; return }
$code = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__B64__'))
[IO.File]::WriteAllText("$dir\DiskScan.ps1", $code, (New-Object Text.UTF8Encoding $true))
Remove-Item "$dir\diskscan-$d.json", "$dir\diskscan-$d.err", "$dir\diskscan-$d.json.tmp" -ErrorAction SilentlyContinue
$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$dir\DiskScan.ps1`" -Drive $d"
$p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Hours 1) -Priority 7 -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $task -Action $a -Principal $p -Settings $s -Force | Out-Null
Start-ScheduledTask -TaskName $task
'STARTED'
""".replace("__D__", d).replace("__TASK__", task_name(d)).replace("__B64__", b64))


def poll_script(vol):
    d = _drive(vol)
    return (r"""$d = '__D__'; $dir = "$env:ProgramData\monitoring"; $out = "$dir\diskscan-$d.json"; $err = "$dir\diskscan-$d.err"
if (Test-Path $err) { 'ERROR ' + (Get-Content $err -Raw); return }
if (Test-Path $out) {
  $b = [IO.File]::ReadAllBytes($out); $ms = New-Object IO.MemoryStream
  $gz = New-Object IO.Compression.GZipStream($ms, [IO.Compression.CompressionMode]::Compress); $gz.Write($b, 0, $b.Length); $gz.Close()
  'RESULT ' + [Convert]::ToBase64String($ms.ToArray()); return }
$t = Get-ScheduledTask -TaskName '__TASK__' -ErrorAction SilentlyContinue
if ($t -and "$($t.State)" -in 'Running', 'Queued') { 'RUNNING'; return }
if ($t) { 'GONE ' + (Get-ScheduledTaskInfo -TaskName '__TASK__').LastTaskResult } else { 'GONE' }
""".replace("__D__", d).replace("__TASK__", task_name(d)))


def preview(vol):
    return ("(copies this read-only script to C:\\ProgramData\\monitoring\\DiskScan.ps1 and runs it as a low-priority SYSTEM "
            f"scheduled task for drive {_drive(vol)}:, then reads diskscan-{_drive(vol)}.json back)\n\n" + scanner())


# ---------------------------------------------------------------- state
def _path(cust, inst, vol):
    key = hashlib.sha1(f"{cust}|{inst}|{vol.upper()}".encode()).hexdigest()[:16]
    return os.path.join(A.STATE_DIR, f"diskscan-{key}.json")


def get(cust, inst, vol):
    """{cur, prev, running, error} for this drive (empty dict if never scanned), plus busy=True while a scan runs."""
    d = store.load(_path(cust, inst, vol), {}) or {}
    r = d.get("running")
    with _lock:
        th = _threads.get((cust, inst, vol.upper()))
    d["busy"] = bool(th and th.is_alive()) or bool(r and time.time() - r.get("at", 0) < MAX_RUN + 120 and not th)
    return d


def _set(cust, inst, vol, fn):
    return store.update(_path(cust, inst, vol), fn, {})


def start(cust, inst, vol, user, auto=False):
    """Starts a scan in the background. Returns a message for the page."""
    vol = vol.strip().upper()
    _drive(vol)
    A.machine_ip(cust, inst)        # checks the name and the exclude list before anything runs
    key = (cust, inst, vol)
    with _lock:
        th = _threads.get(key)
        if th and th.is_alive():
            return f"{vol} on {inst.split(':')[0]} is already being scanned. The result appears here by itself."
        th = threading.Thread(target=_job, args=(cust, inst, vol, user, auto), daemon=True, name=f"diskscan-{inst}-{vol[0]}")
        _threads[key] = th

    def mark(d):
        d.update(running={"at": time.time(), "by": user, "auto": auto}, error=None)
    _set(cust, inst, vol, mark)
    A.audit({"customer": cust, "machine": inst, "action": "disk-scan", "volume": vol, "stage": "requested", "user": user,
             "result": "started by a low-disk alert" if auto else ""})
    th.start()
    return (f"Scanning {vol} on {inst.split(':')[0]}. Most PCs take under a minute; a big file server can take 10 minutes or more. "
            "Nothing is changed or deleted.")


def _job(cust, inst, vol, user, auto):
    try:
        first = A._ps(cust, inst, start_script(vol))
        log.info("disk scan %s %s %s: %s", cust, inst, vol, first[:40])
        deadline, gone, fails = time.time() + MAX_RUN, 0, 0
        while True:
            if time.time() > deadline:
                raise A.ActionError("The scan didn't finish within an hour.")
            time.sleep(POLL_EVERY)
            try:
                r = A._ps(cust, inst, poll_script(vol)).strip()
                fails = 0
            except Exception as e:
                fails += 1
                if fails >= 6:
                    raise A.ActionError(f"Lost touch with the machine while it was scanning ({e}).")
                continue
            if r.startswith("RESULT "):
                data = json.loads(gzip.decompress(base64.b64decode(r[7:])).decode("utf-8-sig"))
                _save_result(cust, inst, vol, data)
                tr = data.get("scan", {}).get("tree", {})
                A.audit({"customer": cust, "machine": inst, "action": "disk-scan", "volume": vol, "stage": "done", "user": user,
                         "result": f"{vol} scanned in {data.get('secs')} s: {_gb(tr.get('s', 0))} in {tr.get('f', 0):,} files"})
                return
            if r.startswith("ERROR"):
                raise A.ActionError("The scan failed on the machine: " + r[6:].strip()[:400])
            if r.startswith("GONE"):
                gone += 1
                if gone >= 3:
                    raise A.ActionError("The scan stopped without a result" + (f" (task result {r[5:]})" if r[5:] else "") + ".")
    except Exception as e:
        msg = str(e)[:500]
        log.warning("disk scan %s %s %s failed: %s", cust, inst, vol, msg)
        _set(cust, inst, vol, lambda d: d.update(error=msg, err_at=time.time()))
        A.audit({"customer": cust, "machine": inst, "action": "disk-scan", "volume": vol, "stage": "failed", "user": user,
                 "result": msg})
    finally:
        _set(cust, inst, vol, lambda d: d.update(running=None))
        with _lock:
            if _threads.get((cust, inst, vol)) is threading.current_thread():
                _threads.pop((cust, inst, vol), None)


def _save_result(cust, inst, vol, data):
    if not isinstance(data, dict) or not isinstance(data.get("scan", {}).get("tree"), dict):
        raise A.ActionError("The scan's result wasn't readable.")

    def put(d):
        if d.get("cur"):
            d["prev"] = d["cur"]
        d.update(cur=data, error=None)
    _set(cust, inst, vol, put)


def auto_scan(labels):
    """A low-disk alert fired: scan that drive now (read-only), so the breakdown is ready when someone looks.
    Not within 6 hours of the last scan, and never twice at once. Returns True when a scan started."""
    if labels.get("alertname") not in DISK_ALERTS or labels.get("job", "windows") != "windows":
        return False
    cust, inst, vol = labels.get("customer", ""), labels.get("instance", ""), (labels.get("volume") or "").upper()
    if not cust or not inst or not VOLUME_RE.match(vol):
        return False
    d = get(cust, inst, vol)
    last = max((d.get("cur") or {}).get("t", 0), (d.get("running") or {}).get("at", 0), d.get("err_at", 0))
    if d["busy"] or time.time() - last < AUTO_GAP:
        return False
    try:
        start(cust, inst, vol, "hub (low-disk alert)", auto=True)
        return True
    except Exception as e:
        log.info("no automatic disk scan for %s %s: %s", inst, vol, e)
        return False


# ---------------------------------------------------------------- reading a result
def _gb(n):
    n = n or 0
    if n >= 100 * GB:
        return f"{n / GB:.0f} GB"
    if n >= GB:
        return f"{n / GB:.1f} GB"
    if n >= 1 << 20:
        return f"{n / (1 << 20):.0f} MB"
    return f"{n / 1024:.0f} KB"


def size_text(n):
    return _gb(n)


def flatten(tree):
    """{lower-case path: (path, node)} for every node kept in the scan (folders and big files)."""
    out = {}

    def walk(n, p):
        out[p.lower()] = (p, n)
        for c in n.get("c") or []:
            walk(c, p + "\\" + c["n"])
    walk(tree, tree.get("n", ""))
    return out


def find(tree, path):
    """The node at this path (as flatten() spells it), or None."""
    return (flatten(tree).get((path or "").lower()) or (None, None))[1]


def all_files(scan):
    """[(path, size, mtime)] from the biggest-files list and the big files kept in the tree, without repeats."""
    seen = {}
    for f in scan.get("top") or []:
        seen[f["p"].lower()] = (f["p"], f["s"], f.get("m", 0))
    for k, (p, n) in flatten(scan.get("tree") or {}).items():
        if n.get("k") and k not in seen:
            seen[k] = (p, n["s"], n.get("m", 0))
    return sorted(seen.values(), key=lambda x: -x[1])


def unseen(doc):
    """Space in use that the folder scan didn't find: file system tables, shadow copies, folders it couldn't open."""
    used = doc.get("size", 0) - doc.get("free", 0)
    return used - (doc.get("scan", {}).get("tree", {}).get("s", 0))


def growth(prev, cur, limit=8):
    """What grew between two scans: [(path, delta_bytes, now_bytes, new)], most specific folder that explains it."""
    if not prev or not cur:
        return []
    a = {k: n["s"] for k, (_, n) in flatten(prev["scan"]["tree"]).items()}
    b = flatten(cur["scan"]["tree"])
    floor = max(256 << 20, int(cur.get("size", 0) * 0.005))
    delta = {}
    for k, (p, n) in b.items():
        d = n["s"] - a.get(k, 0)
        if d >= floor:
            delta[k] = (p, d, n["s"], k not in a)
    root = cur["scan"]["tree"].get("n", "").lower()
    keep = {}
    for k in sorted(delta, key=lambda k: -k.count("\\")):         # deepest first
        if k == root:
            continue
        below = sum(v[1] for kk, v in keep.items() if kk.startswith(k + "\\"))
        if below >= 0.7 * delta[k][1]:
            continue        # what grew inside it is already listed
        keep[k] = delta[k]
    keep = list(keep.values())
    return sorted(keep, key=lambda x: -x[1])[:limit]


def _ago_days(t):
    return (time.time() - t) / 86400 if t else None


def _away(doc, path, days=30):
    """Days since the owner of this file (C:\\Users\\<name>\\...) last signed in, if over `days` and not signed in now."""
    parts = path.split("\\")
    if len(parts) < 4 or parts[1].lower() != "users":
        return None
    prof = "\\".join(parts[:3]).lower()
    if prof in [x.lower() for x in doc.get("signedin") or []]:
        return None
    last = {k.lower(): v for k, v in (doc.get("profiles") or {}).items()}.get(prof)
    d = _ago_days(last)
    return d if d is not None and d >= days else None


def suggestions(doc, laptop=False):
    """[{size, title, text, path?, fix?: (fix, params, button, confirm?), tone}] largest first."""
    scan = doc.get("scan") or {}
    tree = scan.get("tree") or {}
    if not tree:
        return []
    root = tree.get("n", "")
    flat = flatten(tree)
    drive = doc.get("drive", root)
    sysd = bool(doc.get("sysdrive"))
    out = []

    def node(rel):
        return (flat.get((root + "\\" + rel).lower()) or (None, None))[1]

    def add(size, title, text, path=None, fix=None, tone="mute"):
        out.append({"size": size, "title": title, "text": text, "path": path, "fix": fix, "tone": tone})

    n = node("hiberfil.sys")
    if n and n["s"] >= GB:
        if laptop:
            add(n["s"], "Hibernation file", "Laptops use it to save their work when the battery runs low, so leave it.", root + "\\hiberfil.sys")
        else:
            add(n["s"], "Hibernation file", "Desktops and servers don't need hibernation. Turning it off deletes this file "
                "(and switches off Fast Startup, which also makes restarts cleaner).", root + "\\hiberfil.sys",
                ("hibernate-off", {}, "Turn off", f"Turn off hibernation on this machine? hiberfil.sys is deleted."), "warn")
    n = node("pagefile.sys")
    if n and n["s"] >= 4 * GB:
        add(n["s"], "Page file", "Windows' overflow for memory. Windows sizes it itself; don't delete it. It stays this big if the "
            "machine often runs short of memory (see the Memory and Page file cards on Health).", root + "\\pagefile.sys")
    n = node("$Recycle.Bin")
    if n and n["s"] >= GB:
        add(n["s"], "Recycle Bins", "Files people deleted but are still kept. Emptying removes only items deleted more than "
            "7 days ago, from every user's Recycle Bin on this drive.", root + "\\$Recycle.Bin",
            ("empty-recycle-bin", {"volume": drive}, "Empty", f"Empty items deleted more than 7 days ago from the Recycle Bins on {drive}?"), "warn")
    if sysd:
        n = node("Windows.old")
        if n and n["s"] >= GB:
            add(n["s"], "Previous Windows (Windows.old)", "Left by a Windows upgrade so it can go back. After 10 days Windows "
                "can't go back anyway, so it's safe to remove.", root + "\\Windows.old",
                ("remove-windows-old", {}, "Remove", "Remove Windows.old? You can't go back to the previous Windows version afterwards."), "warn")
        junk = ["Windows\\SoftwareDistribution\\Download", "Windows\\Temp", "ProgramData\\Microsoft\\Windows\\WER",
                "Windows\\Logs\\CBS", "inetpub\\logs",
                "Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\DeliveryOptimization"]
        users = node("Users")
        for u in (users or {}).get("c") or []:
            junk.append(f"Users\\{u['n']}\\AppData\\Local\\Temp")
        found = [(r, node(r)["s"]) for r in junk if node(r)]
        tot = sum(s for _, s in found)
        if tot >= GB:
            nice = {"Download": "Windows Update downloads", "CBS": "Windows update logs", "WER": "error reports",
                    "Temp": "Windows Temp", "logs": "IIS logs", "DeliveryOptimization": "update sharing cache"}
            where = [f"{r.split(chr(92))[1]}'s Temp" if r.startswith("Users") else nice.get(r.split(chr(92))[-1], r)
                     for r, _ in sorted(found, key=lambda x: -x[1])[:5]]
            add(tot, "Temp files, update downloads and old logs", "In " + ", ".join(where) + ". The usual clean-up removes them.",
                None, ("disk-cleanup", {"volume": drive}, "Clean up", None), "warn")
        n = node("Windows\\WinSxS")
        if n and n["s"] >= 8 * GB:
            add(n["s"], "Windows component store (WinSxS)", "Looks bigger than it is: most of its files are the same files as in "
                "System32, counted twice here. Never delete from it by hand; 'Free up disk space' starts Windows' own clean-up of it.",
                root + "\\Windows\\WinSxS")
        n = node("Windows\\Installer")
        if n and n["s"] >= 10 * GB:
            add(n["s"], "Windows Installer cache", "Copies of installers Windows needs to repair or remove programs. Don't delete "
                "from it by hand: programs then can't be updated or removed.", root + "\\Windows\\Installer")
        n = node("Windows\\MEMORY.DMP")
        if n and n["s"] >= GB:
            add(n["s"], "Crash dump (MEMORY.DMP)", "A full memory dump from a blue screen. Once the crash is understood (Health > "
                "Blue screens) it can be deleted by hand.", root + "\\Windows\\MEMORY.DMP")
    # files by kind
    vms = {k.lower(): v for k, v in (doc.get("vms") or {}).items()}
    checkpoints, away = {}, {}
    for p, s, m in all_files(scan):
        low = p.lower()
        ext = low.rsplit(".", 1)[-1] if "." in low.rsplit("\\", 1)[-1] else ""
        age = _ago_days(m)
        if ext == "avhdx" or ext == "avhd":
            vm = vms.get(low) or "a VM"
            checkpoints[vm] = checkpoints.get(vm, 0) + s
        elif ext == "ost" and _away(doc, p) is not None:
            away.setdefault(p.split("\\")[2], [0, _away(doc, p)])[0] += s
        elif ext in ("ost", "pst") and s >= 2 * GB:
            stale = ext == "ost" and age is not None and age > 60     # hub 2.64.1: Outlook hasn't opened it for 2 months
            add(s, f"Outlook {'mailbox cache' if ext == 'ost' else 'archive'}: {p.split(chr(92))[-1]}",
                (f"Not opened for {age:.0f} days, so {p.split(chr(92))[2]} may not use this PC any more (Windows didn't say when "
                 "they last signed in). If they've left, delete the file or remove their profile; the mail is safe on the "
                 "mail server." if stale else
                 "The offline copy of a mailbox. To shrink it, set Outlook's 'Mail to keep offline' to 1 year, or delete the "
                 "file with Outlook closed (it downloads again)." if ext == "ost" else
                 "An Outlook archive: personal mail. Ask the user before moving or deleting it."), p, tone="warn" if stale else "mute")
        elif ext in ("bak", "trn", "tib", "tibx", "vbk", "vib") and s >= GB and (age or 0) > 30:
            add(s, f"Old backup file: {p.split(chr(92))[-1]}", f"Last changed {age:.0f} days ago. Check it's kept somewhere else, "
                "then move or delete it.", p)
        elif ext == "ldf" and s >= 5 * GB:
            add(s, f"SQL transaction log: {p.split(chr(92))[-1]}", "A big log file usually means the database is in Full "
                "recovery and nothing backs the log up. Back up the log (or switch to Simple recovery) and shrink it in SQL.", p)
        elif ext in ("iso", "img") and s >= 2 * GB:
            add(s, f"Disk image: {p.split(chr(92))[-1]}", "An installer or disk image. Usually not needed once it's installed.", p)
        elif ext in ("dmp",) and s >= GB and not low.endswith("\\windows\\memory.dmp"):
            add(s, f"Crash dump: {p.split(chr(92))[-1]}", "A crash dump file. Safe to delete by hand once the crash is understood.", p)
    tot = sum(v[0] for v in away.values())
    if tot >= 256 << 20:
        who = sorted(away.items(), key=lambda x: -x[1][0])
        add(tot, "Outlook caches of people who haven't signed in for 30 days",
            ", ".join(f"{u} ({_gb(v[0])}, {v[1]:.0f} days)" for u, v in who[:6]) + (" and others" if len(who) > 6 else "")
            + ". Their mail is safe on the mail server; Outlook downloads it again if they come back.", None,
            ("clear-outlook-cache", {"days": "30"}, "Clear",
             f"Delete the Outlook cache (.ost) of {len(who)} user{'s' if len(who) != 1 else ''} who haven't signed in for 30 days?"), "warn")
    for vm, s in sorted(checkpoints.items(), key=lambda x: -x[1]):
        if s >= GB:
            add(s, f"Hyper-V checkpoints of {vm}", "Checkpoint disks grow with every change the VM makes. Delete checkpoints "
                "you don't need (Hyper-V Manager, or the button on the hub's 'old checkpoint' alert); Hyper-V merges them back "
                "into the VM's disk.", None, None, "warn")
    # people's folders
    profiles = {k.lower(): v for k, v in (doc.get("profiles") or {}).items()}
    users = node("Users")
    for u in (users or {}).get("c") or []:
        if u.get("k"):
            continue
        path = f"{root}\\Users\\{u['n']}"
        last = profiles.get(path.lower())
        dl = node(f"Users\\{u['n']}\\Downloads")
        if last and _ago_days(last) > 90 and u["s"] >= 2 * GB:
            add(u["s"], f"{u['n']}'s profile, not used for {_ago_days(last):.0f} days", "If they've left, remove the profile "
                "(System > Advanced system settings > User Profiles) after copying anything that's needed.", path)
        elif dl and dl["s"] >= 2 * GB:
            add(dl["s"], f"{u['n']}'s Downloads", "Personal files: ask them to tidy it, or to move what they keep to OneDrive "
                "or a shared drive.", path + "\\Downloads")
    sh = doc.get("shadow") or {}
    if sh.get("used", 0) >= max(10 * GB, 0.05 * doc.get("size", 0)):
        add(sh["used"], "Shadow copies (Previous Versions / restore points)", f"{sh.get('copies', 0)} cop{'ies' if sh.get('copies') != 1 else 'y'} "
            f"of earlier file versions. To cap them, on the machine run: vssadmin resize shadowstorage /for={drive} /on={drive} /maxsize=10%")
    hidden = unseen(doc) - sh.get("used", 0)
    if hidden >= max(2 * GB, 0.05 * doc.get("size", 0)):
        add(hidden, "Space the scan couldn't see", f"In use, but not in any folder the scan could open: file system tables, "
            f"{scan.get('denied', 0)} folder(s) it wasn't allowed into, or files still held open after being deleted. "
            "A restart releases the last kind.")
    return sorted(out, key=lambda x: -x["size"])


# ---------------------------------------------------------------- file types
CATEGORIES = [   # (name, colour, extensions); colours keep white text readable in light and dark mode
    ("Videos", "#7c3aed", "mp4 mkv avi mov wmv m4v mpg mpeg ts vob webm mts"),
    ("Pictures", "#c026d3", "jpg jpeg png gif bmp tif tiff heic raw cr2 nef psd webp svg ico"),
    ("Music", "#db2777", "mp3 wav flac m4a aac wma ogg"),
    ("Documents", "#2563eb", "pdf doc docx xls xlsx xlsm xlsb ppt pptx txt rtf csv odt ods vsd vsdx one dwg dxf"),
    ("Email", "#0e7490", "pst ost msg eml nst"),
    ("VM disks and images", "#b45309", "vhd vhdx avhd avhdx vmdk vdi qcow2 iso img wim esd vmrs vmcx vsv bin"),
    ("Databases and backups", "#15803d", "mdf ldf ndf bak trn db sqlite edb tib tibx vbk vib vrb mdb accdb qbw"),
    ("Archives and installers", "#a16207", "zip 7z rar cab gz tar msi msp msu exe_ appx msix"),
    ("Programs and system", "#475569", "exe dll sys ocx mui cat manifest pyd so drv node jar pak dat"),
    ("Logs, temp and dumps", "#b42318", "log etl tmp dmp evtx old blf txt_ chk"),
]
OTHER = ("Other", "#64748b")
_EXT = {e: (n, c) for n, c, es in CATEGORIES for e in es.split()}


def category(ext):
    return _EXT.get((ext or "").lower(), OTHER)


def by_category(scan):
    out = {}
    for e, (b, n) in (scan.get("ext") or {}).items():
        name, col = category(e)
        x = out.setdefault(name, [0, 0, col])
        x[0] += b
        x[1] += n
    return sorted(((k, v[0], v[1], v[2]) for k, v in out.items()), key=lambda r: -r[1])


# ---------------------------------------------------------------- treemap layout
def squarify(sizes, x, y, w, h):
    """Squarified treemap (Bruls, Huizing, van Wijk 2000). sizes: positive numbers, largest first.
    Returns [(x, y, w, h)] in the same order, filling the rectangle."""
    out = []
    items = [s for s in sizes]
    total = float(sum(items)) or 1.0
    scale = w * h / total
    areas = [s * scale for s in items]
    i = 0
    while i < len(areas):
        short = min(w, h)
        if short <= 0:
            out.extend([(x, y, 0, 0)] * (len(areas) - i))
            break
        row = [areas[i]]
        j = i + 1

        def worst(r):
            s = sum(r)
            if s <= 0:
                return float("inf")
            return max(max(short * short * a / (s * s), (s * s) / (short * short * a)) if a > 0 else float("inf") for a in r)
        while j < len(areas) and worst(row + [areas[j]]) <= worst(row):
            row.append(areas[j])
            j += 1
        s = sum(row)
        if w >= h:      # lay the row down the left side
            rw = s / h if h else 0
            yy = y
            for a in row:
                hh = a / rw if rw else 0
                out.append((x, yy, rw, hh))
                yy += hh
            x, w = x + rw, w - rw
        else:           # lay the row along the top
            rh = s / w if w else 0
            xx = x
            for a in row:
                ww = a / rh if rh else 0
                out.append((xx, y, ww, rh))
                xx += ww
            y, h = y + rh, h - rh
        i = j
    return out
