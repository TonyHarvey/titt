"""Machine > Performance (hub 2.60.0): history queries, the live sampler's output, saved recordings, CSV and the page.

python3 step3/tests/test_perf.py
pwsh on PATH (or PWSH=...): the live sampler script must parse. On Windows it is also run for real (2 samples).
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(HERE, "..", "app")
TMP = tempfile.mkdtemp(prefix="perf-test-")
os.environ.update(STATE_DIR=os.path.join(TMP, "state"), CONFIG_DIR=os.path.join(TMP, "state"))
os.makedirs(os.environ["STATE_DIR"])
sys.path.insert(0, APP)
PWSH = os.environ.get("PWSH") or shutil.which("pwsh")
fails = []


def check(ok, what):
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        fails.append(what)


def main():
    import actions as A
    import perf as P

    # ---- the live sampler script
    script = P.live_script(2)
    if PWSH:
        r = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-Command",
                            "$e=$null;[void][System.Management.Automation.Language.Parser]::ParseInput([Console]::In.ReadToEnd(),[ref]$null,[ref]$e);"
                            "if($e){$e|%{$_.Message};exit 1}"], input=script, capture_output=True, text=True, timeout=120)
        check(r.returncode == 0, "the live sampler script parses in PowerShell " + (r.stdout + r.stderr).strip()[:200])
        # Get-Counter and Win32_ComputerSystem are Windows-only: stand-ins with the real shapes run the rest of the script
        fake = r"""
function Get-CimInstance { [pscustomobject]@{ TotalPhysicalMemory = 16e9 } }
function Get-Counter { param($Counter, $SampleInterval, $MaxSamples, $ErrorAction)
  foreach ($i in 1..$MaxSamples) {
    $cs = @(
      [pscustomobject]@{ Path = '\\pc1\processor(_total)\% processor time'; InstanceName = '_total'; CookedValue = 20 + $i },
      [pscustomobject]@{ Path = '\\pc1\memory\available bytes'; InstanceName = ''; CookedValue = 4e9 },
      [pscustomobject]@{ Path = '\\pc1\logicaldisk(c:)\disk read bytes/sec'; InstanceName = 'c:'; CookedValue = 2e6 },
      [pscustomobject]@{ Path = '\\pc1\logicaldisk(_total)\disk read bytes/sec'; InstanceName = '_total'; CookedValue = 9e9 },
      [pscustomobject]@{ Path = '\\pc1\logicaldisk(d:)\disk write bytes/sec'; InstanceName = 'd:'; CookedValue = 1e6 },
      [pscustomobject]@{ Path = '\\pc1\logicaldisk(c:)\% idle time'; InstanceName = 'c:'; CookedValue = 70 },
      [pscustomobject]@{ Path = '\\pc1\logicaldisk(d:)\% idle time'; InstanceName = 'd:'; CookedValue = 95 },
      [pscustomobject]@{ Path = '\\pc1\network interface(intel[r] ethernet)\bytes received/sec'; InstanceName = 'intel[r] ethernet'; CookedValue = 1.25e6 },
      [pscustomobject]@{ Path = '\\pc1\network interface(vethernet (default switch))\bytes received/sec'; InstanceName = 'vethernet (default switch)'; CookedValue = 9e9 },
      [pscustomobject]@{ Path = '\\pc1\network interface(intel[r] ethernet)\bytes sent/sec'; InstanceName = 'intel[r] ethernet'; CookedValue = 125000 })
    Start-Sleep -Milliseconds 300
    [pscustomobject]@{ Timestamp = (Get-Date); CounterSamples = $cs }
  }
}
"""
        ps1 = os.path.join(TMP, "sampler.ps1")
        with open(ps1, "w") as f:
            f.write(fake + script)
        r = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-File", ps1], capture_output=True, text=True, timeout=120)
        try:
            d = P.parse_live(r.stdout)
            s0 = d["samples"][0]
            check(len(d["samples"]) == 2 and s0["cpu"] == 21 and s0["mem"] == 75 and s0["dr"] == 2 and s0["dw"] == 1
                  and s0["busy"] == 30 and s0["nin"] == 10 and s0["nout"] == 1,
                  f"the sampler adds drives (not _total), takes the busiest drive and skips virtual network cards {s0}")
            check(len(d["procs"]) > 0 and all(p["cpu"] >= 0 and p["k"] >= 1 for p in d["procs"]), "it lists the busiest programs (real Get-Process)")
        except Exception as e:
            check(False, f"the sampler runs with stand-in counters: {e} {r.stderr[:400]}")
        if os.name == "nt":
            r = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True, text=True, timeout=120)
            try:
                d = P.parse_live(r.stdout)
                check(len(d["samples"]) == 2 and all("cpu" in s and "mem" in s for s in d["samples"]) and d["procs"],
                      "on Windows the sampler returns 2 samples with CPU and memory, and the busiest programs")
            except Exception as e:
                check(False, f"on Windows the sampler runs: {e} {r.stderr[:300]}")
    else:
        print("skip PowerShell checks (no pwsh)")

    # ---- what the sampler sends back
    out = json.dumps({"cores": 8, "memGB": 16.0, "samples": [{"t": 100.0, "cpu": 12.5, "mem": 40, "dr": 1, "dw": 2, "busy": 3,
                                                                "nin": 4, "nout": 5}, {"t": 101.0, "cpu": "bad"}],
                      "procs": [{"n": "chrome", "cpu": 3.2, "mem": 1.5, "k": 20}]})
    d = P.parse_live("﻿WARNING: noise\n" + out)
    check(len(d["samples"]) == 1 and d["samples"][0]["cpu"] == 12.5 and d["procs"][0]["k"] == 20,
          "parse_live keeps good samples, drops bad ones and skips noise before the JSON")
    one = json.dumps({"cores": 2, "samples": {"t": 5, "cpu": 1}, "procs": {"n": "x", "cpu": 1, "mem": 0, "k": 1}})
    d = P.parse_live(one)
    check(len(d["samples"]) == 1 and len(d["procs"]) == 1, "PowerShell 5.1's unwrapped one-item arrays are read")
    try:
        P.parse_live("Access denied")
        check(False, "rubbish is refused")
    except ValueError:
        check(True, "rubbish is refused")

    # live(): clock skew is lined up with the hub, and the 'via' is reported
    import agent_jobs
    agent_jobs.mode, agent_jobs.online = (lambda c: "auto"), (lambda c, m: True)
    A._ps = lambda c, m, s: json.dumps({"cores": 4, "memGB": 8, "samples": [{"t": time.time() - 3600 + i, "cpu": 10} for i in range(3)], "procs": []})
    r = P.live("acme", "PC1")
    check(abs(r["samples"][-1]["t"] - time.time()) < 3 and r["via"] == "job channel", "live samples use the hub's clock; via job channel")

    # ---- history: queries per chart, temperature left out without a sensor, peaks on long ranges
    seen = []

    def fake_range(q, start, end, step):
        seen.append((q, step))
        if "temperature" in q or "thermalzone" in q:
            return []
        if "boot_time" in q:
            return [({}, [(start, start - 10), (end, end - 600)])]
        return [({}, [(t, 42.0) for t in range(int(start), int(end), int(step))])]
    P.prom_range = fake_range
    instant = []
    P.prom = lambda q, at=None: instant.append(q) or ([({"process": "sqlservr"}, 2.0)] if "topk" in q else [({}, 8.0)])
    h = P.history("acme", "PC1", "24h")
    keys = [c["key"] for c in h["charts"]]
    check(keys == ["cpu", "mem", "disk", "busy", "net"], f"24h charts: cpu, mem, disk, busy, net (no temperature sensor) {keys}")
    check(h["step"] == 300 and any(s.get("peak") for s in h["charts"][0]["series"]), "24h: 5-minute steps with the peak shaded")
    check(all('customer="acme",instance="PC1"' in q for q, _ in seen), "every query is limited to the machine")
    # hub 2.61.1: a range selector over several metric names ({__name__=~"a|b"}[5m]) is a 422 when both names exist
    check(not any("__name__" in q for q in instant + [q for q, _ in seen]), "no query picks metrics by a name regex")
    check(h["restarts"] == [int(h["end"] - 600)], "a restart inside the range is marked")
    check(h["procs"]["cpu"][0]["n"] == "sqlservr" and h["procs"]["cpu"][0]["v"] == 25.0, "busiest programs as a share of the machine")
    seen.clear()
    h = P.history("acme", "PC1", "1h")
    check(h["step"] == 15 and not any(s.get("peak") for c in h["charts"] for s in c["series"]), "1h: 15-second steps, no peak band")
    h = P.history("acme", "PC1", live=True)
    check(h["live"] and h["end"] - h["start"] == P.LIVE_WINDOW and "temp" not in [c["key"] for c in h["charts"]],
          "live: last 5 minutes, no temperature chart")
    h = P.history("acme", "PC1", span=3 * 3600)
    check(h["step"] == 60 and h["end"] - h["start"] == 3 * 3600, "any span (Compare with now) picks a fitting step")
    h = P.history("acme", "PC1", "nonsense")
    check(h["range"] == "1h", "an unknown range falls back to 1 hour")

    # ---- recordings
    A.audit = lambda e: None
    data = P.history("acme", "PC1", "1h")
    data["procs"]["live"] = [{"n": "chrome", "cpu": 3, "mem": 1.2, "k": 20}]
    data["charts"][0]["title"] = "CPU<script>"
    rid = P.save_recording("acme", "PC1", data, "Slow <b>at</b> lunch", "note", "tester")
    rec = P.get_recording(rid)
    check(rec and rec["name"] == "Slow bat/b lunch" and "<" not in rec["charts"][0]["title"], "a recording is saved, with < and > stripped")
    check(P.recordings("acme", "PC1")[0]["id"] == rid and not P.recordings("acme", "PC2"), "listed for its machine only")
    csv_text = P.to_csv(rec)
    lines = csv_text.splitlines()
    check(lines[0].startswith("time (UK),unix time,CPUscript (%)") and len(lines) > 200 and "Busiest programs (live)" in csv_text,
          "CSV: one row per time, a column per series, then the busiest programs")
    for bad in (None, {}, {"charts": []}, {"charts": [{"series": [{"pts": [["x", 1]]}]}]}):
        try:
            P.save_recording("acme", "PC1", bad)
            check(False, f"nothing to save is refused ({bad})")
        except ValueError:
            pass
    check(P.get_recording("../../etc/passwd") is None and P.get_recording("") is None, "recording ids are checked")
    P.MAX_RECORDINGS = 3
    ids = [P.save_recording("acme", "PC1", data, f"r{i}") for i in range(4)]
    check(len(P.recordings("acme", "PC1")) == 3 and P.get_recording(ids[0]) is None and P.get_recording(rid) is None,
          "the oldest recordings go when there are too many")
    check(P.delete_recording(ids[-1]) and P.get_recording(ids[-1]) is None and len(P.recordings("acme", "PC1")) == 2, "delete")

    # ---- the page
    import web_perf
    html = web_perf.perf_tab({"r": "24h"}, "acme|PC1", "acme", "PC1", "tok")
    check("window.PERF=" in html and "id=saveBtn" in html and ">24 hours<" in html and "Saved recordings" in html,
          "the tab draws the graphs, the Save button and the recordings")
    check("<\\/" not in html.split("window.PERF=")[0] and "</script><script>" in html, "the JSON can't close the script tag early")
    html = web_perf.perf_tab({"r": "live"}, "acme|PC1", "acme", "PC1", "tok", down=True)
    check("id=lbtn" not in html and ">Live<" not in html, "an offline machine has no live mode")
    html = web_perf.perf_tab({"rec": ids[1]}, "acme|PC1", "acme", "PC1", "tok")
    check("id=cmpBtn" in html and "r1" in html, "a saved recording opens with Compare with now")
    html = web_perf.perf_tab({"rec": ids[1]}, "acme|PC2", "acme", "PC2", "tok")
    check("id=cmpBtn" not in html, "another machine's recording isn't shown")

    shutil.rmtree(TMP, ignore_errors=True)
    print("\n" + ("FAILED: " + "; ".join(fails) if fails else "All performance checks passed."))
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
