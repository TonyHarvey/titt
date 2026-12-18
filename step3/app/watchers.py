"""Every 15 minutes (watchers.timer): Sophos Central poll and new-device scan for every customer that has them,
and the Microsoft 365 checks every 2 hours. Hub 2.15.0.
Hub 2.46.0: updates inside Proxmox containers every 6 hours (pve_updates.py). python watchers.py [--force]"""
import logging
import sys
import time

import cloudwatch as CW

log = logging.getLogger("watchers")
M365_EVERY = 2 * 3600


def main(force=False):
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    import m365
    import newdevices
    import sophos
    from investigate_web import customers
    rc = 0
    for cust in CW.load(sophos.SETTINGS):
        try:
            r = sophos.check(cust)
            log.info("sophos %s: %s", cust, "ok" if r["ok"] else r.get("error"))
        except Exception:
            log.exception("sophos %s failed", cust)
            rc = 1
    for cust in customers():
        try:
            devs, new = newdevices.check(cust)
            if devs:
                log.info("devices %s: %d known, %d new", cust, len(devs), len(new))
        except Exception:
            log.exception("device scan %s failed", cust)
            rc = 1
    import sitemap
    for cust in customers():      # hub 2.67.0: remember which switch port each device is on (held-back alerts, moves)
        try:
            m = sitemap.build(cust, fresh=True)
            if m.get("has_switches"):
                log.info("site map %s: %d switch(es)", cust, sum(len(s["switches"]) for s in m["sites"].values()))
        except Exception:
            log.exception("site map %s failed", cust)
            rc = 1
    import pcdiag
    for cust in customers():
        try:
            f = pcdiag.check(cust)
            if f:
                log.info("drift %s: %d change(s) from normal", cust, len(f))
        except Exception:
            log.exception("drift check %s failed", cust)
            rc = 1
    import selfhelp
    for cust in customers():
        try:
            n = selfhelp.check(cust)
            if n:
                log.info("staff reports %s: %d handled", cust, n)
        except Exception:
            log.exception("staff reports %s failed", cust)
            rc = 1
    import discovery
    for cust in customers():
        try:
            r = discovery.check(cust)
            if r is not None:
                log.info("discovery %s: scanned%s", cust, f", {len(r)} automatic deploy(s)" if r else "")
        except Exception:
            log.exception("discovery %s failed", cust)
            rc = 1
    import security
    from datetime import datetime as _dt
    today = _dt.now().strftime("%Y-%m-%d")
    for cust in customers():
        try:
            if today not in security.history(cust):
                s = security.snapshot(cust)
                if s:
                    log.info("security score %s: %s", cust, s["score"])
        except Exception:
            log.exception("security score %s failed", cust)
    import agent_publish
    for cust in customers():
        try:
            r = agent_publish.auto(cust)
            if r:
                log.info("agent %s: %s", cust, r)
        except Exception:
            # already emailed by agent_publish.auto (retries in 6 hours); not a hub fault, so don't fail the job
            log.warning("agent roll-out %s failed: %s", cust, str(sys.exc_info()[1])[:300])
    res = CW.load(m365.RESULTS)
    for cust in CW.load(m365.SETTINGS):
        if force or time.time() - res.get(cust, {}).get("at", 0) > M365_EVERY - 300:
            try:
                r = m365.check(cust)
                log.info("m365 %s: %s", cust, "ok" if r["ok"] else r.get("error"))
            except Exception:
                log.exception("m365 %s failed", cust)
                rc = 1
    # hub 2.54.0: Zammad tickets that couldn't be sent, and flapping alerts that have stayed clear for an hour
    try:
        import zammad
        r = zammad.tick()
        if r:
            log.info("zammad: %s", r)
    except Exception:
        log.exception("zammad tick failed")
    # hub 2.62.0: did the fixes of the last hour or so stop the errors in the machine's log?
    try:
        import log_insight
        for line in log_insight.verify_fixes():
            log.info("fix check %s", line)
    except Exception:
        log.exception("fix checks failed")
    # hub 2.69.0: renamed machines / new addresses, and the site helper on sites without one
    try:
        import site_setup
        for line in site_setup.tick():
            log.info("site setup %s", line)
    except Exception:
        log.exception("site setup failed")
    # hub 2.46.0: updates inside Proxmox containers, every 6 hours (last: a check can take a few minutes)
    try:
        import pve_updates
        for line in pve_updates.due():
            log.info("container updates %s", line)
    except Exception:
        log.exception("container updates failed")
    return rc


if __name__ == "__main__":
    sys.exit(main("--force" in sys.argv))
