"""Machines that are switched off on purpose (hub 2.52.0).

Some PCs and servers are turned off regularly (a spare PC, a server only used on weekdays, a home PC switched off at
night). Without this, a server that is off raises MachineDown within 5 minutes and a PC raises WorkstationOfflineForDays
after 3 days. Marking a machine "switched off on purpose" (Machine > Fix it, or Settings > Ignored alerts for Linux hosts)
means:

* being off never alerts: MachineDown, WorkstationOfflineForDays and LinuxHostDown leave it out;
* a shutdown it didn't choose still alerts: UnexpectedShutdownOrCrash (Windows event 41/6008, blue screen) fires when
  it next starts, because that rule doesn't care whether the machine was meant to be off;
* optionally, a reminder if it stays off longer than you'd expect (1, 3, 7, 14 or 30 days): SwitchedOffLongerThanUsual.

How the rules know: the settings live in STATE_DIR/expected_off.json. The alert webhook's /metrics (127.0.0.1:5001,
scraped by the hub Prometheus as job "alert-assistant") publishes one line per marked machine:
    monitoring_hub_switched_off_ok{customer="..",machine="<the machine's instance label>"} <reminder days, 0 = never>
The rules use label_replace(..., "instance", "$1", "machine", "(.*)") so it lines up with up{customer, instance}
(the scrape's own instance label is 127.0.0.1:5001, hence "machine"). They read it with last_over_time(...[15m]) so a
hub restart doesn't briefly bring the alerts back; switching the setting off takes up to 15 minutes to undo.
"""
import json
import os
import threading
import time

STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/alert-assistant")
FILE = os.path.join(STATE_DIR, "expected_off.json")
# reminder choices (days); 0 = never remind. Each non-zero value has its own SwitchedOffLongerThanUsual rule.
DAYS = (0, 1, 3, 7, 14, 30)
DEFAULT_DAYS = 7
_LOCK = threading.Lock()


def _key(customer, inst):
    """Same matching as the web pages (investigate_web.MachineMap): "pc1:9182" is PC1."""
    return f"{customer}|{str(inst or '').split(':')[0].upper()}"


_CACHE = {"mtime": None, "data": {}}


def load():
    """The saved settings, re-read only when the file changes (pages ask once per machine card)."""
    try:
        mt = os.stat(FILE).st_mtime_ns
    except OSError:
        return {}
    if _CACHE["mtime"] != mt:
        try:
            with open(FILE) as f:
                d = json.load(f)
            _CACHE.update(mtime=mt, data=d if isinstance(d, dict) else {})
        except (OSError, ValueError):
            return {}
    return dict(_CACHE["data"])


def get(customer, inst, own_only=False):
    """The machine's setting ({"days", "instance", "by", "at"}) or None if it isn't marked. A container or VM on a
    marked host (Proxmox or Hyper-V) follows the host (hub 2.55.0): {"days": 0, "via": "<host>", ...}. The host's
    setting wins over the guest's own, because a guest can't be on while its host is off."""
    if not own_only:
        try:
            g = derived().get(_key(customer, inst))
            if g:
                return g
        except Exception:
            pass
    return load().get(_key(customer, inst))


# ---- hosts and their guests (hub 2.52.3, 2.55.0) ----
# A marked Proxmox or Hyper-V host passes its setting to every container and VM on it: they never alert for being
# off (no reminder of their own; the host's reminder covers them), and they can't be unmarked on their own. A guest
# of a host that isn't marked can be marked by itself.
# Guests are either machines the hub checks (a Windows VM with the agent, a container with node_exporter; matched by
# the Windows VM's computer name from the Proxmox host check, or by the guest's name) or just guests (keyed
# "<host>/<id>": "pvehome/lxc/105", "HV01/hyperv/SQL01"), which matter for "stopped" alerts (ProxmoxGuestStopped,
# HyperVVmNotRunning). The guest list is saved in STATE_DIR/pve-guests-seen.json, because a host that is off can't
# list its guests.
SEEN = os.path.join(STATE_DIR, "pve-guests-seen.json")
_GCACHE = {"at": 0, "data": {}, "guests": {}}
_GLOCK = threading.Lock()


def _bare(inst):
    return str(inst or "").split(":")[0].upper()


def _prom(q):
    import common
    return common.prom(q)


def _gid(vid, v):
    """Old saved lists keyed Proxmox guests by number only."""
    return vid if "/" in vid else f"{'qemu' if v.get('type') == 'qemu' else 'lxc'}/{vid}"


def _refresh_guests():
    """{(customer, host instance): {guest id: {"name", "type", "hostname"}}} for every Proxmox and Hyper-V host:
    what the hosts report now, plus the saved list for hosts that don't answer."""
    try:
        with open(SEEN) as f:
            seen = json.load(f)
        if not isinstance(seen, dict):
            seen = {}
    except (OSError, ValueError):
        seen = {}
    fresh = {}
    for l, _ in _prom('group by (customer, instance, id, name, type) (pve_guest_info{job="pve",template!="1"})'):
        if l.get("id"):
            fresh.setdefault(f"{l.get('customer')}|{l.get('instance')}", {})[l["id"]] = \
                {"name": l.get("name", ""), "type": l.get("type", "")}
    for l, _ in _prom('group by (customer, instance, vm) (windows_hyperv_vm_state)'):
        if l.get("vm"):
            fresh.setdefault(f"{l.get('customer')}|{l.get('instance')}", {})["hyperv/" + l["vm"]] = \
                {"name": l["vm"], "type": "hyperv"}
    try:
        import pve_updates as PU
    except Exception:
        PU = None
    changed = False
    for k, g in fresh.items():
        c, h = k.split("|", 1)
        vms = (PU.results(c, h).get("vms") or {}) if PU else {}
        old = {_gid(i, v): v for i, v in (seen.get(k) or {}).items()}
        for gid, v in g.items():
            hn = (vms.get(gid.split("/")[-1]) or {}).get("host") if v["type"] == "qemu" else ""
            hn = hn or (old.get(gid) or {}).get("hostname") or ""
            if hn:
                v["hostname"] = hn
        if seen.get(k) != g:
            seen[k] = g
            changed = True
    if changed:
        try:
            tmp = SEEN + ".tmp"
            with open(tmp, "w") as f:
                json.dump(seen, f, indent=1, sort_keys=True)
            os.replace(tmp, SEEN)
        except OSError:
            pass
    out = {}
    for k, g in seen.items():
        if "|" in k and isinstance(g, dict):
            c, h = k.split("|", 1)
            out[(c, h)] = {_gid(i, v): v for i, v in g.items()}
    return out


def _machines():
    out = {}
    for l, _ in _prom('group by (customer, instance) (up{job=~"windows|linux"})'):
        out.setdefault((l.get("customer"), _bare(l.get("instance"))), l.get("instance"))
    return out


def kind(gid):
    return "Hyper-V VM" if gid.startswith("hyperv/") else "VM" if gid.startswith("qemu/") else "CT"


def _compute():
    """Every guest of every host, each with the machine it is (or None) and the setting it follows."""
    guests = _refresh_guests()
    machines = _machines()
    own = load()
    marked = {(e.get("customer"), _bare(e.get("instance"))): e for e in own.values() if e.get("customer")}
    rows, derived_ = {}, {}
    for (c, h), g in guests.items():
        host_e = marked.get((c, _bare(h)))
        lst = []
        for gid, v in sorted(g.items()):
            inst = None
            for n in (v.get("hostname"), v.get("name")):
                m = machines.get((c, _bare(n))) if n else None
                if m and _bare(m) != _bare(h):
                    inst = m
                    break
            what = f"{kind(gid)} {gid.split('/', 1)[1]}" if not gid.startswith("hyperv/") else "Hyper-V VM"
            lst.append({"gid": gid, "name": v.get("name", ""), "machine": inst, "what": what})
            if host_e:
                e = {"customer": c, "instance": inst or f"{h}/{gid}", "days": 0, "via": h.split(":")[0],
                     "host": h, "gid": gid, "guest": what}
                derived_[_key(c, f"{h}/{gid}")] = e
                if inst:
                    derived_[_key(c, inst)] = e
        rows[(c, h)] = lst
    return derived_, rows


def _cached():
    load()   # notices a changed settings file
    with _GLOCK:
        if time.time() - _GCACHE["at"] > 60 or _GCACHE.get("mt") != _CACHE["mtime"]:
            try:
                _GCACHE["data"], _GCACHE["guests"] = _compute()
                _GCACHE["mt"] = _CACHE["mtime"]
            except Exception:
                import logging
                logging.getLogger(__name__).exception("switched-off guests failed")
            _GCACHE["at"] = time.time()
        return _GCACHE["data"], _GCACHE["guests"]


def derived():
    """{key: entry} for guests of marked hosts, by machine and by "<host>/<id>". Worked out at most once a minute
    (and again whenever the settings change)."""
    return dict(_cached()[0])


guests_off = derived   # name used by hub 2.52.3


def guests_of(customer, host):
    """[{"gid", "name", "machine", "what"}] for one host (Proxmox instance or Hyper-V machine), [] if none known."""
    for (c, h), lst in _cached()[1].items():
        if c == customer and _bare(h) == _bare(host):
            return lst
    return []


def host_guests(customer, host):
    """For the host's card: ([(machine instance, "VM 301")] it covers, number of guests known)."""
    lst = guests_of(customer, host)
    return [(x["machine"], x["what"]) for x in lst if x["machine"]], len(lst)


def guest_setting(customer, host, gid):
    """The setting a guest follows: the host's, the machine's own, or the guest's own; None if it isn't marked."""
    e = derived().get(_key(customer, f"{host}/{gid}"))
    if e:
        return e
    for x in guests_of(customer, host):
        if x["gid"] == gid and x["machine"]:
            own = load().get(_key(customer, x["machine"]))
            if own:
                return own
    return load().get(_key(customer, f"{host}/{gid}"))


def on_marked_host(customer, inst):
    """The host this machine runs on, if that host is marked (the monthly report: its off time isn't downtime)."""
    e = derived().get(_key(customer, inst))
    return e["via"] if e else None


def known_hosts():
    """[(customer, host instance)] of every Proxmox and Hyper-V host the hub has seen guests on."""
    return list(_cached()[1])


def is_set(customer, inst):
    return get(customer, inst) is not None


def badge(customer, inst):
    """The badge for a machine that isn't answering: grey "switched off" if that's expected, red "offline" if not."""
    e = get(customer, inst)
    if e and e.get("via"):
        return (f"<span class=badge title='{e.get('guest', 'Guest')} on {e['via']}, which is switched off on purpose, "
                "so this is off with it'>off with its host</span>")
    if e:
        return f"<span class=badge title='Marked as switched off on purpose ({label(e)})'>switched off</span>"
    return "<span class='badge bad'>offline</span>"


def label(entry):
    """Short text for badges and tooltips."""
    if (entry or {}).get("via"):
        return f"follows its host {entry['via']}, which is switched off on purpose"
    d = int((entry or {}).get("days", 0))
    return "no reminder" if not d else f"reminder after {d} day{'s' if d != 1 else ''} off"


def toggle(customer, inst, csrf, back):
    """A small inline switch for lists (Overview cards, container and VM rows): grey "off with its host" (no button:
    the host decides), "switched off on purpose" with an undo, or a button to mark it."""
    from common import esc
    e = get(customer, inst)
    if e and e.get("via"):
        return (f"<span class=badge title='{esc(label(e))}. To change it, change the host.'>follows host "
                f"{esc(e['via'])}</span>")
    hid = (f"<form method=post action=/actions/expected-off style='display:inline'><input type=hidden name=csrf value='{csrf}'>"
           f"<input type=hidden name=m value='{esc(customer)}|{esc(inst)}'><input type=hidden name=back value={esc(back)}>")
    mini = "style='font-size:12px;padding:1px 8px;margin:0 0 0 4px;width:auto;min-height:0'"
    if e:
        return (f"<span class=badge title='{esc(label(e))}'>switched off on purpose</span>{hid}<input type=hidden name=on value=0>"
                f"<button class=sec {mini} title='Being off alerts again'>undo</button></form>")
    return (f"{hid}<input type=hidden name=on value=1><input type=hidden name=days value={0 if '/' in inst else DEFAULT_DAYS}>"
            f"<button class=sec {mini} title='Turned off regularly? Mark it so being off doesn&#39;t alert'>off on purpose?</button></form>")


def set_(customer, inst, on, days, user):
    """Mark or unmark a machine. Returns the message for the page."""
    name = str(inst or "").split(":")[0]
    if not customer or not name:
        raise ValueError("Unknown machine.")
    via = (derived().get(_key(customer, inst)) or {}).get("via")
    if via:
        raise ValueError(f"{name} follows its host {via}, which is switched off on purpose: a container or VM can't be on "
                         "while its host is off. Change the host's setting instead.")
    if "/" in name:   # a container or VM the hub doesn't check as a machine: "<host>/<id>"
        name = name.replace("/hyperv/", " / ").replace("/", " ")
    with _LOCK:
        d = load()
        k = _key(customer, inst)
        if not on:
            if d.pop(k, None) is None:
                return f"{name} wasn't marked as switched off on purpose."
            msg = (f"{name} is no longer marked as switched off on purpose. Being off alerts again as normal "
                   "(allow up to 15 minutes for the change to reach the alert rules).")
        else:
            try:
                n = int(days)
            except (TypeError, ValueError):
                n = DEFAULT_DAYS
            if n not in DAYS:
                raise ValueError("Pick one of the reminder choices.")
            d[k] = {"customer": customer, "instance": inst, "days": n, "by": user, "at": int(time.time())}
            msg = (f"{name} is marked as switched off on purpose: being off won't alert, crashes and power losses still do"
                   + (f", and you'll be reminded if it stays off over {n} day{'s' if n != 1 else ''}." if n else "."))
        os.makedirs(STATE_DIR, exist_ok=True)
        tmp = FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(d, f, indent=1, sort_keys=True)
        os.replace(tmp, FILE)
    try:
        import actions
        actions.audit({"customer": customer, "machine": name, "action": "switched-off-on-purpose",
                       "stage": "on" if on else "off", "by": user, **({"days": int(days or 0)} if on else {})})
    except Exception:
        pass
    return msg


def _esc_label(v):
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def metrics_lines():
    """Prometheus text lines for /metrics on the alert webhook."""
    out = ["# HELP monitoring_hub_switched_off_ok Machine marked as switched off on purpose; value = reminder days (0 = never).",
           "# TYPE monitoring_hub_switched_off_ok gauge"]
    try:
        der, rows = _cached()
    except Exception:
        der, rows = {}, {}
    for k, e in load().items():
        if "/" in str(e.get("instance", "")) or k in der:     # guest keys go below; a host's setting wins
            continue
        try:
            out.append(f'monitoring_hub_switched_off_ok{{customer="{_esc_label(e["customer"])}",'
                       f'machine="{_esc_label(e["instance"])}"}} {int(e.get("days", 0))}')
        except (KeyError, TypeError, ValueError):
            continue
    done = set()
    for e in der.values():   # machines on a marked host: never a reminder of their own (value 0)
        if e["instance"] in done or e["instance"] == f'{e["host"]}/{e["gid"]}':
            continue
        done.add(e["instance"])
        out.append(f'monitoring_hub_switched_off_ok{{customer="{_esc_label(e["customer"])}",'
                   f'machine="{_esc_label(e["instance"])}",via_host="{_esc_label(e["via"])}"}} 0')
    out += ["# HELP monitoring_hub_guest_off_ok Container or VM that is switched off on purpose (itself, as a machine, or its host).",
            "# TYPE monitoring_hub_guest_off_ok gauge"]
    for (c, h), lst in rows.items():
        for x in lst:
            if guest_setting(c, h, x["gid"]):
                gl = x["gid"].split("/", 1)[1] if x["gid"].startswith("hyperv/") else x["gid"]
                out.append(f'monitoring_hub_guest_off_ok{{customer="{_esc_label(c)}",host="{_esc_label(h)}",'
                           f'guest="{_esc_label(gl)}"}} 1')
    return out


def form(customer, inst, hid, back="fix"):
    """The Machine > Fix it card (Windows) and the per-row form on Settings (Linux hosts)."""
    from common import esc
    g = get(customer, inst)
    if g and g.get("via"):     # the host decides: a guest can't be on while its host is off
        return (f"<p><span class=badge>follows host {esc(g['via'])}</span> This is {esc(g.get('guest', 'a guest'))} on "
                f"{esc(g['via'])}, which is switched off on purpose, so it follows the host: being off doesn't alert. "
                "It can't be changed here, because it can't be on while its host is off. Change the host's setting "
                "instead (its reminder covers this too).</p>")
    e = get(customer, inst, own_only=True)
    cur = int(e.get("days", DEFAULT_DAYS)) if e else DEFAULT_DAYS
    opts = "".join(f"<option value={d} {'selected' if d == cur else ''}>"
                   f"{'never' if not d else f'after {d} day' + ('s' if d != 1 else '')}</option>" for d in DAYS)
    state = (f"<p><span class=badge>switched off on purpose</span> {esc(label(e))}"
             f"{', set by ' + esc(e.get('by')) if e.get('by') else ''}.</p>" if e else "")
    return (f"{state}<form class=f method=post action=/actions/expected-off>{hid}<input type=hidden name=back value={esc(back)}>"
            f"<input type=hidden name=on value=1><label class=fl>Remind me if it stays off<select name=days>{opts}</select></label>"
            f"<button>{'Save' if e else 'Mark as switched off on purpose'}</button></form>"
            + (f"<form class=f method=post action=/actions/expected-off>{hid}<input type=hidden name=back value={esc(back)}>"
               "<input type=hidden name=on value=0><button class=sec>It should be on: alert when it's off</button></form>" if e else ""))


def guests_table(customer, host, csrf, back):
    """For a Hyper-V host's card: its VMs, each with the switch (or "follows host" when the host is marked)."""
    from common import esc
    lst = guests_of(customer, host)
    if not lst:
        return ""
    marked = get(customer, host, own_only=True)
    rows = "".join(f"<tr><td><b>{esc(x['name'])}</b> <span class=muted>{esc(x['what'])}"
                   f"{' = machine ' + esc(x['machine'].split(':')[0]) if x['machine'] else ''}</span></td>"
                   f"<td>{toggle(customer, x['machine'] or host + '/' + x['gid'], csrf, back)}</td></tr>" for x in lst)
    return (f"<h3>Its virtual machines</h3><p class=muted>"
            + ("They follow this host: while it's off, they don't alert either." if marked else
               "Mark this host and they all follow it. Or mark single VMs that are turned off regularly.")
            + f"</p><table>{rows}</table>")


CARD_TEXT = ("For machines that are turned off regularly (a spare PC, a server only used on weekdays). Being off then "
             "doesn't alert or show red. Shutdowns it didn't choose (power loss, held power button, blue screen) still "
             "alert when it next starts, because Windows records them. Marking a Proxmox or Hyper-V host marks all its "
             "containers and VMs too, and they can't be unmarked on their own while the host is marked.")


def settings_card(csrf, machines):
    """Settings > Ignored alerts: every machine marked, and a picker for any machine, Linux and Proxmox hosts included
    (they have no machine page). machines = [(customer, instance)] from up{job=~"windows|linux|pve"}."""
    from urllib.parse import quote
    from common import esc
    marked = sorted(load().values(), key=lambda e: (e.get("customer", ""), e.get("instance", "")))
    hosts = {}
    for c, h in known_hosts():
        lst = guests_of(c, h)
        hosts[(c, _bare(h))] = ("Hyper-V" if any(x["gid"].startswith("hyperv/") for x in lst) else "Proxmox", len(lst))

    def link(c, i):
        if "/" in i:      # a container or VM that isn't a machine the hub checks
            h, gid = i.split("/", 1)
            return f"<a href='/?c={quote(c)}'>{esc(h)}</a> / {esc(kind(gid))} {esc(gid.split('/', 1)[1])}"
        hk = hosts.get((c, _bare(i)))
        if hk and hk[0] == "Proxmox":   # a Proxmox host has no machine page: its card is on the Overview
            return f"<a href='/?c={quote(c)}'>{esc(i.split(':')[0])}</a> <span class=muted>(Proxmox host)</span>"
        return (f"<a href='/machine?m={quote(c + '|' + i)}&tab=fix#switched-off'>{esc(i.split(':')[0])}</a>"
                + (" <span class=muted>(Hyper-V host)</span>" if hk else ""))
    hid = lambda c, i: (f"<input type=hidden name=csrf value='{csrf}'><input type=hidden name=m value='{esc(c)}|{esc(i)}'>"
                        "<input type=hidden name=back value=ignored>")

    def row(e):
        c, i = e["customer"], e["instance"]
        via = (get(c, i) or {}).get("via")
        hk = hosts.get((c, _bare(i)))
        what = esc(label(e)) + (f"; its {hk[1]} container{'s' if hk[1] != 1 else ''} and VMs follow it" if hk and hk[1] else "")
        btn = (f"<span class=muted>follows its host {esc(via)}</span>" if via else
               f"<form method=post action=/actions/expected-off>{hid(c, i)}<input type=hidden name=on value=0>"
               "<button class=sec>Remove</button></form>")
        return (f"<tr><td>{esc(c)}</td><td>{link(c, i)}</td><td>{what}</td><td>{esc(e.get('by', ''))}</td>"
                f"<td>{btn}</td></tr>")
    rows = "".join(row(e) for e in marked if e.get("customer") and e.get("instance"))
    opts = "".join(f"<option value='{esc(c)}|{esc(i)}'>{esc(c)} / {esc(i.split(':')[0])}"
                   + (f" ({hosts[(c, _bare(i))][0]} host: its containers and VMs follow it)" if (c, _bare(i)) in hosts else "")
                   + "</option>"
                   for c, i in sorted(set(machines)) if not get(c, i))
    days = "".join(f"<option value={d} {'selected' if d == DEFAULT_DAYS else ''}>"
                   f"{'never' if not d else f'after {d} day' + ('s' if d != 1 else '')}</option>" for d in DAYS)
    return (f"<div class=card id=switched-off><h2>Switched off on purpose</h2><p class=muted>{esc(CARD_TEXT)} "
            "Linux and Proxmox hosts have no crash record the hub reads, so for them only the reminder applies.</p>"
            + (f"<table><tr><th>Customer</th><th>Machine</th><th>Reminder</th><th>Set by</th><th></th></tr>{rows}</table>" if rows
               else "<p>No machines are marked.</p>")
            + (f"<form class=f method=post action=/actions/expected-off><input type=hidden name=csrf value='{csrf}'>"
               "<input type=hidden name=back value=ignored><input type=hidden name=on value=1>"
               f"<label class=fl>Machine<select name=m>{opts}</select></label>"
               f"<label class=fl>Remind me if it stays off<select name=days>{days}</select></label><button>Mark</button></form>" if opts else "")
            + "</div>")
