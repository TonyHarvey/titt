"""Updates from GitHub (hub 2.19.0).

The hub's code lives in a GitHub repository (default TonyHarvey/titt). Each new version
is published there as a GitHub release with hub-X.Y.Z.tar.gz and agent-X.Y.Z.zip attached.

Settings > Hub upkeep:
  * "Check for updates" asks GitHub for the latest release (also done by itself at most once an hour
    when the page is opened); the header shows "update available" when it's newer than this hub.
  * "Update now" downloads hub-X.Y.Z.tar.gz and hands it to the normal one-click upgrade (hub_upgrade:
    bundle checks, settings backup, upgrade.sh), exactly as if the file had been uploaded.
  * "Download agent" fetches agent-X.Y.Z.zip through the hub, to copy to the customer's file share.

The repository is private, so the hub needs a read-only token: a GitHub fine-grained personal access token
for that one repository with "Contents: Read-only". It's stored in /var/lib/alert-assistant/github.json
(mode 600, readable only by the hub's own account; included in the nightly hub backup) and never shown, logged or emailed.
"""
import json
import os
import re
import time
import urllib.error
import urllib.request

STATE_DIR = os.environ.get("STATE_DIR", "/var/lib/alert-assistant")
CONF = os.environ.get("GITHUB_CONF", os.path.join(STATE_DIR, "github.json"))
CACHE = os.path.join(STATE_DIR, "github-latest.json")
DEFAULT_REPO = "TonyHarvey/titt"
API = "https://api.github.com"
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
UA = "monitoring-hub-updater"


class UpdateError(Exception):
    pass


def _vt(v):
    try:
        return tuple(int(x) for x in v.split("."))
    except ValueError:
        return (0,)


def conf():
    try:
        with open(CONF) as f:
            c = json.load(f)
    except (OSError, ValueError):
        c = {}
    c.setdefault("repo", os.environ.get("GITHUB_REPO", DEFAULT_REPO))
    return c


def configured():
    return bool(conf().get("token"))


def save_conf(repo, token):
    repo = (repo or "").strip()
    if not REPO_RE.match(repo):
        raise UpdateError("Repository should look like owner/name, e.g. TonyHarvey/titt.")
    c = conf()
    c["repo"] = repo
    token = (token or "").strip()
    if token:
        if not re.fullmatch(r"[A-Za-z0-9_]{20,255}", token):
            raise UpdateError("That doesn't look like a GitHub token.")
        c["token"] = token
    tmp = CONF + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(c, f)
    os.replace(tmp, CONF)
    try:
        os.remove(CACHE)
    except OSError:
        pass


def _get(url, accept="application/vnd.github+json", timeout=30):
    c = conf()
    if not c.get("token"):
        raise UpdateError("No GitHub token saved yet (Settings > Hub upkeep > Updates from GitHub).")
    req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": UA, "X-GitHub-Api-Version": "2022-11-28"})
    # Unredirected: release downloads redirect to a signed storage URL that must not get the token.
    req.add_unredirected_header("Authorization", f"Bearer {c['token']}")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read()
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            raise UpdateError("GitHub refused the token (expired, or it can't read this repository).")
        if e.code == 404:
            raise UpdateError(f"GitHub found no release in {c['repo']} (or the token can't see the repository).")
        raise UpdateError(f"GitHub answered {e.code}.")
    except urllib.error.URLError as e:
        raise UpdateError(f"Couldn't reach GitHub: {e.reason}")


def check(force=False):
    """Latest release info: {"version", "tag", "name", "notes", "url", "hub_asset", "agent_asset", "checked"}.
    Cached for an hour unless force."""
    if not force:
        try:
            with open(CACHE) as f:
                c = json.load(f)
            if c.get("error") and time.time() - c.get("failed", 0) < 600:
                raise UpdateError(c["error"])      # don't make every page load wait on an unreachable GitHub
            if not c.get("error") and time.time() - c.get("checked", 0) < 3600:
                return c
        except (OSError, ValueError):
            pass
    repo = conf()["repo"]
    try:
        d = json.loads(_get(f"{API}/repos/{repo}/releases/latest"))
    except UpdateError as e:
        old = cached()
        old.update(error=str(e), failed=time.time())
        os.makedirs(STATE_DIR, exist_ok=True)
        with open(CACHE + ".tmp", "w") as f:
            json.dump(old, f)
        os.replace(CACHE + ".tmp", CACHE)
        raise
    ver = d.get("tag_name", "").lstrip("v")
    hub = next((a for a in d.get("assets", []) if re.fullmatch(r"hub-\d+\.\d+\.\d+\.tar\.gz", a.get("name", ""))), None)
    agent = next((a for a in d.get("assets", []) if re.fullmatch(r"agent-\d+\.\d+\.\d+\.zip", a.get("name", ""))), None)
    info = {"version": ver, "tag": d.get("tag_name", ""), "name": d.get("name", ""),
            "notes": (d.get("body") or "")[:4000], "url": d.get("html_url", ""),
            "hub_asset": {"id": hub["id"], "name": hub["name"], "size": hub.get("size", 0)} if hub else None,
            "agent_asset": {"id": agent["id"], "name": agent["name"], "size": agent.get("size", 0)} if agent else None,
            "checked": time.time()}
    os.makedirs(STATE_DIR, exist_ok=True)
    with open(CACHE + ".tmp", "w") as f:
        json.dump(info, f)
    os.replace(CACHE + ".tmp", CACHE)
    return info


def cached():
    try:
        with open(CACHE) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def newer_available(current):
    c = cached()
    hub = c.get("hub_asset") or {}
    m = re.fullmatch(r"hub-(\d+\.\d+\.\d+)\.tar\.gz", hub.get("name", ""))
    return m.group(1) if m and _vt(m.group(1)) > _vt(current) else ""


def _asset(asset_id):
    repo = conf()["repo"]
    return _get(f"{API}/repos/{repo}/releases/assets/{int(asset_id)}", accept="application/octet-stream", timeout=300)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def signed_url(asset_id):
    """A short-lived (about 5 minutes) download link for a release file that needs no token, so another
    machine can fetch it without the hub's token ever leaving the hub."""
    c = conf()
    if not c.get("token"):
        raise UpdateError("No GitHub token saved yet.")
    req = urllib.request.Request(f"{API}/repos/{c['repo']}/releases/assets/{int(asset_id)}",
                                 headers={"Accept": "application/octet-stream", "User-Agent": UA,
                                          "Authorization": f"Bearer {c['token']}"})
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        opener.open(req, timeout=30)
    except urllib.error.HTTPError as e:
        loc = e.headers.get("Location", "")
        if e.code in (301, 302, 303, 307) and loc.startswith("https://"):
            return loc
        raise UpdateError(f"GitHub answered {e.code} for the download link.")
    except urllib.error.URLError as e:
        raise UpdateError(f"Couldn't reach GitHub: {e.reason}")
    raise UpdateError("GitHub didn't give a download link.")


def install(user):
    """Download the latest hub bundle and queue the normal upgrade. Returns the version."""
    import hub_upgrade
    info = check(force=True)
    a = info.get("hub_asset")
    if not a:
        raise UpdateError("The latest GitHub release has no hub-X.Y.Z.tar.gz attached.")
    if a.get("size", 0) > hub_upgrade.MAX_BYTES:
        raise UpdateError("The hub bundle on GitHub is too big.")
    data = _asset(a["id"])
    try:
        return hub_upgrade.save_upload(data, f"{user} (from GitHub)")
    except ValueError as e:
        raise UpdateError(f"The bundle from GitHub didn't pass the checks: {e}")


def agent_zip():
    """(filename, bytes) of the latest agent zip."""
    info = check()
    a = info.get("agent_asset")
    if not a:
        raise UpdateError("The latest GitHub release has no agent-X.Y.Z.zip attached.")
    return a["name"], _asset(a["id"])
