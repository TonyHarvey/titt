"""Safe saving of the hub's state files (hub 2.57.0).

The hub keeps its settings and state in small JSON files under STATE_DIR (and remote.json under /etc). The web page,
the alert webhook, the scheduled jobs and the root helpers are separate processes that can write the same file.

write_json() makes each save all-or-nothing:
* the data goes to a temporary file with a unique name next to the target, so two writers never share one temp file
  (before, both used "<file>.tmp", and one could rename the other's half-written file into place);
* it is flushed to disk (fsync) before it replaces the old file, so a power cut leaves either the old or the new
  file, never an empty one;
* the file keeps its permissions (and, for root, its owner) unless a mode is given.

read_jsonl() reads an append-only log and skips a broken line (a crash in the middle of an append) instead of failing.

No imports from the rest of the hub: root helpers use it too.
"""
import json
import os
import tempfile


def write_json(path, data, mode=None, keep_owner=False, owner=None, **dump_kw):
    """Replace `path` with `data` as JSON, all-or-nothing.

    mode: file permissions. Default: the existing file's, or 0o644 for a new file.
    keep_owner: when running as root, give the new file the old file's owner and group.
    owner: (user, group) names for a new file when running as root (ignored if missing).
    dump_kw: passed to json.dump (indent, sort_keys, default...).
    """
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, exist_ok=True)
    try:
        st = os.stat(path)
    except OSError:
        st = None
    if mode is None:
        mode = (st.st_mode & 0o777) if st else 0o644
    fd, tmp = tempfile.mkstemp(dir=folder, prefix="." + os.path.basename(path) + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(data, f, **dump_kw)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            if keep_owner and st:
                os.chown(tmp, st.st_uid, st.st_gid)
            elif owner and not st:
                try:
                    import shutil
                    shutil.chown(tmp, *owner)
                except (LookupError, OSError):
                    pass
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    try:     # make the rename itself survive a power cut
        dfd = os.open(folder, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass


def read_json(path, default=None):
    """The file's JSON, or default when it's missing or not valid JSON."""
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def read_jsonl(path):
    """Rows of an append-only JSON-lines file; a broken line is skipped. [] if the file is missing."""
    out = []
    try:
        with open(path) as f:
            for line in f:
                if not line.strip():
                    continue
                try:
                    out.append(json.loads(line))
                except ValueError:
                    continue
    except OSError:
        return []
    return out
