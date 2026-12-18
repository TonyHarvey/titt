# Real-hub test snapshots (private repository only)

Put files from your hub's Settings > Hub health > **Record a test snapshot** here (`snapshot-*.json.gz`).

* `python3 rig.py` with `SNAPSHOT=snapshots/<file>` serves the demo hub with that hub's real machines, alerts and
  numbers (times moved forward to now), so you can click through the web pages with real data.
* The `app-tour` GitHub workflow runs the Android app in an emulator against the demo data and every file here,
  in light and dark mode, and keeps the screenshots as the run's `app-tour` artifact.

These files name your customers, machines and IP addresses (unless recorded with "Anonymise"). They hold no
passwords or keys. **Never copy this folder into the public copy** (see PUBLISHING.md; `tools/public-check.sh`
fails while it holds a snapshot).
