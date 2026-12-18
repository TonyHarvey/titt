# Guide screenshots

Retakes the pictures in `docs/guides/` from the real hub pages, filled with made-up customers (Acme Dental,
Northfield Accountants). Nothing talks to a real Prometheus, Alertmanager or customer.

```bash
python3 tools/guide-screenshots/rig.py &              # demo hub on http://localhost:8099 (admin / demo)
node tools/guide-screenshots/shots.js tools/guide-screenshots/shots.json docs/guides/img
python3 tools/guide-screenshots/build.py guides.html  # one-page HTML of both guides (images from img/)
```

`fakedata.py` answers the hub's Prometheus queries (add a rule there when a page shows blanks); every query is
logged to `titt-demo-queries.log` in the temp folder. `shots.json`: one entry per picture (`url`, `el` to crop to a
card, `clip`, `hl` = selectors to ring in pink and number). Needs Playwright (`require('playwright')`) and
`pip install markdown` for build.py.

## Phone layout check (hub 2.61.2)

```bash
python3 tools/guide-screenshots/rig.py &
node tools/guide-screenshots/phone-audit.js            # every page at 390px, dark; LIGHT=1 for light, SHOT=1 saves full-page pictures
node tools/guide-screenshots/phone-audit.js tab=fix    # only pages whose URL contains this
```

Opens every `<details>`, then lists words split mid-word (`SPLIT`, e.g. a button stacked one letter per line) and
anything past the right edge that isn't inside a sideways-scrolling box (`OVER`). Both lists should be empty.
