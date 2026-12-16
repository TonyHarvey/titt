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
