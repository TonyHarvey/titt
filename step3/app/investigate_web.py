"""The hub's web page (entry point). Open http://<hub>:8080 (log in with the hub admin user/password).

hub 2.57.0: the page code that used to be in this one 4,400-line file is now split by page:
  web_core.py      settings, CSS, page shell, Prometheus/Alertmanager helpers, MachineMap, HTML helpers
  web_overview.py  Overview            web_today.py     Today
  web_machine.py   Machines            web_customer.py  Customers
  web_actions.py   fixes, silences, reports, live checks, actions
  web_settings.py  Settings            web_handler.py   HTTP routing, sign-in, POST actions, serve()
  web_space.py     Machine > Disk space (hub 2.59.0)
  web_perf.py      Machine > Performance graphs, live mode, saved recordings (hub 2.60.0)
This module re-exports every name from them, so `import investigate_web as W; W.customers()` keeps working.
To replace a function everywhere (tests), use patch(name, value).
"""
import logging
import sys

import web_core
import web_overview
import web_today
import web_actions
import web_machine
import web_customer
import web_settings
import web_space
import web_perf
import web_handler

from web_handler import serve  # noqa: E402,F401  (also re-exported below)

MODULES = (web_core, web_overview, web_today, web_actions, web_machine, web_customer, web_settings, web_space, web_perf, web_handler)
for _m in MODULES:
    globals().update({k: v for k, v in vars(_m).items() if not k.startswith("__")})
sys.modules.setdefault("investigate_web", sys.modules[__name__])


def patch(name, value):
    """Replace a name in every page module (and here): for tests that stand in for prom(), _live_html() and the like."""
    globals()[name] = value
    for m in MODULES:
        if name in vars(m):
            setattr(m, name, value)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    serve()
