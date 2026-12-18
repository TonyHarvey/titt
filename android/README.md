# TITT for Android

The phone, tablet and Android TV app for a TITT hub. Version in `VERSION` (app 1.6.0 goes with hub 2.79.0; an
older app on a newer hub, or the other way round, keeps working with what both know).

## What it does

* **Today**: what broke (grouped into incidents), what TITT fixed by itself, and what needs you, with Fix buttons.
* **Alerts**: open alerts, grouped by incident (likely cause first), with Fix, Ignore and "Open the timeline".
  Alerts fixed a moment ago say "fixed, waiting".
* **Machines**: every machine, including ones the hub stopped checking and ones switched off on purpose. A machine's
  screen has its health, a Network card (switch port, speed, last network test), **Performance** graphs with a
  1-second live mode, **Disk space** with its treemap, **Logs**, and the Fix it, Users & access and Activity tabs.
* **More**: Ask the hub, Overview, Settings, Customers, Add a customer and every other hub page, drawn with native
  controls from the hub's own page data (`api_page.py`), so new hub pages work in the app without an app update.
* **Notifications**: one per incident, the same as the email, through a connection the app keeps open to the hub
  (no Google services needed). Critical alerts by default; warnings and "cleared" can be switched on in More.
* **Android TV**: the same APK opens as a full-screen wall dashboard, refreshing every 30 seconds.

## Install and sign in

Download the `.apk` from the newest **TITT for Android** release (tag `android-vX.Y.Z`), open it on the phone, type
the hub's address (`https://<hub>:8443`), check the certificate fingerprint matches **Settings > Hub upkeep > Secure
connection**, and sign in with your hub user, password and two-factor code. Away from the office, **Settings > Hub
upkeep > Phones and tablets (WireGuard)** gives the phone its own VPN to the hub. Full steps: INSTALL-GUIDE Part AI.

The app pins the hub's certificate, signs in with the same checks as the web page (password, two-factor code,
lock-out, audit log) and gets a device token that shows under **Signed-in devices** on the hub, where it can be
signed out. Everything it does is logged on the hub as "<user> (phone)".

## The code

Kotlin with Jetpack Compose, minimum Android 8.0 (API 26). Package `com.titt.hub`.

| File | What |
|---|---|
| `Hub.kt`, `Store.kt` | Talking to the hub's API (`/api/v1/*`, see `step3/app/api.py`), the pinned certificate, the saved sign-in |
| `TodayScreen.kt`, `AlertsScreen.kt`, `MachinesScreen.kt`, `MachineScreen.kt`, `PerfScreen.kt`, `MoreScreen.kt`, `TvScreen.kt`, `SetupScreen.kt` | The native screens |
| `PageScreen.kt`, `Blocks.kt`, `Actions.kt` | Drawing any hub page from its page data, and its buttons and forms |
| `AlertService.kt`, `BootReceiver.kt`, `ActionReceiver.kt` | The background alert connection and notification buttons |
| `androidTest/.../AppTourTest.kt` | Opens every screen against a demo hub |

## Building

```bash
cd android && ./gradlew assembleDebug        # app/build/outputs/apk/debug/app-debug.apk
```

Needs JDK 17 and the Android SDK. Release builds are signed with the TITT release key when `titt-release.jks` and
`TITT_KEYSTORE_PASSWORD` are there (the `android` workflow decodes them from repository secrets); otherwise they
are debug-signed. Builds signed with different keys can't install over each other.

## Testing

`tools/run-tour.sh` runs `AppTourTest` in a running emulator against each demo hub in `$HUBS`, in light and dark mode,
and keeps a screenshot of every screen. It fails on a crash, a screen that can't load, an alert count that differs
from the hub, or a machine missing from the list. The demo hubs come from `tools/guide-screenshots/rig.py` (made-up
customers, or a replayed test snapshot). The `app-tour` workflow does this in CI when Actions are switched on.
`step3/tests/test_app_api.py` checks the hub's side of the API.
