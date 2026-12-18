#!/bin/sh
# Runs AppTourTest (android/app/src/androidTest) in a running emulator against each demo hub listed in $HUBS
# ("label=url label=url ..."), in light and dark mode, and copies the screenshots to $OUT/<label>/<mode>/.
# Used by the "emulator" job in .github/workflows/android.yml. Exit code 1 if any tour found a problem.
set -u
OUT=${OUT:-tour-out}
APK=app/build/outputs/apk/debug/app-debug.apk
TEST_APK=app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
PKG=com.titt.hub
mkdir -p "$OUT"
adb wait-for-device
adb install -r -t "$APK" >/dev/null || exit 1
adb install -r -t "$TEST_APK" >/dev/null || exit 1
fail=0
for h in $HUBS; do
  label=${h%%=*}; url=${h#*=}
  adb shell pm clear $PKG >/dev/null
  adb shell pm grant $PKG android.permission.POST_NOTIFICATIONS 2>/dev/null
  for mode in light dark; do
    if [ $mode = dark ]; then adb shell cmd uimode night yes; else adb shell cmd uimode night no; fi
    sleep 2
    echo "::group::Tour of $label in $mode mode ($url)"
    for try in 1 2; do
      adb logcat -c
      adb shell am instrument -w -e hub "$url" -e mode "$mode" -e user admin -e password demo \
        -e class com.titt.hub.AppTourTest $PKG.test/androidx.test.runner.AndroidJUnitRunner > "$OUT/$label-$mode.txt" 2>&1
      cat "$OUT/$label-$mode.txt"
      echo "--- the tour's own notes:"; adb logcat -d -s AppTour:I | tail -n 80
      # A crash of the test process gets one more try (it is printed above and kept as a warning); a second crash fails.
      grep -q "Process crashed" "$OUT/$label-$mode.txt" || break
      echo "::warning::The app process crashed during the $label $mode tour (try $try). Crash log:"
      adb logcat -d -b crash | tail -n 60
      adb shell am broadcast -a android.intent.action.CLOSE_SYSTEM_DIALOGS >/dev/null 2>&1
      adb shell input keyevent KEYCODE_HOME; sleep 3
    done
    echo "::endgroup::"
    mkdir -p "$OUT/$label"
    adb exec-out run-as $PKG tar -c -C files tour 2>/dev/null | tar -x -C "$OUT/$label" 2>/dev/null
    if grep -q "^OK (1 test)" "$OUT/$label-$mode.txt"; then
      echo "Tour of $label ($mode): OK"
    else
      echo "::error::Tour of $label ($mode) found problems:"; grep -E "PROBLEM|problem|Process crashed|FAILURES|Error" "$OUT/$label-$mode.txt" | head -40
      fail=1
    fi
  done
done
adb shell cmd uimode night no
adb logcat -d -s AndroidRuntime:E AppTour:I > "$OUT/logcat.txt" 2>/dev/null
exit $fail
