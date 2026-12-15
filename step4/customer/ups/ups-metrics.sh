#!/bin/sh
# Writes the UPS readings (from NUT's upsc) for node_exporter's textfile collector. Run by ups-metrics.timer every 30 s.
OUT="${UPS_PROM:-/var/lib/prometheus/node-exporter/ups.prom}"
UPS="${1:-apc@localhost}"
TMP="$OUT.$$"
V=$(upsc "$UPS" 2>/dev/null)
{
  if [ -z "$V" ]; then
    echo "monitoring_ups_up 0"
  else
    echo "monitoring_ups_up 1"
    g() { echo "$V" | sed -n "s/^$1: //p" | head -1; }
    st=$(g ups.status)
    for f in OL OB LB RB CHRG DISCHRG BYPASS OVER TRIM BOOST FSD; do
      case " $st " in *" $f "*) v=1;; *) v=0;; esac
      echo "monitoring_ups_status{flag=\"$f\"} $v"
    done
    n() { x=$(g "$1"); [ -n "$x" ] && echo "$2 $x"; }
    n battery.charge monitoring_ups_battery_charge_percent
    n battery.runtime monitoring_ups_battery_runtime_seconds
    n ups.load monitoring_ups_load_percent
    n input.voltage monitoring_ups_input_voltage
    n output.voltage monitoring_ups_output_voltage
    n battery.voltage monitoring_ups_battery_voltage
    n ups.realpower monitoring_ups_realpower_watts
    n ups.realpower.nominal monitoring_ups_realpower_nominal_watts
    model=$(g device.model | tr -d '"\\'); serial=$(g device.serial | tr -d '"\\'); bdate=$(g battery.mfr.date | tr -d '"\\')
    echo "monitoring_ups_info{model=\"$model\",serial=\"$serial\",battery_date=\"$bdate\"} 1"
    t=$(cat /var/lib/ups-guard/last-shutdown 2>/dev/null); [ -n "$t" ] && echo "monitoring_ups_hyperv_shutdown_timestamp_seconds $t" || true
  fi
} > "$TMP" && mv "$TMP" "$OUT"
