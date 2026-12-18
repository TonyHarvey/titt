# Step 2: Central monitoring hub (the original design, 11 Dec 2026)

> Kept for reference. The hub installer (`step3/hub-install.sh`) and **Settings > Customers > Add a customer** now do
> everything on this page. See the [README](../README.md) and INSTALL-GUIDE Parts AC and AW.

## How it fits together

```
 Customer site (each customer)                 Your network (Proxmox)
 ┌──────────────────────────────┐              ┌──────────────────────────────┐
 │ windows_exporter on machines │              │ Hub LXC                      │
 │        │ (scrape)            │  WireGuard   │  Prometheus (remote-write    │
 │ Prometheus (customer=ACME) ──┼─────────────►│   receiver, 90-day history)  │
 │ Alertmanager (local email)   │  outbound    │  Alertmanager (hub alerts)   │
 └──────────────────────────────┘  UDP only    │  [step 3: alert/report app]  │
                                               └──────────────────────────────┘
```

* Each customer's Prometheus keeps scraping and alerting locally (works even if
  the link to you is down) and **pushes a copy of everything** to the hub with
  `remote_write`. Every series carries `customer="..."` from `external_labels`.
* The customer side only makes an **outbound** WireGuard connection. No ports
  opened on customer firewalls. You forward one UDP port (51820) to the hub.
* Hub Prometheus only listens on the WireGuard + LAN interfaces and requires a
  per-customer username/password for writes.
* The hub alerts when a **whole customer site goes silent** (power cut, internet
  down, Prometheus dead), which the customer's own Alertmanager can't report.

## Addressing

| Thing             | Value                         |
|-------------------|-------------------------------|
| WireGuard subnet  | 10.99.0.0/24                  |
| Hub               | 10.99.0.1, UDP 51820          |
| Customer N        | 10.99.0.(10+N)  e.g. first = 10.99.0.11 |

## Build the hub (once)

1. **Proxmox host:** make sure the WireGuard module is loaded
   `modprobe wireguard && echo wireguard >> /etc/modules-load.d/wireguard.conf`
2. Create a **Debian 12 or 13 LXC** (unprivileged is fine): 2 vCPU, 2 GB RAM,
   32 GB disk is plenty for ~10 customers of this size. Static LAN IP.
3. Copy this `step2` folder into the container and run `sudo bash hub/install.sh`.
   It prints your hub web login (admin + password) once. Save it.
4. On your router, forward **UDP 51820** to the hub container's LAN IP.
   (No public IP / can't forward? Tell me and we'll use Tailscale instead.)
5. Edit `/etc/alertmanager/alertmanager.yml` (email settings) and restart it.

## Add a customer (repeat per customer)

1. On the hub: `sudo HUB_ENDPOINT=<your-public-ip>:51820 /opt/monitoring/add-customer.sh <name> <number>`
   e.g. `add-customer.sh bwl 1`. It writes `/root/customers/<name>/wg0.conf` and
   `hub_password`. Copy those two files over with scp exactly as they are (don't
   paste from the screen: extra header lines break WireGuard).
2. On the customer's Prometheus container: `apt install wireguard-tools`, put the
   file at `/etc/wireguard/wg0.conf` (`chmod 600`), then
   `systemctl enable --now wg-quick@wg0` and check `ping 10.99.0.1`.
3. Add the `remote_write` block from `customer/remote_write.yml` to the
   customer's `prometheus.yml` (the `hub_password` file goes in `/etc/prometheus/`,
   `chmod 600`, `chown prometheus:prometheus`). Make sure `external_labels.customer`
   is set. Run `promtool check config` (on the hub it's `/usr/local/bin/promtool`), restart Prometheus.
   A `401` in `journalctl -u prometheus` means the password file doesn't match.
4. On the hub, open `http://<hub-ip>:9090` and query `up{customer="bwl"}`.
   You should see the customer's machines within a minute.
