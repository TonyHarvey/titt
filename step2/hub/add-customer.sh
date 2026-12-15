#!/usr/bin/env bash
# Usage: add-customer.sh <customer-name> <number 1-200>
# Creates a WireGuard peer and a write login for one customer site.
set -euo pipefail
NAME="${1:?customer name}"; N="${2:?customer number}"
IP="10.99.0.$((10 + N))"
HUB_ENDPOINT="${HUB_ENDPOINT:-YOUR-PUBLIC-IP-OR-DNS:51820}"
umask 077
CKEY=$(wg genkey); CPUB=$(echo "$CKEY" | wg pubkey)
HPUB=$(cat /etc/wireguard/hub.pub)
PASS=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')

cat >> /etc/wireguard/wg0.conf <<WG

[Peer]
# customer: $NAME
PublicKey = $CPUB
AllowedIPs = $IP/32
WG
wg set wg0 peer "$CPUB" allowed-ips "$IP/32"

HASH=$(htpasswd -nbBC 12 "$NAME" "$PASS" | cut -d: -f2)
echo "  $NAME: $HASH" >> /etc/prometheus/web-config.yml
systemctl restart prometheus

OUTDIR=/root/customers/$NAME; mkdir -p "$OUTDIR"
cat > "$OUTDIR/wg0.conf" <<OUT
[Interface]
Address = $IP/32
PrivateKey = $CKEY

[Peer]
PublicKey = $HPUB
Endpoint = $HUB_ENDPOINT
AllowedIPs = 10.99.0.1/32
PersistentKeepalive = 25
OUT
echo "$PASS" > "$OUTDIR/hub_password"
echo "Created $OUTDIR/wg0.conf and $OUTDIR/hub_password"
echo "Copy BOTH files to the customer's Prometheus container exactly as they are:"
echo "  scp $OUTDIR/wg0.conf      root@<customer-prometheus>:/etc/wireguard/wg0.conf"
echo "  scp $OUTDIR/hub_password  root@<customer-prometheus>:/etc/prometheus/hub_password"
echo "Then delete $OUTDIR once the customer is connected."
