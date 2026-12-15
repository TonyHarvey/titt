#!/bin/sh
# Run as root on the HUB:  /opt/alert-assistant/add-lan-customer.sh <name>     e.g.  add-lan-customer.sh home
# Makes a write login on the hub's Prometheus for a site on the SAME network as the hub (no WireGuard needed).
# Running it again for the same name makes a new password (the old one stops working).
set -eu
NAME="${1:-}"
case "$NAME" in ""|*[!a-z0-9-]*) echo "Usage: $0 <name>  (lower-case letters, digits, -)"; exit 1;; esac
[ "$NAME" = admin ] && { echo "Pick another name"; exit 1; }
W=/etc/prometheus/web-config.yml
command -v htpasswd >/dev/null || apt-get install -y -qq apache2-utils >/dev/null
cp "$W" "$W.bak"
PASS=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')
HASH=$(htpasswd -nbBC 12 "$NAME" "$PASS" | cut -d: -f2)
sed -i "/^  $NAME: /d" "$W"
[ -z "$(tail -c1 "$W")" ] || echo >> "$W"     # make sure the last line ends before adding ours
echo "  $NAME: $HASH" >> "$W"
if command -v promtool >/dev/null && ! promtool check web-config "$W" >/dev/null 2>&1; then
  cp "$W.bak" "$W"; echo "!! web-config check failed; nothing changed"; exit 1
fi
systemctl restart prometheus
umask 077; mkdir -p "/root/customers/$NAME"; printf '%s\n' "$PASS" > "/root/customers/$NAME/hub_password"
echo ">> Login made for \"$NAME\". Password (also in /root/customers/$NAME/hub_password):"
echo "$PASS"
echo ">> On that site's Prometheus container run:  sh site/connect-hub.sh   and paste the password when asked."
echo "   Hub address to give it: $(hostname -I | cut -d' ' -f1)"
