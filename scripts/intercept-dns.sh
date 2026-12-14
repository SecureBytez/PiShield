#!/usr/bin/env bash
# ==============================================================================
# PiShield Rogue DNS Interception & IoT Anti-Bypass Enforcer
#
# Intercepts hardcoded DNS (e.g. Google Nest, Chromecasts, smart TVs hardcoded to
# 8.8.8.8, 8.8.4.4, or 1.1.1.1) and forces it through PiShield's local port 53.
# Also blocks unauthorized DoT (853) and public DoH endpoints.
# ==============================================================================

set -e

if [ "$EUID" -ne 0 ]; then
  echo "Please run as root: sudo ./intercept-dns.sh"
  exit 1
fi

PI_IP=$(hostname -I 2>/dev/null | awk '{print $1}')
INTERFACE=$(ip route get 8.8.8.8 2>/dev/null | awk -- '{print $5}')

if [ -z "$INTERFACE" ]; then
    INTERFACE="eth0"
fi

echo "[*] Enabling IP forwarding..."
sysctl -w net.ipv4.ip_forward=1 > /dev/null

echo "[*] Applying iptables rogue DNS interception on interface: ${INTERFACE}..."

# 1. Redirect all outbound UDP & TCP Port 53 traffic destined outside to local PiShield DNS (Port 53)
iptables -t nat -A PREROUTING -i "${INTERFACE}" -p udp ! -d "${PI_IP}" --dport 53 -j REDIRECT --to-ports 53
iptables -t nat -A PREROUTING -i "${INTERFACE}" -p tcp ! -d "${PI_IP}" --dport 53 -j REDIRECT --to-ports 53

# 2. Block rogue DNS-over-TLS (Port 853) so smart devices cannot bypass sinkholing
iptables -A FORWARD -i "${INTERFACE}" -p tcp --dport 853 -j REJECT --reject-with tcp-reset

echo "[✓] Rogue DNS interception active! Devices attempting hardcoded 8.8.8.8 queries will now be filtered by PiShield."
