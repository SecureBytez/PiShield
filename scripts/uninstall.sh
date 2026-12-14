#!/usr/bin/env bash
# ==============================================================================
# PiShield Clean Uninstall / Reset Utility
# Stops containers and optionally removes intercepted DNS rules & data.
# ==============================================================================
set -e

echo "======================================================================"
echo "  🛡️  PiShield Clean Uninstall"
echo "======================================================================"

echo "[1/3] Stopping PiShield containers..."
docker compose down

echo "[2/3] Checking for rogue DNS iptables rules..."
if command -v iptables >/dev/null 2>&1; then
    iptables -t nat -D PREROUTING -p udp --dport 53 -j REDIRECT --to-port 53 2>/dev/null || true
    iptables -t nat -D PREROUTING -p tcp --dport 53 -j REDIRECT --to-port 53 2>/dev/null || true
    echo "  [✓] Cleaned any PiShield NAT DNS redirect rules."
fi

read -r -p "[3/3] Remove persistent ./data and ./feeds directories? [y/N]: " WIPE
if [[ "${WIPE}" =~ ^[Yy]$ ]]; then
    rm -rf ./data ./feeds
    echo "  [✓] Removed ./data and ./feeds."
else
    echo "  [*] Preserved ./data and ./feeds."
fi

echo "[✓] PiShield has been cleanly stopped."
