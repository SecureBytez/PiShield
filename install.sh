#!/usr/bin/env bash
set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
PURPLE='\033[0;35m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

echo -e "${PURPLE}======================================================================${NC}"
echo -e "${GREEN}${BOLD}    🛡️  PiShield: Smart Home Threat Intelligence & Micro-SIEM Gateway  ${NC}"
echo -e "${BLUE}     Created by Jason Dong (@dongkeykong) | SecureBytez.com           ${NC}"
echo -e "${PURPLE}======================================================================${NC}"

if [ "$EUID" -ne 0 ]; then
  echo -e "${RED}[!] Please run as root: sudo ./install.sh${NC}"
  exit 1
fi

NON_INTERACTIVE=false
for arg in "$@"; do
    if [ "$arg" == "--non-interactive" ] || [ "$arg" == "--yes" ] || [ "$arg" == "-y" ]; then
        NON_INTERACTIVE=true
    fi
done

PI_IP=$(hostname -I 2>/dev/null | awk '{print $1}')
if [ -z "$PI_IP" ]; then
    PI_IP="127.0.0.1"
fi

# Load existing .env if present
if [ -f .env ]; then
    source .env 2>/dev/null || true
fi

TZ_VAL="${TZ:-America/New_York}"
WEB_PORT_VAL="${WEB_PORT:-80}"
SIEM_PORT_VAL="${SIEM_PORT:-9443}"
ADMIN_USER_VAL="${ADGUARD_ADMIN_USER:-admin}"
ADMIN_PASS_VAL="${ADGUARD_ADMIN_PASS:-pishield123}"
DISCORD_URL_VAL="${DISCORD_WEBHOOK_URL:-}"
TELEGRAM_TOKEN_VAL="${TELEGRAM_BOT_TOKEN:-}"
TELEGRAM_CHAT_VAL="${TELEGRAM_CHAT_ID:-}"

# ==============================================================================
# INTERACTIVE TERMINAL WIZARD (Runs if interactive terminal and not bypassed)
# ==============================================================================
if [ "$NON_INTERACTIVE" = false ] && [ -t 0 ]; then
    echo -e "\n${CYAN}${BOLD}┌─────────────────────────────────────────────────────────────┐${NC}"
    echo -e "${CYAN}${BOLD}│            🛡️  PiShield Appliance Setup Wizard               │${NC}"
    echo -e "${CYAN}${BOLD}├─────────────────────────────────────────────────────────────┤${NC}"
    echo -e "${CYAN}${BOLD}│  Guided setup: press Enter to accept recommended defaults!  │${NC}"
    echo -e "${CYAN}${BOLD}└─────────────────────────────────────────────────────────────┘${NC}\n"

    # Step 1: Detect Network & Interface
    echo -e "${GREEN}[Wizard 1/4] Network Environment:${NC}"
    echo -e "  Detected Host IP: ${BOLD}${GREEN}${PI_IP}${NC}"
    read -r -p "  Confirm or override Host IP [${PI_IP}]: " INPUT_IP
    if [ -n "$INPUT_IP" ]; then
        PI_IP="$INPUT_IP"
    fi

    # Step 2: Web Ports
    echo -e "\n${GREEN}[Wizard 2/4] Management Ports:${NC}"
    echo -e "  Default DNS Dashboard Port: ${BOLD}${WEB_PORT_VAL}${NC}"
    read -r -p "  Enter AdGuard Dashboard Web Port [${WEB_PORT_VAL}]: " INPUT_WEB_PORT
    if [ -n "$INPUT_WEB_PORT" ]; then
        WEB_PORT_VAL="$INPUT_WEB_PORT"
    fi

    echo -e "  Default Micro-SIEM Remediation Port: ${BOLD}${SIEM_PORT_VAL}${NC}"
    read -r -p "  Enter Micro-SIEM Web Port [${SIEM_PORT_VAL}]: " INPUT_SIEM_PORT
    if [ -n "$INPUT_SIEM_PORT" ]; then
        SIEM_PORT_VAL="$INPUT_SIEM_PORT"
    fi

    # Step 3: Admin Credentials
    echo -e "\n${GREEN}[Wizard 3/4] Web Admin Credentials:${NC}"
    read -r -p "  Admin Username [${ADMIN_USER_VAL}]: " INPUT_USER
    if [ -n "$INPUT_USER" ]; then
        ADMIN_USER_VAL="$INPUT_USER"
    fi
    read -r -p "  Admin Password [${ADMIN_PASS_VAL}]: " INPUT_PASS
    if [ -n "$INPUT_PASS" ]; then
        ADMIN_PASS_VAL="$INPUT_PASS"
    fi

    # Step 4: Notification Alerts (Discord / Telegram)
    echo -e "\n${GREEN}[Wizard 4/4] Automated Daily Threat Briefing & Alerts:${NC}"
    echo -e "  Receive 8:00 AM threat summaries & real-time IoT anomaly push alerts."
    echo -e "    ${BOLD}[1]${NC} Discord Webhook"
    echo -e "    ${BOLD}[2]${NC} Telegram Bot"
    echo -e "    ${BOLD}[3]${NC} Skip for now (Local Web SIEM only - default)"
    read -r -p "  Select alert option [1-3, default: 3]: " NOTIF_CHOICE

    if [ "$NOTIF_CHOICE" == "1" ]; then
        read -r -p "  Paste Discord Webhook URL: " INPUT_DISCORD
        if [ -n "$INPUT_DISCORD" ]; then
            DISCORD_URL_VAL="$INPUT_DISCORD"
            echo -e "  ${CYAN}[*] Testing Discord webhook...${NC}"
            HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" -X POST -H "Content-Type: application/json" -d '{"content": "🛡️ **PiShield Initialized**: Appliance test alert successful!"}' "$DISCORD_URL_VAL" || true)
            if [ "$HTTP_CODE" == "204" ] || [ "$HTTP_CODE" == "200" ]; then
                echo -e "  ${GREEN}✔ Discord Webhook Verified!${NC}"
            else
                echo -e "  ${YELLOW}⚠ Discord returned HTTP ${HTTP_CODE}. Saved URL, please verify in Discord.${NC}"
            fi
        fi
    elif [ "$NOTIF_CHOICE" == "2" ]; then
        read -r -p "  Paste Telegram Bot Token: " INPUT_TG_TOKEN
        read -r -p "  Paste Telegram Chat ID: " INPUT_TG_CHAT
        TELEGRAM_TOKEN_VAL="$INPUT_TG_TOKEN"
        TELEGRAM_CHAT_VAL="$INPUT_TG_CHAT"
    else
        echo -e "  ${BLUE}[i] Alert push notifications skipped. You can configure them later anytime.${NC}"
    fi

    # Write out .env atomically without needing manual nano
    cat <<EOF > .env
# Auto-generated by PiShield Setup Wizard on $(date)
TZ=${TZ_VAL}
WEB_PORT=${WEB_PORT_VAL}
SIEM_PORT=${SIEM_PORT_VAL}
ADGUARD_ADMIN_USER=${ADMIN_USER_VAL}
ADGUARD_ADMIN_PASS=${ADMIN_PASS_VAL}
TS_AUTHKEY=${TS_AUTHKEY:-}
DISCORD_WEBHOOK_URL=${DISCORD_URL_VAL}
TELEGRAM_BOT_TOKEN=${TELEGRAM_TOKEN_VAL}
TELEGRAM_CHAT_ID=${TELEGRAM_CHAT_VAL}
EOF
    echo -e "\n  ${GREEN}✔ Configuration saved to .env automatically!${NC}\n"
fi

# ==============================================================================
# CORE APPLIANCE DEPLOYMENT
# ==============================================================================

# 1. Verify Docker Engine
echo -e "${GREEN}[1/4] Checking Docker and Docker Compose prerequisites...${NC}"
if ! command -v docker &> /dev/null; then
    echo -e "${YELLOW}[*] Installing Docker engine...${NC}"
    curl -fsSL https://get.docker.com -o get-docker.sh
    sh get-docker.sh
    rm -f get-docker.sh
fi

if ! docker compose version &> /dev/null; then
    apt-get update && apt-get install -y docker-compose-plugin
fi

# 2. Resolve systemd-resolved DNS Port 53 conflict on modern Ubuntu / Debian
echo -e "${GREEN}[2/4] Checking port 53 availability...${NC}"
if netstat -tuln 2>/dev/null | grep -q ":53 "; then
    if systemctl is-active --quiet systemd-resolved 2>/dev/null; then
        echo -e "${YELLOW}[*] Freeing Port 53 from systemd-resolved stub listener...${NC}"
        sed -i 's/#DNSStubListener=yes/DNSStubListener=no/' /etc/systemd/resolved.conf 2>/dev/null || true
        systemctl restart systemd-resolved 2>/dev/null || true
    fi
fi

# 3. Create persistent directories and bootstrap threat intel & pre-seeded config
echo -e "${GREEN}[3/4] Initializing data volumes and pre-seeding DoH configuration...${NC}"
mkdir -p data/work data/conf feeds/ scripts/
touch feeds/threat_intel.txt
chmod -R 777 data/ feeds/
chmod +x scripts/*.sh 2>/dev/null || true

# Copy pre-configured AdGuard template if no existing configuration is present
if [ ! -f "data/conf/AdGuardHome.yaml" ]; then
    echo -e "${CYAN}[*] Seeding zero-wizard AdGuardHome.yaml (Quad9/Cloudflare DoH + CTI blocklist)...${NC}"
    cp conf/AdGuardHome.yaml.template data/conf/AdGuardHome.yaml
fi

# 4. Pull and Launch PiShield Stack
echo -e "${GREEN}[4/4] Building and launching PiShield containers...${NC}"
chmod +x scripts/*.sh 2>/dev/null || true
docker compose pull adguard tailscale || true
docker compose build sentry
docker compose up -d

# Summary & Instructions
echo -e "\n${PURPLE}======================================================================${NC}"
echo -e "${GREEN}${BOLD}[✓] PiShield is ACTIVE and Protecting Your Home Network!${NC}"
echo -e "${PURPLE}======================================================================${NC}"
echo -e "  🛡️ Micro-SIEM Console:  ${CYAN}${BOLD}http://${PI_IP}:${SIEM_PORT_VAL}${NC} (Incident Triage & Security Score)"
echo -e "  🌐 AdGuard Dashboard:   ${GREEN}${BOLD}http://${PI_IP}:${WEB_PORT_VAL}${NC}"
echo -e "  👤 Admin Username:      ${CYAN}${ADMIN_USER_VAL}${NC}"
echo -e "  🔑 Admin Password:      ${CYAN}${ADMIN_PASS_VAL}${NC}"
echo -e "  🛡️ Primary DNS Server:  ${GREEN}${PI_IP}${NC}"
echo -e "  🔐 Anti-ISP Snooping:  ${GREEN}Active (Quad9 & Cloudflare DNS-over-HTTPS)${NC}"
echo -e "  ⚡ Threat Intelligence: ${GREEN}Active (Abuse.ch URLhaus & ThreatFox C2 Feeds)${NC}"
echo -e "  🧠 Anomaly Detection:   ${GREEN}Active (Shannon Entropy DGA & Exfiltration Sensor)${NC}"
echo -e "  📡 Layer-2 Watchdog:    ${GREEN}Active (Passive ARP Device Discovery & MitM IDS)${NC}"
echo -e "${PURPLE}======================================================================${NC}"
echo -e "\n${YELLOW}${BOLD}How to Test Your Defense (The NetworkChuck Instant Canary):${NC}"
echo -e "  ./scripts/test-sentry.sh"
echo -e "\n${YELLOW}${BOLD}CRITICAL STEP: How to Protect All Household Devices (2-Minute Router Step):${NC}"
echo -e "  1. Log into your home Wi-Fi router (e.g. 192.168.1.1)."
echo -e "  2. Go to DHCP / LAN Settings."
echo -e "  3. Set Primary DNS server IP to: ${GREEN}${BOLD}${PI_IP}${NC}"
echo -e "  -> Every phone, smart TV, and IoT gadget will now automatically filter through PiShield!"
echo -e "${PURPLE}======================================================================${NC}\n"
