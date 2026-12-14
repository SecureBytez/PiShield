<div align="center">

# 🛡️ PiShield

### **Autonomous Home Cyber Defense Appliance**

*Turn any \$35 Raspberry Pi into an autonomous cyber defense appliance, Micro-SIEM, and honeypot tripwire—running in **under 200 MB of RAM** with **zero monthly fees**.*

[![License: CC BY-NC-SA 4.0](https://img.shields.io/badge/License-CC%20BY--NC--SA%204.0-blue.svg)](https://creativecommons.org/licenses/by-nc-sa/4.0/)
[![Platform](https://img.shields.io/badge/Platform-Raspberry%20Pi%203%20%7C%204%20%7C%205%20%7C%20Linux%20x86__64-brightgreen.svg)]()
[![RAM Footprint](https://img.shields.io/badge/RAM%20Footprint-%3C%20200%20MB-orange.svg)]()
[![Docker](https://img.shields.io/badge/Docker-Compose%20v2-blue.svg)]()
[![Zero Cloud Fees](https://img.shields.io/badge/Cloud%20Fees-%240%2Fmo-success.svg)]()

**[⚡ 2-Minute Quickstart](#-2-minute-quickstart)** • **[🆚 Why Not Just Pi-hole?](#-pishield-vs-traditional-dns-blockers)** • **[🧪 Canary Self-Test](#-verify-your-defenses-in-10-seconds)** • **[🔒 Homelab VPN](#-optional-homelab-vpn--exit-node)**

</div>

---

> **"Nobody buys a smoke detector because they love combustion chemistry. They buy it because it sits quietly on the ceiling and screams before the house burns down."**

Your home Wi-Fi has 20–50 "black box" devices—smart TVs, cameras, robot vacuums, guest laptops, and kids' tablets. Most never receive security patches. Traditional DNS blockers only count blocked ads while remaining blind to **lateral port scans, ARP spoofing, DGA malware beacons, and exposed LAN ports**.

**PiShield** is a unified **Cyber Threat Intelligence (CTI) Gateway, Layer-2 IDS, Phantom Tripwire, and Micro-SIEM** built for normal households and homelabbers alike.

---

## ✨ What PiShield Actually Does

| Category | Capability |
| :--- | :--- |
| **🎯 Autonomous Threat Sinkhole** | Blocks live malware C2 servers, botnets, and phishing campaigns hourly via **Abuse.ch ThreatFox**, **URLhaus**, and **Phishing.Database**. |
| **🪤 Phantom Tripwire Decoys** | Zero-attack-surface non-parsing sockets on **Port 445 (SMB)** & **Port 23 (Telnet)**—catches ransomware worms (EternalBlue) and Mirai scanners the millisecond they probe your LAN. |
| **🎣 Anti-Phishing & DGA Heuristics** | Real-time **Shannon Entropy ($H > 3.75$)** DGA/DNS-tunneling sensor + **IDN Punycode (`xn--`)** and brand typosquatting guard. |
| **📡 Layer-2 ARP & MitM Watchdog** | Passive `/proc/net/arp` monitor alerts on unknown devices (with vendor OUI lookup) and detects **ARP cache poisoning / MitM** attacks. |
| **🔍 5-Port LAN Risky-Service Auditor** | Periodically audits home devices for accidentally exposed `21/FTP`, `23/Telnet`, `445/SMB`, `3389/RDP`, and `5900/VNC`. |
| **🔌 Physical Tamper & WAN Watchdog** | Alerts if an **unknown USB device** is plugged into the Pi or if your **public WAN IP** changes. |
| **🎛️ Micro-SIEM & 1-Click Triage** | Embedded web console (`:9443`) with optional `SIEM_PIN` lock, **0–100 Household Security Score**, **1-Click Device Quarantine**, **1-Click Domain Block/Allow**, and **Kids Safe** device profiles. |
| **☕ Coffee-Ready Briefings** | **8:00 AM Daily Morning Briefing** + **Sunday Weekly Privacy Report** pushed to **Discord** or **Telegram**. |
| **🔒 Opt-In Homelab VPN** | Built-in **Tailscale** mesh node with optional **Exit Node** (`TS_EXIT_NODE=true`) and **LAN Subnet Router** (`TS_SUBNET_ROUTES`). |

---

## 🆚 PiShield vs. Traditional DNS Blockers

| Feature | Pi-hole / Stock AdGuard | Commercial Appliances (\$300+) | 🛡️ **PiShield** |
| :--- | :---: | :---: | :---: |
| **Network-Wide Ad & Tracker Blocking** | ✅ | ✅ | **✅ (AdGuard Home + DoH)** |
| **Live Malware C2 & Phishing Feeds** | ❌ (Static lists) | ✅ (Paid subscription) | **✅ (Hourly ThreatFox & URLhaus)** |
| **Phantom Tripwire Honeypot (445 / 23)** | ❌ | ❌ | **✅ (Zero-attack-surface)** |
| **DGA Entropy & Typosquatting Guard** | ❌ | ⚠️ (Cloud-dependent) | **✅ (100% Local)** |
| **Layer-2 ARP Spoofing / MitM IDS** | ❌ | ✅ | **✅** |
| **1-Click Device Quarantine & Kids Safe** | ❌ | ✅ | **✅** |
| **0–100 Household Security Score** | ❌ | ⚠️ | **✅** |
| **Monthly Subscription** | \$0 | \$10–\$20/mo | **\$0 Forever** |
| **RAM Footprint** | ~150–250 MB | Dedicated hardware | **< 200 MB** |

---

## 🏗️ Architecture

```text
          [ Smart TVs / Cameras / Laptops / Phones / IoT ]
                                 │
       ┌─────────────────────────┼─────────────────────────┐
       │                         │                         │
  (DNS :53)                (Layer-2 ARP)          (Lateral Scan :445/:23)
       ▼                         ▼                         ▼
┌──────────────┐         ┌──────────────┐         ┌──────────────────┐
│ AdGuard Home │         │ Passive IDS  │         │ Phantom Tripwire │
│ • DoH/DNSSEC │         │ • OUI Lookup │         │ • Zero-Parse     │
│ • Ad/Kids    │         │ • MitM Guard │         │ • Instant Alert  │
└──────┬───────┘         └──────┬───────┘         └────────┬─────────┘
       └────────────────────────┼──────────────────────────┘
                                ▼
              ┌───────────────────────────────────┐
              │   🛡️ PiShield Sentry (:9443)      │
              │ • 0–100 Household Security Score  │
              │ • DGA Entropy & Phishing Guard    │
              │ • 5-Port LAN Auditor & USB Guard  │
              │ • 1-Click Quarantine & Profiles   │
              │ • Discord / Telegram Briefings    │
              └───────────────────────────────────┘
```

---

## ⚡ 2-Minute Quickstart

```bash
git clone https://github.com/dongkeykong/PiShield.git
cd PiShield
sudo ./install.sh
```

> **Headless / Automated Deploy:** Run `sudo ./install.sh --non-interactive` (or `-y`) to deploy with defaults.

### Point Your Router to PiShield
1. Open your router admin page (e.g., `http://192.168.1.1`).
2. Under **DHCP / LAN DNS**, set **Primary DNS** to your Raspberry Pi's IP address.
3. Save. Every device on your Wi-Fi is now protected—**no client apps required**.

---

## 🖥️ Management Consoles

* **🛡️ Micro-SIEM & Remediation Console:** `http://<your-pi-ip>:9443`
  *(Optional PIN lock: set `SIEM_PIN=yourpin` in `.env`)*
* **🌐 AdGuard Home DNS Dashboard:** `http://<your-pi-ip>`
  *(Default login: `admin` / `pishield123` — change in AdGuard Settings)*

---

## 🧪 Verify Your Defenses in 10 Seconds

Don't guess if your security works—prove it locally with zero risk:

```bash
./scripts/test-sentry.sh
```

The canary suite safely tests:
1. Local Port 53 DNS resolution
2. Live Abuse.ch malware sinkhole blocking (`test.urlhaus.abuse.ch`)
3. Synthetic high-entropy DGA burst detection
4. Phantom Tripwire decoys (`445` SMB & `23` Telnet)
5. Micro-SIEM API & live Household Security Score (`:9443`)

---

## 🔒 Optional: Homelab VPN & Exit Node

Enable encrypted remote access to your home DNS and LAN without opening router ports by adding your Tailscale key in `.env`:

```env
TS_AUTHKEY=tskey-auth-...
TS_EXIT_NODE=true              # Route all remote traffic through your Pi
TS_SUBNET_ROUTES=192.168.1.0/24 # Reach home NAS/servers remotely
```

---

## 🧰 Operations & Maintenance

| Task | Command |
| :--- | :--- |
| **Catch hardcoded IoT DNS (`8.8.8.8`)** | `sudo ./scripts/intercept-dns.sh` |
| **Backup config & SIEM state** | `./scripts/backup.sh backup` |
| **Restore from backup** | `./scripts/backup.sh restore ./backups/<file>.tar.gz` |
| **Clean uninstall** | `sudo ./scripts/uninstall.sh` |
| **Auto-patching** | Built-in via **Watchtower** (every Sunday at 3:30 AM) |

---

## 📄 License & Commercial Use

Engineered by **Jason Dong** ([@dongkeykong](https://github.com/dongkeykong)) & **[SecureBytez.com](https://securebytez.com)**.

* **Personal & Homelab Use:** Free and open under **[Creative Commons CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/)**.
* **Commercial / White-Label Licensing:** Contact **[licensing@securebytez.com](mailto:licensing@securebytez.com)**.

<div align="center">

**If PiShield helps protect your home network, drop a ⭐ Star on the repo!**

</div>
