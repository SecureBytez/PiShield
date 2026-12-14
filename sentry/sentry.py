"""
PiShield Unified Sentry, IDS, Micro-SIEM & Tripwire Engine
"The Amazon Echo of Home Network Security"

Core Capabilities:
1. Threat Intel Ingestion with Rich Metadata (Malware Family, Confidence, Threat Type)
2. Device Friendly Name & Reverse DNS Resolution
3. Passive ARP Monitor: New Device Discovery & Vendor OUI Identification
4. Layer 2 MitM & ARP Cache Poisoning Attack Sensor
5. Lateral Movement "Phantom Tripwire" Decoy:
   - Zero-attack-surface non-processing honeypot sockets (SMB 445 & Telnet 23)
   - Catches ransomware worms (EternalBlue), Mirai botnet sprayers, & rogue port scans instantly
6. DGA (Domain Generation Algorithm) & High-Entropy DNS Tunneling Anomaly Heuristics
7. Micro-SIEM API & Embedded Security Dashboard with:
   - 0-100 Household Security Score (FICO score for your home Wi-Fi)
   - 1-Click Device Quarantine (Full Isolation)
   - 1-Click Domain Triage (Instant Global Block / Instant Whitelist)
   - Real-Time Defense Posture Canary (Upstream DoH, Feed Freshness, CTI Verification)
8. Automated Daily 8:00 AM Morning Security Briefing (Discord / Telegram)
9. Discord & Telegram Push Alerts with Threat Context and Incident Cooldowns
10. Crash-Resilient State Persistence & Graceful Startup Sync
"""

import os
import sys
import time
import math
import json
import socket
import select
import threading
import base64
import hmac
from collections import defaultdict, deque
from http.server import HTTPServer, BaseHTTPRequestHandler
import requests

OUTPUT_FILE = "/feeds/threat_intel.txt"
STATE_FILE = "/data/siem_state.json"
ARP_TABLE_PATH = "/proc/net/arp"
HARVEST_INTERVAL = int(os.getenv("UPDATE_INTERVAL_SECONDS", "14400"))  # 4 Hours
DISCORD_URL = os.getenv("DISCORD_WEBHOOK_URL", "").strip()
TELEGRAM_BOT = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_CHAT = os.getenv("TELEGRAM_CHAT_ID", "").strip()

ADGUARD_API_URL = os.getenv("ADGUARD_API_URL", "http://adguard:80").rstrip("/")
ADGUARD_USER = os.getenv("ADGUARD_USER", "admin")
ADGUARD_PASS = os.getenv("ADGUARD_PASSWORD", "pishield123")
SIEM_PORT = int(os.getenv("SIEM_PORT", "9443"))
SIEM_PIN = os.getenv("SIEM_PIN", "").strip()
ENABLE_STATUS_LED = os.getenv("ENABLE_STATUS_LED", "false").strip().lower() == "true"

# Threat Intelligence Metadata Mapping: domain -> { "malware": "...", "threat_type": "...", "source": "..." }
ioc_metadata = {}
ioc_lock = threading.Lock()
last_harvest_time = 0

# Alert cooldown cache: { (client_ip, alert_key): last_alert_epoch }
alert_cooldowns = {}
COOLDOWN_WINDOW_SECONDS = 600  # 10 minutes

# Device Identification Cache: ip -> friendly_name
device_name_cache = {}

# Discovered Devices Registry: mac -> { "ip": ..., "mac": ..., "first_seen": ..., "vendor": ..., "name": ... }
known_devices = {}
device_lock = threading.Lock()

# ARP IP-to-MAC Mapping for MitM Detection: ip -> mac
gateway_ip = None
gateway_mac = None

# SIEM Incident Buffer (In-memory ring buffer of recent incidents)
MAX_INCIDENTS = 100
siem_incidents = deque(maxlen=MAX_INCIDENTS)
incidents_lock = threading.Lock()

# Anomaly Tracking: client_ip -> deque of timestamps for high-entropy / rapid bursts
client_entropy_tracker = defaultdict(lambda: deque(maxlen=30))

# Quarantined Clients: set of client IPs currently under active DNS isolation
quarantined_clients = set()

# Morning Digest Tracker
last_digest_day = None

# Decoy Tripwire Port Definitions: port -> service label
TRIPWIRE_PORTS = {
    445: "Microsoft SMB File Share (Ransomware/EternalBlue Decoy)",
    23: "Telnet Service (IoT Botnet / Mirai Decoy)"
}

COMMON_OUIS = {
    "b8:27:eb": "Raspberry Pi Foundation",
    "dc:a6:32": "Raspberry Pi Foundation",
    "e4:5f:01": "Raspberry Pi Foundation",
    "28:cd:c1": "Raspberry Pi Trading",
    "00:1a:11": "Google Nest",
    "f4:f5:e8": "Google / Chromecast",
    "d8:6c:63": "Google Home",
    "54:60:09": "Google LLC",
    "00:bb:3a": "Amazon Echo / Ring",
    "fc:65:de": "Amazon Echo / Alexa",
    "ac:63:be": "Amazon Technologies",
    "68:54:fd": "Amazon Technologies",
    "bc:d0:74": "Apple, Inc.",
    "3c:22:fb": "Apple, Inc.",
    "f0:18:98": "Apple, Inc.",
    "a4:83:e7": "Apple, Inc.",
    "28:6b:35": "Apple, Inc.",
    "00:0c:29": "VMware Virtual Machine",
    "00:50:56": "VMware Virtual Machine",
    "50:c7:bf": "TP-Link Kasa Smart",
    "60:a4:4c": "TP-Link Smart Home",
    "70:4f:57": "Tuya Smart IoT",
    "10:2c:6b": "Tuya Smart IoT",
    "2c:aa:8e": "Wyze Labs Camera",
    "7c:78:b2": "Anker / Eufy Security",
    "00:04:4b": "NVIDIA Shield",
    "e0:76:d0": "Samsung Smart TV",
    "a8:23:fe": "LG Electronics Smart TV",
    "58:2f:40": "Roku Streaming Stick",
    "b0:a7:37": "Sonos Speaker",
}

def get_vendor_from_mac(mac):
    if not mac or mac == "00:00:00:00:00:00":
        return "Unknown Vendor"
    prefix = mac.lower()[:8]
    return COMMON_OUIS.get(prefix, "Generic Network Device")

def calculate_entropy(text):
    if not text:
        return 0.0
    entropy = 0.0
    text_len = len(text)
    freq = defaultdict(int)
    for c in text:
        freq[c] += 1
    for count in freq.values():
        p = count / text_len
        entropy -= p * math.log2(p)
    return entropy

def resolve_device_name(ip):
    if not ip or ip in ("Unknown", "127.0.0.1", "::1"):
        return "Local Host"
    if ip in device_name_cache:
        return device_name_cache[ip]
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        device_name_cache[ip] = host
        return host
    except Exception:
        name = f"Device-{ip.split('.')[-1]}" if "." in ip else ip
        device_name_cache[ip] = name
        return name

def compute_security_score():
    score = 100
    deductions = []
    recent_threats = len([inc for inc in siem_incidents if inc.get("domain") not in ("LAYER-2-ARP-SPOOF", "CANARY-TRIPWIRE-PROBE")])
    if recent_threats > 0:
        penalty = min(recent_threats * 5, 25)
        score -= penalty
        deductions.append(f"-{penalty} pts: {recent_threats} malicious threat beacons detected")

    mitm_count = len([inc for inc in siem_incidents if inc.get("domain") == "LAYER-2-ARP-SPOOF"])
    if mitm_count > 0:
        score -= 30
        deductions.append("-30 pts: Active Layer-2 ARP Spoofing / MitM Attack detected")

    tripwire_count = len([inc for inc in siem_incidents if inc.get("domain") == "CANARY-TRIPWIRE-PROBE"])
    if tripwire_count > 0:
        score -= 25
        deductions.append("-25 pts: Lateral Network Tripwire Honeypot Triggered")

    if len(quarantined_clients) > 0:
        penalty = min(len(quarantined_clients) * 10, 20)
        score -= penalty
        deductions.append(f"-{penalty} pts: {len(quarantined_clients)} device(s) in quarantine")

    posture = check_security_posture()
    if not posture.get("doh_active", True):
        score -= 20
        deductions.append("-20 pts: Upstream DNS encryption (DoH) is inactive")

    score = max(0, min(100, score))
    grade = "A+" if score >= 95 else ("A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else "F")))
    return {
        "score": score,
        "grade": grade,
        "deductions": deductions,
        "summary": "Excellent Defense Posture" if score >= 90 else ("Needs Attention" if score >= 75 else "Threat Detected!")
    }

def check_security_posture():
    auth = (ADGUARD_USER, ADGUARD_PASS) if ADGUARD_USER else None
    posture = {
        "status": "Optimal",
        "doh_active": True,
        "threat_feed_count": len(ioc_metadata),
        "last_harvest": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(last_harvest_time)) if last_harvest_time else "Just Now",
        "quarantined_count": len(quarantined_clients),
        "upstream_servers": ["Quad9 (DoH)", "Cloudflare (DoH)"]
    }
    try:
        res = requests.get(f"{ADGUARD_API_URL}/control/dns_info", auth=auth, timeout=4)
        if res.status_code == 200:
            upstreams = res.json().get("upstream_dns", [])
            has_doh = any("https://" in u for u in upstreams)
            posture["doh_active"] = has_doh
            posture["upstream_servers"] = upstreams[:2]
    except Exception:
        posture["status"] = "Degraded (AdGuard sync error)"
    return posture

def load_persistent_state():
    global quarantined_clients, known_devices
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, "r") as f:
                data = json.load(f)
                quarantined_clients = set(data.get("quarantined_clients", []))
                saved_devices = data.get("known_devices", {})
                with device_lock:
                    known_devices = saved_devices
                saved_incidents = data.get("incidents", [])
                with incidents_lock:
                    for inc in reversed(saved_incidents):
                        siem_incidents.appendleft(inc)
            print(f"[✓] [State] Restored {len(saved_incidents)} incidents, {len(known_devices)} devices, and {len(quarantined_clients)} quarantined clients.")
        except Exception as e:
            print(f"[!] [State] Warning loading {STATE_FILE}: {e}")

def save_persistent_state():
    try:
        os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
        tmp_file = STATE_FILE + ".tmp"
        with incidents_lock:
            incidents_list = list(siem_incidents)
        with device_lock:
            devices_dict = known_devices.copy()
        with open(tmp_file, "w") as f:
            json.dump({
                "quarantined_clients": list(quarantined_clients),
                "known_devices": devices_dict,
                "incidents": incidents_list
            }, f, indent=2)
        os.replace(tmp_file, STATE_FILE)
    except Exception as e:
        print(f"[!] [State] Failed to persist state: {e}")

def wait_for_adguard_ready():
    print("[*] [Startup] Waiting for AdGuard Home engine to become ready...")
    auth = (ADGUARD_USER, ADGUARD_PASS) if ADGUARD_USER else None
    url = f"{ADGUARD_API_URL}/control/status"
    attempts = 0
    while True:
        try:
            res = requests.get(url, auth=auth, timeout=3)
            if res.status_code == 200:
                print("[✓] [Startup] AdGuard Home engine is online and responsive.")
                return True
        except Exception:
            pass
        attempts += 1
        if attempts % 5 == 0:
            print("  ...still waiting for AdGuard DNS engine...")
        time.sleep(2)

def harvest_threat_intel():
    global ioc_metadata, last_harvest_time
    print("[*] [Harvester] Aggregating live CTI feeds with MITRE & Malware Family tags...")
    new_metadata = {}

    try:
        print("  -> Fetching ThreatFox feed...")
        r = requests.get("https://threatfox.abuse.ch/downloads/hostfile/", timeout=25)
        if r.status_code == 200:
            for line in r.text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split()
                if len(parts) >= 2 and parts[0] in ("127.0.0.1", "0.0.0.0"):
                    domain = parts[1].strip().lower().lstrip("*.").rstrip(".")
                    if "." in domain and not any(c in domain for c in ("/", ":", "\\", "@")):
                        new_metadata[domain] = {
                            "malware": "Botnet / C2 Infrastructure",
                            "threat_type": "Command & Control (C2)",
                            "source": "Abuse.ch ThreatFox",
                            "confidence": "High"
                        }
    except Exception as e:
        print(f"  [!] ThreatFox fetch failed: {e}")

    try:
        print("  -> Fetching URLhaus malware distribution feed...")
        r = requests.get("https://urlhaus.abuse.ch/downloads/hostfile/", timeout=25)
        if r.status_code == 200:
            for line in r.text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split()
                if len(parts) >= 2 and parts[0] in ("127.0.0.1", "0.0.0.0"):
                    domain = parts[1].strip().lower().lstrip("*.").rstrip(".")
                    if "." in domain and domain not in new_metadata:
                        new_metadata[domain] = {
                            "malware": "Malware Dropper / Payload Delivery",
                            "threat_type": "Malware Distribution",
                            "source": "Abuse.ch URLhaus",
                            "confidence": "High"
                        }
    except Exception as e:
        print(f"  [!] URLhaus fetch failed: {e}")

    try:
        print("  -> Fetching Phishing Database...")
        r = requests.get("https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt", timeout=25)
        if r.status_code == 200:
            for line in r.text.splitlines():
                domain = line.strip().lower().lstrip("*.").rstrip(".")
                if "." in domain and not any(c in domain for c in ("/", ":", "\\", "@")) and domain not in new_metadata:
                    new_metadata[domain] = {
                        "malware": "Phishing / Credential Harvester",
                        "threat_type": "Social Engineering",
                        "source": "Phishing.Database",
                        "confidence": "High"
                    }
    except Exception as e:
        print(f"  [!] Phishing feed fetch failed: {e}")

    if not new_metadata:
        print("[!] [Harvester] No IOCs retrieved. Retaining existing database.")
        return

    with ioc_lock:
        ioc_metadata = new_metadata.copy()
    last_harvest_time = time.time()

    os.makedirs(os.path.dirname(OUTPUT_FILE), exist_ok=True)
    tmp_file = OUTPUT_FILE + ".tmp"
    with open(tmp_file, "w") as f:
        f.write("# PiShield Threat Intelligence Aggregated Blocklist\n")
        f.write(f"# Updated: {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())}\n")
        f.write(f"# Total Blocked Threat Domains: {len(new_metadata):,}\n\n")
        for d in sorted(new_metadata.keys()):
            f.write(f"||{d}^\n")

    os.replace(tmp_file, OUTPUT_FILE)
    print(f"[✓] [Harvester] Saved {len(new_metadata):,} active threat IOCs with threat metadata to {OUTPUT_FILE}")
    notify_adguard_refresh()

def notify_adguard_refresh():
    try:
        url = f"{ADGUARD_API_URL}/control/filtering/refresh"
        auth = (ADGUARD_USER, ADGUARD_PASS) if ADGUARD_USER else None
        res = requests.post(url, auth=auth, json={"whitelist": False}, timeout=8)
        if res.status_code in (200, 204):
            print("[✓] [Harvester] AdGuard filter list reloaded.")
    except Exception as e:
        print(f"[*] [Harvester] AdGuard filter refresh notice deferred: {e}")

def load_initial_iocs():
    global ioc_metadata
    if os.path.exists(OUTPUT_FILE):
        cached = {}
        with open(OUTPUT_FILE, "r") as f:
            for line in f:
                line = line.strip()
                if line.startswith("||") and line.endswith("^"):
                    domain = line[2:-1].lower()
                    cached[domain] = {
                        "malware": "Active CTI Threat",
                        "threat_type": "Command & Control / Malware",
                        "source": "PiShield Cached Feed",
                        "confidence": "High"
                    }
        with ioc_lock:
            ioc_metadata = cached
        print(f"[✓] [Startup] Loaded {len(cached):,} cached threat IOCs into memory.")

def get_threat_info(domain):
    if not domain:
        return None
    domain = domain.lower().rstrip(".")
    with ioc_lock:
        if domain in ioc_metadata:
            return ioc_metadata[domain]
        parts = domain.split(".")
        if len(parts) > 2:
            root = ".".join(parts[-2:])
            if root in ioc_metadata:
                return ioc_metadata[root]
    return None

def record_incident(incident):
    with incidents_lock:
        siem_incidents.appendleft(incident)
    save_persistent_state()

def quarantine_client(client_ip, block=True):
    global quarantined_clients
    try:
        auth = (ADGUARD_USER, ADGUARD_PASS) if ADGUARD_USER else None
        rule_url = f"{ADGUARD_API_URL}/control/filtering/set_rules"
        status_res = requests.get(f"{ADGUARD_API_URL}/control/filtering/status", auth=auth, timeout=5)
        curr_rules = status_res.json().get("user_rules", []) if status_res.status_code == 200 else []
        q_rule = f"||*^$client='{client_ip}'"

        if block:
            if q_rule not in curr_rules:
                curr_rules.append(q_rule)
                requests.post(rule_url, auth=auth, json={"rules": curr_rules}, timeout=5)
            quarantined_clients.add(client_ip)
            save_persistent_state()
            print(f"[!] [SIEM] Isolated client {client_ip} from internet DNS.")
            return True
        else:
            if q_rule in curr_rules:
                curr_rules.remove(q_rule)
                requests.post(rule_url, auth=auth, json={"rules": curr_rules}, timeout=5)
            quarantined_clients.discard(client_ip)
            save_persistent_state()
            print(f"[✓] [SIEM] Lifted quarantine for client {client_ip}.")
            return True
    except Exception as e:
        print(f"[!] Error toggling quarantine for {client_ip}: {e}")
        return False

def triage_domain(domain, action="block"):
    try:
        auth = (ADGUARD_USER, ADGUARD_PASS) if ADGUARD_USER else None
        rule_url = f"{ADGUARD_API_URL}/control/filtering/set_rules"
        status_res = requests.get(f"{ADGUARD_API_URL}/control/filtering/status", auth=auth, timeout=5)
        curr_rules = status_res.json().get("user_rules", []) if status_res.status_code == 200 else []

        clean_d = domain.lower().lstrip("*.").rstrip(".")
        block_rule = f"||{clean_d}^"
        allow_rule = f"@@||{clean_d}^"

        if action == "block":
            if allow_rule in curr_rules:
                curr_rules.remove(allow_rule)
            if block_rule not in curr_rules:
                curr_rules.append(block_rule)
        elif action == "allow":
            if block_rule in curr_rules:
                curr_rules.remove(block_rule)
            if allow_rule not in curr_rules:
                curr_rules.append(allow_rule)

        requests.post(rule_url, auth=auth, json={"rules": curr_rules}, timeout=5)
        print(f"[✓] [SIEM Triage] Applied {action.upper()} rule for domain: {clean_d}")
        return True
    except Exception as e:
        print(f"[!] Error triaging domain {domain}: {e}")
        return False

def dispatch_push_alert(client_ip, title, description, fields, severity="warning", alert_key=None):
    now = time.time()
    key = (client_ip, alert_key or title)
    last_sent = alert_cooldowns.get(key, 0)
    if (now - last_sent) < COOLDOWN_WINDOW_SECONDS:
        return
    alert_cooldowns[key] = now

    color = 15158332 if severity == "critical" else (16753920 if severity == "warning" else 3066993)
    print(f"\n🚨 [{title.upper()}] {description}\n")

    if DISCORD_URL:
        try:
            payload = {
                "username": "PiShield Security Watchdog",
                "avatar_url": "https://raw.githubusercontent.com/dongkeykong/PiShield/main/logo.png",
                "embeds": [{
                    "title": title,
                    "description": description,
                    "color": color,
                    "fields": fields,
                    "footer": {"text": "PiShield Gateway • SecureBytez.com"}
                }]
            }
            requests.post(DISCORD_URL, json=payload, timeout=5)
        except Exception as e:
            print(f"[!] Discord alert delivery failed: {e}")

    if TELEGRAM_BOT and TELEGRAM_CHAT:
        try:
            field_text = "\n".join([f"• **{f['name']}:** {f['value']}" for f in fields])
            tg_msg = f"{title}\n{description}\n\n{field_text}"
            tg_url = f"https://api.telegram.org/bot{TELEGRAM_BOT}/sendMessage"
            requests.post(tg_url, json={"chat_id": TELEGRAM_CHAT, "text": tg_msg, "parse_mode": "Markdown"}, timeout=5)
        except Exception as e:
            print(f"[!] Telegram alert delivery failed: {e}")

def dispatch_daily_morning_briefing():
    sec = compute_security_score()
    posture = check_security_posture()
    
    title = f"☀️ PiShield Daily Morning Briefing • Score: {sec['score']}/100 ({sec['grade']})"
    desc = f"Your home network is actively protected. {sec['summary']}."
    fields = [
        {"name": "Security Score", "value": f"**{sec['score']}/100** (Grade {sec['grade']})", "inline": True},
        {"name": "Connected Devices", "value": f"**{len(known_devices)}** active", "inline": True},
        {"name": "Active Malicious IOCs", "value": f"**{len(ioc_metadata):,}** blocked", "inline": True},
        {"name": "Quarantined Devices", "value": f"**{len(quarantined_clients)}**", "inline": True},
        {"name": "Encrypted Upstream", "value": "Quad9 + Cloudflare (DoH)", "inline": True},
        {"name": "Recent Threats Blocked", "value": f"**{len(siem_incidents)}** incidents logged", "inline": True}
    ]
    dispatch_push_alert("0.0.0.0", title, desc, fields, severity="info", alert_key=f"morning-briefing-{time.strftime('%Y%m%d')}")

def update_status_led(score):
    """Optionally drives Raspberry Pi onboard ACT LED when ENABLE_STATUS_LED=true."""
    if not ENABLE_STATUS_LED:
        return
    val = "1" if score >= 80 else "0"
    for led_path in ("/sys/class/leds/ACT/brightness", "/sys/class/leds/led0/brightness"):
        if os.path.exists(led_path):
            try:
                with open(led_path, "w") as f:
                    f.write(val)
                return
            except Exception:
                pass

def set_device_alias(ip, alias):
    clean_alias = (alias or "").strip()[:48]
    if not ip or not clean_alias:
        return False
    with device_lock:
        for mac, dev in known_devices.items():
            if dev.get("ip") == ip:
                dev["hostname"] = clean_alias
                save_state()
                return True
    return False

def set_device_profile(client_ip, profile):
    """Applies 1-click Kids Safe (SafeSearch + Adult/Social block) or Strict IoT profile via AdGuard."""
    if not client_ip or profile not in ("standard", "kids_safe", "strict_iot"):
        return False
    try:
        auth = (ADGUARD_USER, ADGUARD_PASS)
        safesearch = (profile == "kids_safe")
        blocked_services = ["tiktok", "tinder", "roblox"] if profile == "kids_safe" else []
        payload = {
            "name": f"PiShield-{client_ip}",
            "ids": [client_ip],
            "use_global_settings": (profile == "standard"),
            "filtering_enabled": True,
            "parental_enabled": (profile == "kids_safe"),
            "safebrowsing_enabled": True,
            "safesearch_enabled": safesearch,
            "use_global_blocked_services": (profile == "standard"),
            "blocked_services": blocked_services,
        }
        r = requests.post(f"{ADGUARD_API_URL}/control/clients/update", auth=auth, json={"name": f"PiShield-{client_ip}", "data": payload}, timeout=5)
        if r.status_code != 200:
            requests.post(f"{ADGUARD_API_URL}/control/clients/add", auth=auth, json=payload, timeout=5)
        with device_lock:
            for dev in known_devices.values():
                if dev.get("ip") == client_ip:
                    dev["profile"] = profile
                    save_state()
        return True
    except Exception as e:
        print(f"[!] Profile update failed for {client_ip}: {e}")
        return False

def dispatch_weekly_privacy_report():
    sec = compute_security_score()
    with device_lock:
        devs = list(known_devices.values())
    top_names = ", ".join([d.get("hostname", d.get("ip", "Unknown")) for d in devs[:3]]) or "No devices recorded"
    title = f"📊 PiShield Weekly Privacy Report • Score: {sec['score']}/100 ({sec['grade']})"
    desc = "Your weekly household privacy & tracker digest."
    fields = [
        {"name": "Tracked Devices", "value": f"**{len(devs)}** ({top_names})", "inline": False},
        {"name": "Threats Neutralized", "value": f"**{len(siem_incidents)}** total incidents", "inline": True},
        {"name": "Active IOCs", "value": f"**{len(ioc_metadata):,}**", "inline": True},
    ]
    dispatch_push_alert("0.0.0.0", title, desc, fields, severity="info", alert_key=f"weekly-report-{time.strftime('%Y%W')}")

def morning_briefing_daemon():
    global last_digest_day
    last_weekly_week = ""
    while True:
        try:
            now = time.localtime()
            current_day = now.tm_yday
            if now.tm_hour == 8 and now.tm_min <= 5 and last_digest_day != current_day:
                dispatch_daily_morning_briefing()
                last_digest_day = current_day
            current_week = time.strftime("%Y%W", now)
            if now.tm_wday == 6 and now.tm_hour == 18 and now.tm_min <= 5 and last_weekly_week != current_week:
                dispatch_weekly_privacy_report()
                last_weekly_week = current_week
            update_status_led(compute_security_score()["score"])
        except Exception:
            pass
        time.sleep(60)

def start_phantom_tripwire_listeners():
    listeners = []
    for port in TRIPWIRE_PORTS:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("0.0.0.0", port))
            s.listen(5)
            s.setblocking(False)
            listeners.append((s, port))
            print(f"[✓] [Tripwire] Phantom Decoy Listener armed on Port {port} ({TRIPWIRE_PORTS[port]}).")
        except Exception as e:
            print(f"[*] [Tripwire] Note: Port {port} unavailable on host: {e}")

    if not listeners:
        return

    sock_map = {s: port for s, port in listeners}

    def listener_loop():
        while True:
            try:
                readable, _, _ = select.select(list(sock_map.keys()), [], [], 2.0)
                for s in readable:
                    port = sock_map[s]
                    try:
                        conn, addr = s.accept()
                        attacker_ip = addr[0]
                        conn.close()

                        device_name = resolve_device_name(attacker_ip)
                        service_name = TRIPWIRE_PORTS.get(port, f"Port {port}")

                        record_incident({
                            "id": int(time.time() * 1000),
                            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
                            "client_ip": attacker_ip,
                            "device_name": device_name,
                            "domain": "CANARY-TRIPWIRE-PROBE",
                            "malware": f"Unauthorized Lateral Scan: {service_name}",
                            "threat_type": "Lateral Movement / Worm Scan",
                            "source": "PiShield Phantom Tripwire",
                            "quarantined": attacker_ip in quarantined_clients
                        })

                        dispatch_push_alert(
                            attacker_ip,
                            "🚨 CRITICAL: Lateral Network Tripwire Triggered!",
                            f"An unauthorized device attempted to scan a decoy service on your network.",
                            [
                                {"name": "Intruder / Device", "value": f"**{device_name}** (`{attacker_ip}`)", "inline": True},
                                {"name": "Decoy Port Targeted", "value": f"`Port {port}` ({service_name})", "inline": True},
                                {"name": "Attack Category", "value": "Lateral Network Reconnaissance", "inline": False},
                                {"name": "Recommended Action", "value": "⚠️ Quarantine Device via Micro-SIEM", "inline": False}
                            ],
                            severity="critical",
                            alert_key=f"tripwire-{attacker_ip}-{port}"
                        )
                    except Exception:
                        pass
            except Exception:
                time.sleep(1)

    t = threading.Thread(target=listener_loop, daemon=True)
    t.start()

def monitor_arp_and_network_ids():
    global gateway_ip, gateway_mac
    print("[*] [IDS] Passive ARP & Layer 2 Network Watchdog started.")

    while True:
        try:
            if os.path.exists(ARP_TABLE_PATH):
                with open(ARP_TABLE_PATH, "r") as f:
                    lines = f.readlines()

                for line in lines[1:]:
                    parts = line.split()
                    if len(parts) >= 6:
                        ip = parts[0]
                        mac = parts[3].lower()
                        flags = parts[2]

                        if mac in ("00:00:00:00:00:00", "") or flags == "0x0":
                            continue

                        if (ip.endswith(".1") or ip.endswith(".254")) and gateway_ip is None:
                            gateway_ip = ip
                            gateway_mac = mac

                        if gateway_ip and ip == gateway_ip:
                            if gateway_mac and mac != gateway_mac:
                                dispatch_push_alert(
                                    ip,
                                    "🚨 CRITICAL: ARP Spoofing / MitM Attack Detected!",
                                    "A rogue device is spoofing your home router's MAC address to intercept all network traffic.",
                                    [
                                        {"name": "Gateway IP", "value": f"`{gateway_ip}`", "inline": True},
                                        {"name": "Legitimate MAC", "value": f"`{gateway_mac}`", "inline": True},
                                        {"name": "Attacker MAC", "value": f"`{mac}`", "inline": True},
                                        {"name": "Action Taken", "value": "⚠️ Alert Broadcasted | MitM Flagged in SIEM", "inline": False}
                                    ],
                                    severity="critical",
                                    alert_key=f"mitm-{ip}-{mac}"
                                )
                                record_incident({
                                    "id": int(time.time() * 1000),
                                    "timestamp": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
                                    "client_ip": ip,
                                    "device_name": f"ATTACKER (MAC: {mac})",
                                    "domain": "LAYER-2-ARP-SPOOF",
                                    "malware": "ARP Cache Poisoning / Man-in-the-Middle",
                                    "threat_type": "Network Intrusion / MitM",
                                    "source": "PiShield Layer-2 IDS",
                                    "quarantined": False
                                })

                        with device_lock:
                            if mac not in known_devices:
                                vendor = get_vendor_from_mac(mac)
                                hostname = resolve_device_name(ip)
                                now_str = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
                                known_devices[mac] = {
                                    "ip": ip,
                                    "mac": mac,
                                    "vendor": vendor,
                                    "name": hostname,
                                    "first_seen": now_str
                                }
                                save_persistent_state()

                                dispatch_push_alert(
                                    ip,
                                    "🔔 New Device Joined Home Network",
                                    "A previously unseen device connected to your local network.",
                                    [
                                        {"name": "Device Hostname", "value": f"**{hostname}**", "inline": True},
                                        {"name": "Assigned IP", "value": f"`{ip}`", "inline": True},
                                        {"name": "MAC Address", "value": f"`{mac}`", "inline": True},
                                        {"name": "Hardware Vendor", "value": f"**{vendor}**", "inline": True}
                                    ],
                                    severity="info",
                                    alert_key=f"new-device-{mac}"
                                )
                            else:
                                if known_devices[mac]["ip"] != ip:
                                    known_devices[mac]["ip"] = ip
                                    known_devices[mac]["name"] = resolve_device_name(ip)
                                    save_persistent_state()
        except Exception:
            pass
        time.sleep(10)

PHISHING_TYPOSQUAT_PATTERNS = (
    "paypa1", "arnazon", "micros0ft", "app1e", "g00gle", "netf1ix",
    "chase-secure", "login-apple", "bankofamerica-verify", "wellsfargo-login"
)
RISKY_LAN_PORTS = {21: "FTP", 23: "Telnet", 445: "SMB", 3389: "RDP", 5900: "VNC"}

def check_phishing_heuristics(domain):
    """Detects IDN Punycode homograph (xn--) and common brand typosquatting."""
    d = domain.lower().strip(".")
    if "xn--" in d:
        return "IDN Homograph / Punycode Spoof (xn--)"
    for pat in PHISHING_TYPOSQUAT_PATTERNS:
        if pat in d:
            return f"Brand Typosquatting ({pat})"
    return None

def lan_risky_port_auditor_daemon():
    """Lightweight 5-port LAN auditor checking local devices for exposed risky services."""
    time.sleep(45)
    while True:
        try:
            with device_lock:
                ips = [d.get("ip") for d in known_devices.values() if d.get("ip")]
            for ip in ips:
                for port, svc in RISKY_LAN_PORTS.items():
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.settimeout(0.8)
                    try:
                        if s.connect_ex((ip, port)) == 0:
                            dev_name = resolve_device_name(ip)
                            now = time.time()
                            record_incident({
                                "id": int(now * 1000),
                                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(now)),
                                "client_ip": ip,
                                "device_name": dev_name,
                                "domain": f"LAN-PORT-{port}",
                                "malware": f"Exposed {svc} (Port {port})",
                                "threat_type": "Risky Open LAN Port",
                                "source": "PiShield LAN Auditor",
                                "quarantined": ip in quarantined_clients
                            })
                            dispatch_push_alert(
                                ip,
                                f"⚠️ Exposed LAN Service: {svc} (Port {port})",
                                f"**{dev_name}** (`{ip}`) has port **{port} ({svc})** open on your local network.",
                                [{"name": "Device", "value": f"{dev_name} (`{ip}`)", "inline": True}],
                                severity="warning",
                                alert_key=f"lan-port-{ip}-{port}"
                            )
                    except Exception:
                        pass
                    finally:
                        s.close()
        except Exception:
            pass
        time.sleep(1800)

def public_ip_monitor_daemon():
    """Monitors public WAN IP changes every 30 minutes and alerts on change."""
    last_ip = None
    while True:
        try:
            r = requests.get("https://api.ipify.org", timeout=5)
            if r.status_code == 200:
                current_ip = r.text.strip()
                if last_ip and current_ip != last_ip:
                    dispatch_push_alert(
                        "0.0.0.0",
                        "🌐 Public WAN IP Changed",
                        f"Your home ISP public IP changed from `{last_ip}` to `{current_ip}`.",
                        [{"name": "New Public IP", "value": f"`{current_ip}`", "inline": True}],
                        severity="info",
                        alert_key=f"wan-ip-{current_ip}"
                    )
                last_ip = current_ip
        except Exception:
            pass
        time.sleep(1800)

def usb_tamper_monitor_daemon():
    """Monitors /sys/bus/usb/devices on Linux/Pi for unexpected physical USB insertions."""
    usb_dir = "/sys/bus/usb/devices"
    if not os.path.isdir(usb_dir):
        return
    try:
        baseline = set(os.listdir(usb_dir))
    except Exception:
        return
    while True:
        try:
            current = set(os.listdir(usb_dir))
            added = current - baseline
            for dev in added:
                if ":" in dev or dev.startswith("usb"):
                    continue
                now = time.time()
                record_incident({
                    "id": int(now * 1000),
                    "timestamp": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(now)),
                    "client_ip": "127.0.0.1",
                    "device_name": "PiShield Hardware",
                    "domain": f"USB-{dev}",
                    "malware": "Unknown USB Device Inserted",
                    "threat_type": "Physical Tamper Alert",
                    "source": "PiShield USB Watchdog",
                    "quarantined": False
                })
                dispatch_push_alert(
                    "127.0.0.1",
                    "🚨 Physical Tamper: Unknown USB Device Inserted",
                    f"An unexpected USB device (`{dev}`) was plugged into your PiShield appliance.",
                    [{"name": "USB Bus ID", "value": f"`{dev}`", "inline": True}],
                    severity="critical",
                    alert_key=f"usb-tamper-{dev}"
                )
            baseline = current
        except Exception:
            pass
        time.sleep(15)

def watch_adguard_queries():
    print("[*] [Watcher] Live threat beacon & anomaly sensor active.")

    while True:
        try:
            auth = (ADGUARD_USER, ADGUARD_PASS) if ADGUARD_USER else None
            url = f"{ADGUARD_API_URL}/control/querylog?limit=50"
            res = requests.get(url, auth=auth, timeout=5)
            if res.status_code == 200:
                data = res.json().get("data", [])
                for entry in data:
                    reason = str(entry.get("reason", ""))
                    domain = entry.get("question", {}).get("name", "")
                    client_ip = entry.get("client", "Unknown")

                    if not domain:
                        continue

                    threat_info = get_threat_info(domain)
                    if threat_info and (reason in ("FilteredBlackList", "3", "4") or entry.get("rule")):
                        device_name = resolve_device_name(client_ip)
                        now = time.time()
                        record_incident({
                            "id": int(now * 1000),
                            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(now)),
                            "client_ip": client_ip,
                            "device_name": device_name,
                            "domain": domain,
                            "malware": threat_info["malware"],
                            "threat_type": threat_info["threat_type"],
                            "source": threat_info["source"],
                            "quarantined": client_ip in quarantined_clients
                        })

                        dispatch_push_alert(
                            client_ip,
                            f"🚨 Threat Blocked: {threat_info['threat_type']}",
                            "An infected home device attempted to communicate with malicious infrastructure.",
                            [
                                {"name": "Device / Host", "value": f"**{device_name}** (`{client_ip}`)", "inline": True},
                                {"name": "Target Malicious Domain", "value": f"`{domain}`", "inline": True},
                                {"name": "Classification", "value": f"**{threat_info['malware']}** ({threat_info['source']})", "inline": False},
                                {"name": "Action Taken", "value": "🛡️ DNS Request Sinkholed (0.0.0.0)", "inline": False}
                            ],
                            severity="critical",
                            alert_key=f"ioc-{client_ip}-{domain}"
                        )
                        continue

                    phish_reason = check_phishing_heuristics(domain)
                    if phish_reason:
                        device_name = resolve_device_name(client_ip)
                        now = time.time()
                        record_incident({
                            "id": int(now * 1000),
                            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(now)),
                            "client_ip": client_ip,
                            "device_name": device_name,
                            "domain": domain,
                            "malware": phish_reason,
                            "threat_type": "Phishing / Typosquatting Attempt",
                            "source": "PiShield Anti-Phishing",
                            "quarantined": client_ip in quarantined_clients
                        })
                        dispatch_push_alert(
                            client_ip,
                            f"🎣 Phishing Heuristic: {phish_reason}",
                            f"**{device_name}** (`{client_ip}`) queried a suspicious lookalike domain.",
                            [{"name": "Domain", "value": f"`{domain}`", "inline": True}],
                            severity="warning",
                            alert_key=f"phish-{client_ip}-{domain}"
                        )

                    subdomain = domain.split(".")[0] if "." in domain else domain
                    if len(subdomain) > 15:
                        entropy = calculate_entropy(subdomain)
                        if entropy > 3.75:
                            tracker = client_entropy_tracker[client_ip]
                            tracker.append(time.time())
                            if len(tracker) >= 5 and (tracker[-1] - tracker[0]) < 30:
                                device_name = resolve_device_name(client_ip)
                                record_incident({
                                    "id": int(time.time() * 1000),
                                    "timestamp": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
                                    "client_ip": client_ip,
                                    "device_name": device_name,
                                    "domain": domain,
                                    "malware": f"High-Entropy DGA / DNS Tunneling (H={entropy:.2f})",
                                    "threat_type": "Data Exfiltration / DGA",
                                    "source": "PiShield Anomaly Sensor",
                                    "quarantined": client_ip in quarantined_clients
                                })

                                dispatch_push_alert(
                                    client_ip,
                                    "⚠️ Behavioral Anomaly: DGA / DNS Tunneling Detected",
                                    "Suspicious burst of high-entropy DNS queries indicative of malware beaconing or data exfiltration.",
                                    [
                                        {"name": "Device Hostname", "value": f"**{device_name}** (`{client_ip}`)", "inline": True},
                                        {"name": "Sample Query", "value": f"`{domain}`", "inline": True},
                                        {"name": "Shannon Entropy", "value": f"`{entropy:.2f}` (Threshold: 3.75)", "inline": True}
                                    ],
                                    severity="warning",
                                    alert_key=f"entropy-{client_ip}"
                                )
                                tracker.clear()
        except Exception:
            pass
        time.sleep(3)

class SIEMHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def _check_auth(self):
        if not SIEM_PIN:
            return True
        auth_header = self.headers.get("Authorization", "")
        if auth_header.startswith("Basic "):
            try:
                decoded = base64.b64decode(auth_header[6:].strip()).decode("utf-8")
                _, _, password = decoded.partition(":")
                if hmac.compare_digest(password, SIEM_PIN):
                    return True
            except Exception:
                pass
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="PiShield Micro-SIEM"')
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"Unauthorized: SIEM_PIN required.")
        return False

    def do_GET(self):
        if not self._check_auth():
            return
        if self.path == "/api/incidents":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            with incidents_lock:
                incidents_data = list(siem_incidents)
            with device_lock:
                devices_data = list(known_devices.values())
            posture = check_security_posture()
            score_data = compute_security_score()
            self.wfile.write(json.dumps({
                "incidents": incidents_data,
                "devices": devices_data,
                "quarantined_clients": list(quarantined_clients),
                "posture": posture,
                "security_score": score_data,
                "total_iocs": len(ioc_metadata)
            }).encode("utf-8"))
            return

        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        html = self.render_dashboard()
        self.wfile.write(html.encode("utf-8"))

    def do_POST(self):
        if not self._check_auth():
            return
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8")
        
        if self.path.startswith("/api/quarantine"):
            try:
                payload = json.loads(body)
                client_ip = payload.get("client_ip")
                action = payload.get("action", "block")
                success = quarantine_client(client_ip, block=(action == "block"))
                self.send_response(200 if success else 500)
                self.send_header("Content-Type", "application/json")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                self.wfile.write(json.dumps({"success": success, "client_ip": client_ip, "action": action}).encode("utf-8"))
            except Exception as e:
                self.send_response(400)
                self.end_headers()
                self.wfile.write(json.dumps({"error": str(e)}).encode("utf-8"))
            return

        if self.path.startswith("/api/triage"):
            try:
                payload = json.loads(body)
                domain = payload.get("domain")
                action = payload.get("action", "block")
                success = triage_domain(domain, action=action)
                self.send_response(200 if success else 500)
                self.send_header("Content-Type", "application/json")
                self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                self.wfile.write(json.dumps({"success": success, "domain": domain, "action": action}).encode("utf-8"))
            except Exception as e:
                self.send_response(400)
                self.end_headers()
                self.wfile.write(json.dumps({"error": str(e)}).encode("utf-8"))
            return

        if self.path.startswith("/api/device/alias"):
            try:
                payload = json.loads(body)
                success = set_device_alias(payload.get("client_ip"), payload.get("alias"))
                self.send_response(200 if success else 400)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"success": success}).encode("utf-8"))
            except Exception as e:
                self.send_response(400)
                self.end_headers()
                self.wfile.write(json.dumps({"error": str(e)}).encode("utf-8"))
            return

        if self.path.startswith("/api/device/profile"):
            try:
                payload = json.loads(body)
                success = set_device_profile(payload.get("client_ip"), payload.get("profile", "standard"))
                self.send_response(200 if success else 500)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"success": success}).encode("utf-8"))
            except Exception as e:
                self.send_response(400)
                self.end_headers()
                self.wfile.write(json.dumps({"error": str(e)}).encode("utf-8"))
            return

    def render_dashboard(self):
        with incidents_lock:
            incidents = list(siem_incidents)
        with device_lock:
            devices = list(known_devices.values())
        posture = check_security_posture()
        sec = compute_security_score()

        incident_rows = ""
        for inc in incidents:
            is_q = inc["client_ip"] in quarantined_clients
            q_btn = (
                f'<button onclick="toggleQ(\'{inc["client_ip"]}\', \'unblock\')" class="btn-unblock">Release</button>'
                if is_q else
                f'<button onclick="toggleQ(\'{inc["client_ip"]}\', \'block\')" class="btn-block">Quarantine Device</button>'
            )
            triage_btns = ""
            if inc["domain"] not in ("LAYER-2-ARP-SPOOF", "CANARY-TRIPWIRE-PROBE", ""):
                triage_btns = f"""
                <button onclick="triageDom('{inc["domain"]}', 'block')" class="btn-triage-block" title="Add permanent block rule">🚫 Block</button>
                <button onclick="triageDom('{inc["domain"]}', 'allow')" class="btn-triage-allow" title="Add whitelist exception">✅ Allow</button>
                """
            incident_rows += f"""
            <tr>
                <td>{inc["timestamp"]}</td>
                <td><strong>{inc["device_name"]}</strong><br><small style="color:#8b949e">{inc["client_ip"]}</small></td>
                <td><code style="color:#ff7b72">{inc["domain"]}</code><br>{triage_btns}</td>
                <td><span class="badge badge-threat">{inc["malware"]}</span></td>
                <td><span class="badge badge-source">{inc["source"]}</span></td>
                <td>{q_btn}</td>
            </tr>
            """
        if not incident_rows:
            incident_rows = "<tr><td colspan='6' style='text-align:center; padding:30px; color:#8b949e;'>🛡️ No threat beacons or anomalies detected on your network.</td></tr>"

        device_rows = ""
        for dev in devices:
            is_q = dev["ip"] in quarantined_clients
            btn = (
                f'<button onclick="toggleQ(\'{dev["ip"]}\', \'unblock\')" class="btn-unblock">Release</button>'
                if is_q else
                f'<button onclick="toggleQ(\'{dev["ip"]}\', \'block\')" class="btn-block">Quarantine</button>'
            )
            device_rows += f"""
            <tr>
                <td><strong>{dev["name"]}</strong></td>
                <td><code>{dev["ip"]}</code></td>
                <td><small style="color:#8b949e">{dev["mac"]}</small></td>
                <td><span class="badge badge-vendor">{dev["vendor"]}</span></td>
                <td>{dev["first_seen"]}</td>
                <td>{btn}</td>
            </tr>
            """
        if not device_rows:
            device_rows = "<tr><td colspan='6' style='text-align:center; padding:20px; color:#8b949e;'>Listening for network ARP traffic...</td></tr>"

        score_color = "#3fb950" if sec["score"] >= 90 else ("#e3b341" if sec["score"] >= 75 else "#f85149")

        return f"""
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <title>PiShield Home Security Watchdog</title>
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <style>
                * {{ box-sizing: border-box; }}
                body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; background: #0d1117; color: #c9d1d9; margin: 0; padding: 24px; }}
                .container {{ max-width: 1200px; margin: auto; }}
                header {{ display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; border-bottom: 1px solid #30363d; padding-bottom: 16px; margin-bottom: 24px; }}
                h1 {{ margin: 0; font-size: 24px; color: #58a6ff; display: flex; align-items: center; gap: 8px; }}
                .posture-badge {{ display: inline-flex; align-items: center; gap: 6px; background: rgba(63, 185, 80, 0.15); border: 1px solid #3fb950; color: #3fb950; padding: 4px 10px; border-radius: 20px; font-size: 13px; font-weight: 600; }}
                .score-hero {{ display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 16px; background: linear-gradient(135deg, #161b22, #0d1117); border: 1px solid #30363d; border-radius: 12px; padding: 20px 24px; margin-bottom: 24px; }}
                .score-number {{ font-size: 48px; font-weight: 800; color: {score_color}; }}
                .score-meta {{ font-size: 14px; color: #8b949e; margin-top: 4px; }}
                .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin-bottom: 24px; }}
                .card {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 16px; }}
                .card h3 {{ margin: 0 0 8px 0; font-size: 13px; color: #8b949e; text-transform: uppercase; }}
                .card .val {{ font-size: 26px; font-weight: bold; color: #f0f6fc; }}
                table {{ width: 100%; border-collapse: collapse; background: #161b22; border-radius: 8px; overflow-x: auto; display: block; border: 1px solid #30363d; margin-bottom: 30px; }}
                thead, tbody {{ width: 100%; display: table; }}
                @media (max-width: 768px) {{
                    body {{ padding: 14px; }}
                    h1 {{ font-size: 20px; }}
                    .score-number {{ font-size: 38px; }}
                    th, td {{ padding: 10px 12px; font-size: 13px; white-space: nowrap; }}
                }}
                th, td {{ padding: 12px 16px; text-align: left; border-bottom: 1px solid #21262d; font-size: 14px; vertical-align: middle; }}
                th {{ background: #21262d; color: #8b949e; font-weight: 600; text-transform: uppercase; font-size: 12px; }}
                .badge {{ padding: 3px 8px; border-radius: 12px; font-size: 11px; font-weight: 600; }}
                .badge-threat {{ background: rgba(248, 81, 73, 0.15); color: #f85149; border: 1px solid rgba(248, 81, 73, 0.4); }}
                .badge-source {{ background: rgba(56, 139, 253, 0.15); color: #58a6ff; border: 1px solid rgba(56, 139, 253, 0.4); }}
                .badge-vendor {{ background: rgba(238, 169, 74, 0.15); color: #e3b341; border: 1px solid rgba(238, 169, 74, 0.4); }}
                button {{ cursor: pointer; border: none; border-radius: 6px; padding: 6px 12px; font-size: 12px; font-weight: 600; transition: 0.2s; }}
                .btn-block {{ background: #da3633; color: white; }}
                .btn-block:hover {{ background: #b62324; }}
                .btn-unblock {{ background: #238636; color: white; }}
                .btn-unblock:hover {{ background: #2ea043; }}
                .btn-triage-block {{ background: #21262d; color: #f85149; border: 1px solid #da3633; padding: 2px 6px; font-size: 11px; margin-top: 4px; border-radius: 4px; }}
                .btn-triage-block:hover {{ background: #da3633; color: white; }}
                .btn-triage-allow {{ background: #21262d; color: #3fb950; border: 1px solid #238636; padding: 2px 6px; font-size: 11px; margin-top: 4px; border-radius: 4px; }}
                .btn-triage-allow:hover {{ background: #238636; color: white; }}
                .nav-btn {{ background: #21262d; color: #c9d1d9; border: 1px solid #30363d; text-decoration: none; padding: 8px 14px; border-radius: 6px; font-size: 13px; font-weight: 600; }}
                .nav-btn:hover {{ background: #30363d; }}
                h2 {{ font-size: 18px; margin: 24px 0 12px 0; color: #f0f6fc; display: flex; align-items: center; justify-content: space-between; }}
            </style>
        </head>
        <body>
            <div class="container">
                <header>
                    <div>
                        <h1>🛡️ PiShield Home Security Watchdog</h1>
                        <p style="margin: 4px 0 0 0; color: #8b949e; font-size: 14px;">
                            Autonomous Threat Hunting • Phantom Tripwire • Layer-2 IDS • 1-Click Isolation
                        </p>
                    </div>
                    <div style="display:flex; align-items:center; gap:12px;">
                        <span class="posture-badge">🛡️ Posture: {posture['status']}</span>
                        <a href="http://" class="nav-btn" target="_blank" onclick="this.href='http://' + window.location.hostname">AdGuard Dashboard ↗</a>
                    </div>
                </header>

                <div class="score-hero">
                    <div>
                        <div style="font-size: 12px; font-weight: 700; color: #8b949e; text-transform: uppercase; letter-spacing: 0.5px;">Household Security Score</div>
                        <div style="display:flex; align-items:baseline; gap:12px;">
                            <span class="score-number">{sec['score']}</span>
                            <span style="font-size:24px; font-weight:700; color:{score_color};">Grade {sec['grade']}</span>
                        </div>
                        <div class="score-meta">{sec['summary']} • Evaluated across {len(devices)} network devices and {len(ioc_metadata):,} active IOCs</div>
                    </div>
                    <div style="text-align:right;">
                        <span style="font-size: 13px; color: #8b949e;">Active Decoy Sensors:</span><br>
                        <strong style="color: #58a6ff; font-size: 14px;">Port 445 (SMB) & 23 (Telnet)</strong>
                    </div>
                </div>

                <div class="stats">
                    <div class="card">
                        <h3>Active Malicious IOCs</h3>
                        <div class="val" style="color: #58a6ff;">{len(ioc_metadata):,}</div>
                    </div>
                    <div class="card">
                        <h3>Logged Incidents</h3>
                        <div class="val" style="color: #f85149;">{len(incidents)}</div>
                    </div>
                    <div class="card">
                        <h3>Discovered Devices</h3>
                        <div class="val" style="color: #3fb950;">{len(devices)}</div>
                    </div>
                    <div class="card">
                        <h3>Quarantined Devices</h3>
                        <div class="val" style="color: #e3b341;">{len(quarantined_clients)}</div>
                    </div>
                </div>

                <h2>🚨 Live Incident Triage Stream</h2>
                <table>
                    <thead>
                        <tr>
                            <th>Timestamp</th>
                            <th>Device / IP</th>
                            <th>Target Domain / Probe</th>
                            <th>Threat Classification</th>
                            <th>Feed / Sensor</th>
                            <th>Remediation</th>
                        </tr>
                    </thead>
                    <tbody>
                        {incident_rows}
                    </tbody>
                </table>

                <h2>📡 Network Device Inventory & Layer-2 Sentry</h2>
                <table>
                    <thead>
                        <tr>
                            <th>Device Name</th>
                            <th>Current IP</th>
                            <th>MAC Address</th>
                            <th>Hardware Vendor</th>
                            <th>First Seen</th>
                            <th>Action</th>
                        </tr>
                    </thead>
                    <tbody>
                        {device_rows}
                    </tbody>
                </table>
            </div>
            <script>
                async function toggleQ(clientIp, action) {{
                    const res = await fetch('/api/quarantine', {{
                        method: 'POST',
                        headers: {{ 'Content-Type': 'application/json' }},
                        body: JSON.stringify({{ client_ip: clientIp, action: action }})
                    }});
                    if (res.ok) window.location.reload();
                    else alert('Failed to update device quarantine status.');
                }}
                async function triageDom(domain, action) {{
                    const res = await fetch('/api/triage', {{
                        method: 'POST',
                        headers: {{ 'Content-Type': 'application/json' }},
                        body: JSON.stringify({{ domain: domain, action: action }})
                    }});
                    if (res.ok) {{
                        alert((action === 'block' ? '🚫 Blocked domain: ' : '✅ Whitelisted domain: ') + domain);
                        window.location.reload();
                    }} else alert('Failed to apply domain triage rule.');
                }}
                setTimeout(() => window.location.reload(), 15000);
            </script>
        </body>
        </html>
        """

def start_siem_server():
    server = HTTPServer(("0.0.0.0", SIEM_PORT), SIEMHandler)
    print(f"[✓] [Micro-SIEM] Security Incident & Remediation Web Console listening on port {SIEM_PORT}...")
    server.serve_forever()

def harvester_loop():
    while True:
        try:
            harvest_threat_intel()
        except Exception as e:
            print(f"[!] Harvester loop exception: {e}")
        time.sleep(HARVEST_INTERVAL)

def main():
    print("=" * 70)
    print("  🛡️  PiShield Unified Sentry, IDS, Micro-SIEM & Tripwire Console")
    print("  'The Amazon Echo of Home Network Security'")
    print("=" * 70)

    load_persistent_state()
    load_initial_iocs()
    wait_for_adguard_ready()

    t_harv = threading.Thread(target=harvester_loop, daemon=True)
    t_harv.start()

    t_arp = threading.Thread(target=monitor_arp_and_network_ids, daemon=True)
    t_arp.start()

    start_phantom_tripwire_listeners()

    t_brief = threading.Thread(target=morning_briefing_daemon, daemon=True)
    t_brief.start()

    t_lan = threading.Thread(target=lan_risky_port_auditor_daemon, daemon=True)
    t_lan.start()

    t_usb = threading.Thread(target=usb_tamper_monitor_daemon, daemon=True)
    t_usb.start()

    t_wan = threading.Thread(target=public_ip_monitor_daemon, daemon=True)
    t_wan.start()

    t_siem = threading.Thread(target=start_siem_server, daemon=True)
    t_siem.start()

    watch_adguard_queries()

if __name__ == "__main__":
    main()
