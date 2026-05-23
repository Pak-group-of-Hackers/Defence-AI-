# KaliSOC Jarvis — Offline Cyber Security SOC Assistant

```
    ██╗ █████╗ ██████╗ ██╗   ██╗██╗███████╗   ███████╗ ██████╗  ██████╗
    ██║██╔══██╗██╔══██╗██║   ██║██║██╔════╝   ██╔════╝██╔═══██╗██╔════╝
    ██║███████║██████╔╝██║   ██║██║███████╗   ███████╗██║   ██║██║
    ██║██╔══██║██╔══██╗╚██╗ ██╔╝██║╚════██║   ╚════██║██║   ██║██║
    ██║██║  ██║██║  ██║ ╚████╔╝ ██║███████║   ███████║╚██████╔╝╚██████╗
    ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝  ╚═══╝  ╚═╝╚══════╝   ╚══════╝ ╚═════╝  ╚═════╝
```

A fully **offline**, terminal-based Cyber Security Operations Center (SOC)
assistant for Kali Linux. Zero cloud APIs. Zero internet dependency.

---

## Features

| Module | Description |
|--------|-------------|
| 🔥 Firewall Engine | iptables/ufw control, IP blocking, rate limiting |
| 🕵️ IDS | Real-time packet analysis via Scapy, brute-force detection |
| 🧠 Command Engine | Rule-based NLP (247 intent patterns) |
| 🧰 Tool Launcher | nmap, burpsuite, wireshark, netcat, terminal |
| 🌐 Network Monitor | Connections, ports, ARP devices, bandwidth |
| 🔐 File Integrity | SHA256 hash monitoring for /etc critical files |
| 🚨 Alert System | Color-coded CRITICAL/WARNING/INFO alerts |
| 📊 SOC Dashboard | Cyberpunk TUI via `rich` library |
| 📁 Logging | Structured logs in logs/ directory |

---

## Quick Start

### 1. Install dependencies

```bash
# On Kali Linux
pip install rich psutil --break-system-packages

# Optional: real packet capture (usually pre-installed on Kali)
sudo apt install python3-scapy
```

### 2. Run JARVIS

```bash
# Basic run (simulated firewall/IDS — no root)
python3 main.py

# Full features (firewall control + packet capture)
sudo python3 main.py
```

### 3. First boot

JARVIS will:
1. Display cyberpunk boot animation
2. Load configuration from `config/settings.json`
3. Establish file integrity baseline (first run)
4. Start IDS monitoring thread
5. Open SOC dashboard
6. Accept commands in the terminal

---

## Command Reference

### Scanning
```
scan ip 192.168.1.100       → Run nmap port scan
scan network                → Discover local hosts
```

### Firewall
```
show firewall status        → Current rules & status
block ip 10.0.0.5           → Block an IP (requires confirmation)
unblock ip 10.0.0.5         → Remove IP block
allow port 8080             → Open inbound port
```

### Security Tools
```
open nmap                   → Launch nmap terminal
open burpsuite              → Launch Burp Suite
open wireshark              → Launch Wireshark
open netcat                 → Launch Netcat listener
open terminal               → New terminal window
```

### Monitoring
```
show connections            → Active TCP/UDP connections
show ports                  → Open/listening ports
show devices                → ARP table (network devices)
show alerts                 → Recent IDS detections
ids status                  → IDS engine stats
integrity check             → File hash verification
system status               → CPU, RAM, disk, uptime
```

---

## Project Structure

```
KaliSOC-Jarvis/
├── main.py                 ← Entry point + boot sequence
├── requirements.txt
├── README.md
│
├── core/
│   ├── firewall.py         ← iptables/ufw engine
│   ├── ids.py              ← Intrusion Detection System
│   ├── network.py          ← Network monitoring
│   ├── integrity.py        ← File integrity (SHA256)
│   ├── commands.py         ← NLP command engine
│   └── processes.py        ← Process monitoring
│
├── ui/
│   ├── dashboard.py        ← Rich TUI + curses fallback
│   └── alerts.py           ← Alert display system
│
├── tools/
│   └── launcher.py         ← Tool subprocess launcher
│
├── utils/
│   ├── logger.py           ← Structured logging
│   └── system.py           ← System info utilities
│
├── config/
│   └── settings.json       ← All configuration
│
└── logs/                   ← Auto-created at runtime
    ├── system.log
    ├── attack.log
    ├── firewall.log
    ├── ids.log
    ├── integrity.log
    ├── network.log
    └── commands.log
```

---

## Configuration (`config/settings.json`)

Key settings you may want to adjust:

```json
{
  "firewall": {
    "allowed_ports": [22, 80, 443],     ← Ports to keep open
    "ping_limit_per_second": 5           ← ICMP rate limit
  },
  "ids": {
    "port_scan_threshold": 10,           ← SYN packets before alert
    "brute_force_threshold": 5           ← Failed logins before alert
  },
  "integrity": {
    "monitored_files": ["/etc/passwd"],  ← Add your critical files
    "check_interval": 30                 ← Check every 30 seconds
  }
}
```

---

## Requirements

- **OS**: Kali Linux (Ubuntu/Debian also supported)
- **Python**: 3.10+
- **Root**: Optional (required for firewall + packet capture)
- **Internet**: NOT required — fully offline

### Python packages
| Package | Required | Purpose |
|---------|----------|---------|
| `rich` | Yes | TUI dashboard |
| `psutil` | Yes | System metrics |
| `scapy` | Optional | Real packet capture |
| `pyttsx3` | Optional | Voice output |
| `vosk` | Optional | Voice input |

---

## Security Notes

- JARVIS is a **defensive** tool only
- No offensive automation or exploit execution
- All risky commands (block IP, open port) require explicit confirmation
- Logs are stored locally in `logs/` — never transmitted
- File integrity baseline stored in `config/fim_baseline.json`

---

## Troubleshooting

**"Not running as root" warning**
→ Normal. Run `sudo python3 main.py` for full firewall/IDS features.

**"scapy not found"**
→ `sudo apt install python3-scapy` or IDS runs in simulation mode.

**"rich not found"**
→ `pip install rich --break-system-packages` or dashboard uses curses.

**Firewall shows SIMULATED**
→ Expected without root. All other features work normally.

---

## License
MIT — Educational and defensive use only.
