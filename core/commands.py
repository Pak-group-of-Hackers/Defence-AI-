#!/usr/bin/env python3
"""
KaliSOC Jarvis - Command Engine
Rule-based intent mapping for natural language commands
"""

import re
import json
import subprocess
import threading
from tools.launcher import ToolLauncher
from utils.system import run_command, is_tool_installed


class CommandEngine:
    """
    Rule-based NLP command engine.
    Maps natural language input to system actions.
    """

    def __init__(self, logger, firewall, ids, network, integrity):
        self.logger = logger
        self.firewall = firewall
        self.ids = ids
        self.network = network
        self.integrity = integrity
        self.launcher = ToolLauncher(logger)
        self.history = []
        self.max_history = 100
        self._build_intent_map()

    def _build_intent_map(self):
        """Build the rule-based intent recognition patterns"""
        self.intent_patterns = [
            # ─── SCANNING ───────────────────────────────────────────────────────
            {
                "intent": "scan_ip",
                "patterns": [
                    r"scan\s+(?:ip\s+)?(\d+\.\d+\.\d+\.\d+)",
                    r"nmap\s+(\d+\.\d+\.\d+\.\d+)",
                    r"(?:port.?scan|scan.?ports?)\s+(?:on\s+)?(\d+\.\d+\.\d+\.\d+)",
                ],
                "handler": self._cmd_scan_ip,
                "confirm": False,
            },
            {
                "intent": "scan_network",
                "patterns": [
                    r"scan\s+(?:the\s+)?network",
                    r"scan\s+subnet",
                    r"discover\s+(?:hosts?|devices?)",
                    r"network\s+discovery",
                ],
                "handler": self._cmd_scan_network,
                "confirm": False,
            },
            # ─── FIREWALL ───────────────────────────────────────────────────────
            {
                "intent": "firewall_status",
                "patterns": [
                    r"(?:show|check|get)\s+firewall\s+(?:status|rules?)?",
                    r"firewall\s+(?:status|info|rules?)",
                    r"fw\s+status",
                ],
                "handler": self._cmd_firewall_status,
                "confirm": False,
            },
            {
                "intent": "block_ip",
                "patterns": [
                    r"block\s+(?:ip\s+)?(\d+\.\d+\.\d+\.\d+)",
                    r"ban\s+(?:ip\s+)?(\d+\.\d+\.\d+\.\d+)",
                    r"deny\s+(?:ip\s+)?(\d+\.\d+\.\d+\.\d+)",
                    r"drop\s+(?:ip\s+)?(\d+\.\d+\.\d+\.\d+)",
                ],
                "handler": self._cmd_block_ip,
                "confirm": True,
                "confirm_msg": "Block IP {arg}? This will deny all traffic from this source.",
            },
            {
                "intent": "unblock_ip",
                "patterns": [
                    r"unblock\s+(?:ip\s+)?(\d+\.\d+\.\d+\.\d+)",
                    r"allow\s+(?:ip\s+)?(\d+\.\d+\.\d+\.\d+)",
                    r"unban\s+(?:ip\s+)?(\d+\.\d+\.\d+\.\d+)",
                ],
                "handler": self._cmd_unblock_ip,
                "confirm": True,
                "confirm_msg": "Unblock IP {arg}? This will allow traffic from this IP.",
            },
            {
                "intent": "allow_port",
                "patterns": [
                    r"allow\s+port\s+(\d+)",
                    r"open\s+port\s+(\d+)",
                    r"enable\s+port\s+(\d+)",
                ],
                "handler": self._cmd_allow_port,
                "confirm": True,
                "confirm_msg": "Open port {arg}? This will allow inbound traffic.",
            },
            # ─── TOOLS ──────────────────────────────────────────────────────────
            {
                "intent": "launch_nmap",
                "patterns": [
                    r"open\s+nmap",
                    r"launch\s+nmap",
                    r"start\s+nmap",
                    r"run\s+nmap",
                ],
                "handler": lambda a: self._cmd_launch_tool("nmap"),
                "confirm": False,
            },
            {
                "intent": "launch_burpsuite",
                "patterns": [
                    r"open\s+burp(?:suite)?",
                    r"launch\s+burp(?:suite)?",
                    r"start\s+burp(?:suite)?",
                ],
                "handler": lambda a: self._cmd_launch_tool("burpsuite"),
                "confirm": False,
            },
            {
                "intent": "launch_wireshark",
                "patterns": [
                    r"open\s+wireshark",
                    r"launch\s+wireshark",
                    r"start\s+(?:packet\s+)?capture",
                ],
                "handler": lambda a: self._cmd_launch_tool("wireshark"),
                "confirm": False,
            },
            {
                "intent": "launch_netcat",
                "patterns": [
                    r"open\s+netcat",
                    r"launch\s+netcat",
                    r"run\s+nc\b",
                    r"netcat\s+listen",
                ],
                "handler": lambda a: self._cmd_launch_tool("netcat"),
                "confirm": False,
            },
            {
                "intent": "launch_terminal",
                "patterns": [
                    r"open\s+terminal",
                    r"launch\s+terminal",
                    r"new\s+terminal",
                    r"shell",
                ],
                "handler": lambda a: self._cmd_launch_tool("terminal"),
                "confirm": False,
            },
            # ─── NETWORK ────────────────────────────────────────────────────────
            {
                "intent": "show_connections",
                "patterns": [
                    r"(?:show|list|display)\s+(?:active\s+)?connections?",
                    r"(?:active|open)\s+connections?",
                    r"netstat",
                    r"who.?s\s+connected",
                ],
                "handler": self._cmd_show_connections,
                "confirm": False,
            },
            {
                "intent": "show_ports",
                "patterns": [
                    r"(?:show|list)\s+(?:open\s+)?ports?",
                    r"open\s+ports?",
                    r"listening\s+ports?",
                ],
                "handler": self._cmd_show_ports,
                "confirm": False,
            },
            {
                "intent": "show_devices",
                "patterns": [
                    r"(?:show|list|display)\s+(?:network\s+)?devices?",
                    r"arp\s+(?:table|scan)",
                    r"who.?s\s+on\s+(?:my\s+)?network",
                    r"(?:connected|local)\s+devices?",
                ],
                "handler": self._cmd_show_devices,
                "confirm": False,
            },
            # ─── SYSTEM ─────────────────────────────────────────────────────────
            {
                "intent": "system_status",
                "patterns": [
                    r"(?:system|sys)\s+status",
                    r"show\s+system",
                    r"how\s+is\s+(?:the\s+)?system",
                ],
                "handler": self._cmd_system_status,
                "confirm": False,
            },
            {
                "intent": "show_alerts",
                "patterns": [
                    r"(?:show|display|list)\s+alerts?",
                    r"(?:recent|latest)\s+alerts?",
                    r"any\s+alerts?",
                    r"what.?s\s+(?:the\s+)?alert",
                ],
                "handler": self._cmd_show_alerts,
                "confirm": False,
            },
            {
                "intent": "integrity_check",
                "patterns": [
                    r"(?:check|run|do)\s+(?:file\s+)?integrity",
                    r"fim\s+check",
                    r"hash\s+check",
                    r"integrity\s+(?:check|scan|status)",
                ],
                "handler": self._cmd_integrity_check,
                "confirm": False,
            },
            # ─── IDS ────────────────────────────────────────────────────────────
            {
                "intent": "ids_status",
                "patterns": [
                    r"ids\s+status",
                    r"(?:intrusion|attack)\s+detection\s+status",
                    r"show\s+ids",
                ],
                "handler": self._cmd_ids_status,
                "confirm": False,
            },
            # ─── HELP ────────────────────────────────────────────────────────────
            {
                "intent": "help",
                "patterns": [
                    r"help",
                    r"commands?",
                    r"what\s+can\s+you\s+do",
                    r"\?$",
                ],
                "handler": self._cmd_help,
                "confirm": False,
            },
        ]

    def process(self, raw_input: str, confirm_callback=None) -> str:
        """
        Process a natural language command and return response.
        confirm_callback(msg) -> bool is used for risky operations.
        """
        cmd = raw_input.strip().lower()
        if not cmd:
            return ""

        self.history.append(raw_input)
        if len(self.history) > self.max_history:
            self.history.pop(0)

        # Match intent
        for intent_def in self.intent_patterns:
            for pattern in intent_def["patterns"]:
                match = re.search(pattern, cmd, re.IGNORECASE)
                if match:
                    arg = match.group(1) if match.lastindex else None

                    # Confirmation required?
                    if intent_def.get("confirm") and confirm_callback:
                        confirm_msg = intent_def.get("confirm_msg", "Are you sure?")
                        if arg:
                            confirm_msg = confirm_msg.format(arg=arg)
                        if not confirm_callback(confirm_msg):
                            self.logger.log_command(raw_input, "CANCELLED by user")
                            return "\033[33m[JARVIS] Action cancelled.\033[0m"

                    result = intent_def["handler"](arg)
                    self.logger.log_command(raw_input, result[:80] if result else "OK")
                    return result

        # No match
        self.logger.log_command(raw_input, "UNKNOWN COMMAND")
        return (
            f"\033[33m[JARVIS] Command not recognized: '{raw_input}'\033[0m\n"
            f"        Type \033[36mhelp\033[0m to see available commands."
        )

    # ─── HANDLERS ──────────────────────────────────────────────────────────────

    def _cmd_scan_ip(self, ip: str) -> str:
        if not ip:
            return "\033[31m[ERROR] No IP provided. Usage: scan ip <ip>\033[0m"
        if not is_tool_installed("nmap"):
            return "\033[31m[ERROR] nmap not installed. Install: apt install nmap\033[0m"
        stdout, stderr, rc = run_command(["nmap", "-sV", "--open", "-T4", ip], timeout=60)
        if rc == 0:
            return f"\033[36m[NMAP]\033[0m Scan results for {ip}:\n\033[32m{stdout[:2000]}\033[0m"
        return f"\033[31m[ERROR] nmap failed: {stderr[:500]}\033[0m"

    def _cmd_scan_network(self, _) -> str:
        hosts = self.network.scan_network()
        if hosts:
            lines = "\n".join(f"  → {h}" for h in hosts)
            return f"\033[36m[NETWORK]\033[0m Discovered hosts:\n{lines}"
        return "\033[33m[NETWORK] No hosts found or nmap not available.\033[0m"

    def _cmd_firewall_status(self, _) -> str:
        status = self.firewall.get_status()
        lines = [
            f"\033[36m╔══════════════════════════════╗",
            f"║    FIREWALL STATUS           ║",
            f"╚══════════════════════════════╝\033[0m",
            f"  Status    : \033[32m{status['status']}\033[0m",
            f"  Engine    : {status['using']}",
            f"  Blocked IPs: {status['blocked_count']}",
            f"  Rules     :",
        ]
        for rule in status["rules_applied"]:
            lines.append(f"    \033[35m▸\033[0m {rule}")
        if status["blocked_ips"]:
            lines.append("  Blocked IPs:")
            for ip in status["blocked_ips"]:
                lines.append(f"    \033[31m✗\033[0m {ip}")
        return "\n".join(lines)

    def _cmd_block_ip(self, ip: str) -> str:
        if not ip:
            return "\033[31m[ERROR] No IP specified.\033[0m"
        success = self.firewall.block_ip(ip, reason="manual command")
        if success:
            return f"\033[32m[FIREWALL]\033[0m IP \033[31m{ip}\033[0m blocked successfully."
        return f"\033[31m[ERROR]\033[0m Failed to block {ip}"

    def _cmd_unblock_ip(self, ip: str) -> str:
        if not ip:
            return "\033[31m[ERROR] No IP specified.\033[0m"
        success = self.firewall.unblock_ip(ip)
        if success:
            return f"\033[32m[FIREWALL]\033[0m IP {ip} unblocked."
        return f"\033[33m[FIREWALL]\033[0m IP {ip} was not in blocked list."

    def _cmd_allow_port(self, port: str) -> str:
        if not port:
            return "\033[31m[ERROR] No port specified.\033[0m"
        try:
            port_int = int(port)
            success = self.firewall.allow_port(port_int)
            if success:
                return f"\033[32m[FIREWALL]\033[0m Port {port_int}/tcp opened."
            return f"\033[31m[ERROR]\033[0m Failed to open port {port_int}"
        except ValueError:
            return "\033[31m[ERROR] Invalid port number.\033[0m"

    def _cmd_launch_tool(self, tool: str) -> str:
        result = self.launcher.launch(tool)
        return result

    def _cmd_show_connections(self, _) -> str:
        conns = self.network.get_active_connections()
        if not conns:
            return "\033[33m[NETWORK] No connections found.\033[0m"
        lines = [
            "\033[36m╔════════════════════════════════════════════╗",
            "║          ACTIVE CONNECTIONS                ║",
            "╚════════════════════════════════════════════╝\033[0m",
        ]
        for c in conns[:15]:
            state_color = "\033[32m" if c.get("state") == "ESTAB" else "\033[33m"
            lines.append(
                f"  {c['protocol']:6} {state_color}{c.get('state','?'):12}\033[0m "
                f"{c.get('local','?'):25} → {c.get('remote','?'):25} [{c.get('process','?')}]"
            )
        lines.append(f"\n  Total: {len(conns)} connections")
        return "\n".join(lines)

    def _cmd_show_ports(self, _) -> str:
        ports = self.network.get_open_ports()
        if not ports:
            return "\033[33m[NETWORK] No listening ports found.\033[0m"
        lines = [
            "\033[36m╔══════════════════════════════╗",
            "║        OPEN PORTS            ║",
            "╚══════════════════════════════╝\033[0m",
        ]
        for p in sorted(ports, key=lambda x: x.get("port", 0)):
            lines.append(
                f"  \033[31m●\033[0m PORT \033[33m{p['port']:5}\033[0m "
                f"{p.get('protocol','tcp'):6} {p.get('local',''):25} [{p.get('process','?')}]"
            )
        return "\n".join(lines)

    def _cmd_show_devices(self, _) -> str:
        devices = self.network.get_arp_table()
        if not devices:
            return "\033[33m[NETWORK] No devices found in ARP table.\033[0m"
        lines = [
            "\033[36m╔══════════════════════════════════════╗",
            "║       NETWORK DEVICES (ARP)          ║",
            "╚══════════════════════════════════════╝\033[0m",
        ]
        for d in devices:
            status = "\033[32m[KNOWN]\033[0m  " if d["known"] else "\033[31m[UNKNOWN]\033[0m"
            lines.append(f"  {status} {d['ip']:16} MAC: {d['mac']:18} IF: {d['interface']}")
        return "\n".join(lines)

    def _cmd_system_status(self, _) -> str:
        from utils.system import get_cpu_percent, get_ram_percent, get_uptime, get_hostname
        cpu = get_cpu_percent()
        ram = get_ram_percent()
        uptime = get_uptime()
        hostname = get_hostname()

        cpu_bar = self._make_bar(cpu, 20)
        ram_bar = self._make_bar(ram, 20)

        return (
            f"\033[36m╔══════════════════════════════╗\n"
            f"║       SYSTEM STATUS          ║\n"
            f"╚══════════════════════════════╝\033[0m\n"
            f"  Host   : \033[32m{hostname}\033[0m\n"
            f"  Uptime : {uptime}\n"
            f"  CPU    : {cpu_bar} \033[33m{cpu:.1f}%\033[0m\n"
            f"  RAM    : {ram_bar} \033[33m{ram:.1f}%\033[0m\n"
            f"  FW     : \033[32m{self.firewall.get_status()['status']}\033[0m\n"
            f"  IDS    : \033[32mActive\033[0m ({self.ids.get_stats()['total_attacks']} detections)"
        )

    def _make_bar(self, pct: float, width: int = 20) -> str:
        filled = int(pct / 100 * width)
        color = "\033[32m" if pct < 60 else ("\033[33m" if pct < 85 else "\033[31m")
        return f"{color}[{'█' * filled}{'░' * (width - filled)}]\033[0m"

    def _cmd_show_alerts(self, _) -> str:
        alerts = self.ids.get_recent_alerts(10)
        if not alerts:
            return "\033[32m[JARVIS] No recent alerts. System clean.\033[0m"
        lines = ["\033[36m[RECENT ALERTS]\033[0m"]
        for a in reversed(alerts):
            sev_color = "\033[31m" if a["severity"] == "CRITICAL" else "\033[33m"
            lines.append(
                f"  {a['time']} {sev_color}[{a['severity']:8}]\033[0m "
                f"{a['type']:20} from \033[31m{a['source']}\033[0m"
            )
        return "\n".join(lines)

    def _cmd_integrity_check(self, _) -> str:
        violations = self.integrity.check_integrity()
        if not violations:
            return "\033[32m[FIM] All monitored files intact. No violations detected.\033[0m"
        lines = ["\033[31m[FIM] INTEGRITY VIOLATIONS DETECTED!\033[0m"]
        for v in violations:
            sev_color = "\033[31m" if v["severity"] == "CRITICAL" else "\033[33m"
            lines.append(f"  {sev_color}[{v['type']}]\033[0m {v['file']}")
            lines.append(f"         {v['detail']}")
        return "\n".join(lines)

    def _cmd_ids_status(self, _) -> str:
        stats = self.ids.get_stats()
        return (
            f"\033[36m[IDS STATUS]\033[0m\n"
            f"  Monitoring  : \033[32m{'Active' if stats['running'] else 'Inactive'}\033[0m\n"
            f"  Backend     : {stats['monitoring']}\n"
            f"  Detections  : \033[31m{stats['total_attacks']}\033[0m\n"
            f"  Auto-flagged: {stats['blocked_sources']} IPs"
        )

    def _cmd_help(self, _) -> str:
        return """\033[36m╔══════════════════════════════════════════════════════════╗
║                  JARVIS COMMAND REFERENCE               ║
╚══════════════════════════════════════════════════════════╝\033[0m

\033[33m  SCANNING:\033[0m
    scan ip <ip>          — Run nmap scan on target IP
    scan network          — Discover devices on local network

\033[33m  FIREWALL:\033[0m
    show firewall status  — Display firewall rules & status
    block ip <ip>         — Block an IP address
    unblock ip <ip>       — Unblock an IP address
    allow port <port>     — Open a firewall port

\033[33m  TOOLS:\033[0m
    open nmap             — Launch nmap
    open burpsuite        — Launch Burp Suite
    open wireshark        — Launch Wireshark
    open netcat           — Launch Netcat
    open terminal         — Open new terminal

\033[33m  NETWORK:\033[0m
    show connections      — Active network connections
    show ports            — Listening/open ports
    show devices          — Devices on network (ARP)

\033[33m  MONITORING:\033[0m
    system status         — CPU, RAM, uptime
    show alerts           — Recent IDS alerts
    integrity check       — Run file integrity check
    ids status            — IDS engine status

\033[33m  OTHER:\033[0m
    help                  — This menu
    exit / quit           — Exit JARVIS
"""
