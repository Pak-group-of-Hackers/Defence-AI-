#!/usr/bin/env python3
"""
KaliSOC Jarvis - Firewall Engine
Controls iptables/ufw firewall rules, IP blocking, and rate limiting
"""

import subprocess
import os
import json
import datetime
from pathlib import Path
from utils.system import run_command, is_tool_installed


class FirewallEngine:
    """Manages system firewall via iptables or ufw"""

    def __init__(self, logger):
        self.logger = logger
        self.blocked_ips = set()
        self.status = "UNKNOWN"
        self.using_ufw = is_tool_installed("ufw")
        self.using_iptables = is_tool_installed("iptables")
        self.is_root = (os.geteuid() == 0)
        self.rules_applied = []
        self._load_config()
        self._initialize()

    def _load_config(self):
        try:
            with open("config/settings.json") as f:
                cfg = json.load(f)
            fw = cfg.get("firewall", {})
            self.auto_enable = fw.get("auto_enable", True)
            self.default_policy = fw.get("default_policy", "deny")
            self.allowed_ports = fw.get("allowed_ports", [22, 80, 443])
            self.rate_limit_ping = fw.get("rate_limit_ping", True)
            self.ping_limit = fw.get("ping_limit_per_second", 5)
            for ip in fw.get("blocked_ips", []):
                self.blocked_ips.add(ip)
        except Exception:
            self.auto_enable = True
            self.default_policy = "deny"
            self.allowed_ports = [22, 80, 443]
            self.rate_limit_ping = True
            self.ping_limit = 5

    def _initialize(self):
        if not self.is_root:
            self.status = "SIMULATED (no root)"
            self.logger.log_firewall("Running in simulation mode (no root)", "WARNING")
            self._simulate_rules()
            return

        if self.auto_enable:
            self.enable_firewall()

    def enable_firewall(self):
        """Enable firewall with default rules"""
        if not self.is_root:
            self.status = "SIMULATED"
            return False

        if self.using_ufw:
            return self._enable_ufw()
        elif self.using_iptables:
            return self._enable_iptables()
        else:
            self.status = "NO FIREWALL TOOL"
            self.logger.log_firewall("No firewall tool found (ufw/iptables)", "CRITICAL")
            return False

    def _enable_ufw(self) -> bool:
        try:
            stdout, stderr, rc = run_command(["ufw", "enable"])
            if rc == 0:
                # Default deny inbound
                run_command(["ufw", "default", "deny", "incoming"])
                run_command(["ufw", "default", "allow", "outgoing"])
                # Allow specific ports
                for port in self.allowed_ports:
                    run_command(["ufw", "allow", str(port)])
                self.status = "ACTIVE (ufw)"
                self.logger.log_firewall("UFW firewall enabled with default-deny policy", "INFO")
                self.rules_applied.append("default: DENY inbound")
                for p in self.allowed_ports:
                    self.rules_applied.append(f"ALLOW port {p}")
                return True
            else:
                self.status = "ERROR"
                return False
        except Exception as e:
            self.logger.log_firewall(f"UFW enable error: {e}", "CRITICAL")
            return False

    def _enable_iptables(self) -> bool:
        try:
            rules = [
                # Flush existing rules
                ["iptables", "-F"],
                ["iptables", "-X"],
                # Default policies
                ["iptables", "-P", "INPUT", "DROP"],
                ["iptables", "-P", "FORWARD", "DROP"],
                ["iptables", "-P", "OUTPUT", "ACCEPT"],
                # Allow loopback
                ["iptables", "-A", "INPUT", "-i", "lo", "-j", "ACCEPT"],
                # Allow established connections
                ["iptables", "-A", "INPUT", "-m", "state", "--state", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
            ]

            # Allow specific ports
            for port in self.allowed_ports:
                rules.append(["iptables", "-A", "INPUT", "-p", "tcp", "--dport", str(port), "-j", "ACCEPT"])

            # Rate limit ping
            if self.rate_limit_ping:
                rules.extend([
                    ["iptables", "-A", "INPUT", "-p", "icmp", "--icmp-type", "echo-request",
                     "-m", "limit", f"--limit", f"{self.ping_limit}/s", "--limit-burst", "10", "-j", "ACCEPT"],
                    ["iptables", "-A", "INPUT", "-p", "icmp", "--icmp-type", "echo-request", "-j", "DROP"],
                ])

            for rule in rules:
                run_command(rule)

            self.status = "ACTIVE (iptables)"
            self.logger.log_firewall("iptables firewall enabled with default-deny inbound", "INFO")
            self.rules_applied = [
                "POLICY: INPUT DROP, OUTPUT ACCEPT",
                "ALLOW: loopback",
                "ALLOW: established connections",
            ] + [f"ALLOW TCP port {p}" for p in self.allowed_ports]
            if self.rate_limit_ping:
                self.rules_applied.append(f"RATE-LIMIT: ICMP {self.ping_limit}/s")
            return True

        except Exception as e:
            self.logger.log_firewall(f"iptables enable error: {e}", "CRITICAL")
            self.status = "ERROR"
            return False

    def _simulate_rules(self):
        """Simulate rules for non-root mode"""
        self.rules_applied = [
            "[SIM] POLICY: INPUT DROP, OUTPUT ACCEPT",
            "[SIM] ALLOW: loopback",
            "[SIM] ALLOW: established connections",
        ] + [f"[SIM] ALLOW TCP port {p}" for p in self.allowed_ports]
        if self.rate_limit_ping:
            self.rules_applied.append(f"[SIM] RATE-LIMIT: ICMP {self.ping_limit}/s")

    def block_ip(self, ip: str, reason: str = "manual") -> bool:
        """Block a specific IP address"""
        if ip in self.blocked_ips:
            return True  # Already blocked

        self.blocked_ips.add(ip)
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.logger.log_firewall(f"Blocking IP: {ip} | Reason: {reason}", "WARNING")

        if not self.is_root:
            self.logger.log_firewall(f"[SIM] Would block IP {ip}", "INFO")
            return True

        if self.using_iptables:
            _, _, rc = run_command(["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"])
            if rc == 0:
                self.logger.log_firewall(f"IP {ip} blocked via iptables", "INFO")
                return True
        elif self.using_ufw:
            _, _, rc = run_command(["ufw", "deny", "from", ip])
            if rc == 0:
                self.logger.log_firewall(f"IP {ip} blocked via ufw", "INFO")
                return True

        return False

    def unblock_ip(self, ip: str) -> bool:
        """Unblock a previously blocked IP"""
        if ip not in self.blocked_ips:
            return False

        self.blocked_ips.discard(ip)
        self.logger.log_firewall(f"Unblocking IP: {ip}", "INFO")

        if not self.is_root:
            return True

        if self.using_iptables:
            run_command(["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"])
        elif self.using_ufw:
            run_command(["ufw", "delete", "deny", "from", ip])

        return True

    def get_status(self) -> dict:
        """Return current firewall status"""
        rules_count = 0
        if self.is_root:
            if self.using_iptables:
                stdout, _, _ = run_command(["iptables", "-L", "-n", "--line-numbers"])
                rules_count = stdout.count("\n")
            elif self.using_ufw:
                stdout, _, _ = run_command(["ufw", "status", "numbered"])
                rules_count = stdout.count("\n")

        return {
            "status": self.status,
            "blocked_ips": list(self.blocked_ips),
            "blocked_count": len(self.blocked_ips),
            "rules_applied": self.rules_applied,
            "rules_count": rules_count,
            "using": "ufw" if self.using_ufw else ("iptables" if self.using_iptables else "none"),
            "root": self.is_root,
        }

    def allow_port(self, port: int, protocol: str = "tcp") -> bool:
        """Allow traffic on a specific port"""
        if not self.is_root:
            self.logger.log_firewall(f"[SIM] Would allow port {port}/{protocol}", "INFO")
            return True

        if self.using_ufw:
            _, _, rc = run_command(["ufw", "allow", f"{port}/{protocol}"])
        elif self.using_iptables:
            _, _, rc = run_command([
                "iptables", "-A", "INPUT", "-p", protocol,
                "--dport", str(port), "-j", "ACCEPT"
            ])
        else:
            return False

        if rc == 0:
            self.rules_applied.append(f"ALLOW {protocol.upper()} port {port}")
            self.logger.log_firewall(f"Port {port}/{protocol} opened", "INFO")
            return True
        return False

    def get_blocked_ips(self) -> list:
        return list(self.blocked_ips)
