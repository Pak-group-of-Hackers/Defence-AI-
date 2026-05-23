#!/usr/bin/env python3
"""
KaliSOC Jarvis - Logging Utility
Handles all structured logging for JARVIS subsystems
"""

import os
import json
import datetime
from pathlib import Path


class JarvisLogger:
    """Centralized logging system for all JARVIS components"""

    LEVELS = {
        "INFO": "\033[32m[INFO]\033[0m",
        "WARNING": "\033[33m[WARN]\033[0m",
        "CRITICAL": "\033[31m[CRIT]\033[0m",
        "ATTACK": "\033[31;5m[ATTACK]\033[0m",
        "SYSTEM": "\033[36m[SYS]\033[0m",
        "FIREWALL": "\033[35m[FW]\033[0m",
        "IDS": "\033[33m[IDS]\033[0m",
        "INTEGRITY": "\033[31m[INTEG]\033[0m",
        "NETWORK": "\033[36m[NET]\033[0m",
        "COMMAND": "\033[32m[CMD]\033[0m",
    }

    def __init__(self, log_dir: str = "logs"):
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(exist_ok=True)
        self.alerts = []  # In-memory alert queue for dashboard
        self.max_alerts = 100

        # Log file paths
        self.files = {
            "system": self.log_dir / "system.log",
            "attack": self.log_dir / "attack.log",
            "firewall": self.log_dir / "firewall.log",
            "ids": self.log_dir / "ids.log",
            "integrity": self.log_dir / "integrity.log",
            "network": self.log_dir / "network.log",
            "commands": self.log_dir / "commands.log",
        }

    def _timestamp(self) -> str:
        return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def _write(self, log_file: str, level: str, message: str):
        ts = self._timestamp()
        entry = f"[{ts}] [{level}] {message}\n"
        try:
            with open(self.files.get(log_file, self.files["system"]), "a") as f:
                f.write(entry)
        except Exception:
            pass

        # Add to in-memory alert queue
        alert = {
            "time": ts,
            "level": level,
            "message": message,
            "log": log_file,
        }
        self.alerts.append(alert)
        if len(self.alerts) > self.max_alerts:
            self.alerts.pop(0)

    def log_system(self, message: str):
        self._write("system", "SYSTEM", message)

    def log_firewall(self, message: str, level: str = "INFO"):
        self._write("firewall", level, message)

    def log_ids(self, message: str, level: str = "WARNING"):
        self._write("ids", level, message)

    def log_attack(self, attack_type: str, source: str, details: str = ""):
        msg = f"ATTACK_TYPE={attack_type} SOURCE={source} DETAILS={details}"
        self._write("attack", "ATTACK", msg)
        self._write("ids", "CRITICAL", msg)

    def log_integrity(self, message: str, level: str = "WARNING"):
        self._write("integrity", level, message)

    def log_network(self, message: str, level: str = "INFO"):
        self._write("network", level, message)

    def log_command(self, command: str, result: str):
        msg = f"CMD='{command}' RESULT='{result}'"
        self._write("commands", "COMMAND", msg)

    def get_recent_alerts(self, count: int = 20, level_filter: str = None):
        """Return recent alerts, optionally filtered by level"""
        if level_filter:
            filtered = [a for a in self.alerts if a["level"] == level_filter]
        else:
            filtered = self.alerts
        return filtered[-count:]

    def get_attack_count(self) -> int:
        """Count total detected attacks from log file"""
        try:
            with open(self.files["attack"], "r") as f:
                return sum(1 for line in f if "[ATTACK]" in line)
        except FileNotFoundError:
            return 0

    def export_summary(self) -> dict:
        """Export a summary of all logged events"""
        summary = {}
        for name, path in self.files.items():
            try:
                with open(path, "r") as f:
                    lines = f.readlines()
                summary[name] = {
                    "total_entries": len(lines),
                    "last_entry": lines[-1].strip() if lines else "No entries",
                }
            except FileNotFoundError:
                summary[name] = {"total_entries": 0, "last_entry": "Log not created"}
        return summary
