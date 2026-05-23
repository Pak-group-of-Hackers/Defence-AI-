#!/usr/bin/env python3
"""
KaliSOC Jarvis - Network Monitor
Active connections, open ports, bandwidth, unknown devices
"""

import os
import re
import json
import time
import subprocess
import datetime
from utils.system import run_command


class NetworkMonitor:
    """Monitors network connections, ports, devices, and bandwidth"""

    def __init__(self, logger):
        self.logger = logger
        self.known_devices = set()
        self.previous_bytes = {}
        self.bandwidth_history = []
        self._load_config()

    def _load_config(self):
        try:
            with open("config/settings.json") as f:
                cfg = json.load(f)
            net = cfg.get("network", {})
            self.refresh_interval = net.get("refresh_interval", 5)
            self.alert_unknown = net.get("unknown_device_alert", True)
            for dev in net.get("known_devices", []):
                self.known_devices.add(dev)
        except Exception:
            self.refresh_interval = 5
            self.alert_unknown = True

    def get_active_connections(self) -> list:
        """Get active network connections via ss or netstat"""
        connections = []

        # Try ss first (modern)
        stdout, _, rc = run_command(["ss", "-tunap"])
        if rc == 0:
            connections = self._parse_ss_output(stdout)
        else:
            # Fallback to netstat
            stdout, _, rc = run_command(["netstat", "-tunap"])
            if rc == 0:
                connections = self._parse_netstat_output(stdout)

        return connections

    def _parse_ss_output(self, output: str) -> list:
        """Parse ss command output"""
        connections = []
        lines = output.strip().split("\n")

        for line in lines[1:]:  # Skip header
            parts = line.split()
            if len(parts) < 5:
                continue
            try:
                proto = parts[0]
                state = parts[1] if len(parts) > 5 else "UNKNOWN"
                local = parts[4] if len(parts) > 4 else ""
                remote = parts[5] if len(parts) > 5 else ""
                process = parts[-1] if len(parts) > 6 else ""

                # Extract process name
                proc_match = re.search(r'users:\(\("([^"]+)"', process)
                proc_name = proc_match.group(1) if proc_match else "unknown"

                connections.append({
                    "protocol": proto,
                    "state": state,
                    "local": local,
                    "remote": remote,
                    "process": proc_name,
                })
            except (IndexError, ValueError):
                continue

        return connections

    def _parse_netstat_output(self, output: str) -> list:
        """Parse netstat command output"""
        connections = []
        lines = output.strip().split("\n")

        for line in lines[2:]:  # Skip headers
            parts = line.split()
            if len(parts) < 6:
                continue
            try:
                proto = parts[0]
                local = parts[3]
                remote = parts[4]
                state = parts[5] if len(parts) > 5 else ""
                process = parts[6] if len(parts) > 6 else "unknown"

                connections.append({
                    "protocol": proto,
                    "state": state,
                    "local": local,
                    "remote": remote,
                    "process": process,
                })
            except IndexError:
                continue

        return connections

    def get_open_ports(self) -> list:
        """Get listening ports on the system"""
        ports = []

        stdout, _, rc = run_command(["ss", "-tlnup"])
        if rc != 0:
            stdout, _, rc = run_command(["netstat", "-tlnup"])

        if rc == 0:
            for line in stdout.split("\n")[1:]:
                parts = line.split()
                if len(parts) >= 4:
                    local = parts[3] if "ss" in str(rc) else parts[3]
                    # Extract port from address like 0.0.0.0:22 or :::80
                    port_match = re.search(r':(\d+)$', local)
                    if port_match:
                        proc = parts[-1] if len(parts) > 5 else "unknown"
                        proc_match = re.search(r'"([^"]+)"', proc)
                        ports.append({
                            "local": local,
                            "port": int(port_match.group(1)),
                            "process": proc_match.group(1) if proc_match else proc,
                            "protocol": parts[0] if parts else "tcp",
                        })

        return ports

    def get_network_interfaces(self) -> list:
        """Get network interfaces and their status"""
        interfaces = []

        stdout, _, rc = run_command(["ip", "addr", "show"])
        if rc == 0:
            current = None
            for line in stdout.split("\n"):
                # Interface line
                match = re.match(r'^\d+:\s+(\S+):', line)
                if match:
                    if current:
                        interfaces.append(current)
                    iface = match.group(1)
                    state = "UP" if "UP" in line else "DOWN"
                    current = {"name": iface, "state": state, "ips": [], "mac": ""}
                # IPv4 address
                match = re.match(r'\s+inet\s+(\S+)', line)
                if match and current:
                    current["ips"].append(match.group(1))
                # MAC address
                match = re.match(r'\s+link/ether\s+(\S+)', line)
                if match and current:
                    current["mac"] = match.group(1)

            if current:
                interfaces.append(current)

        return [i for i in interfaces if i["name"] != "lo"]

    def get_arp_table(self) -> list:
        """Get ARP table to find devices on network"""
        devices = []

        stdout, _, rc = run_command(["arp", "-n"])
        if rc == 0:
            for line in stdout.split("\n")[1:]:
                parts = line.split()
                if len(parts) >= 3 and parts[0] != "?":
                    ip = parts[0]
                    mac = parts[2] if len(parts) > 2 else "unknown"
                    iface = parts[-1] if len(parts) > 4 else "unknown"

                    is_known = ip in self.known_devices or mac in self.known_devices
                    devices.append({
                        "ip": ip,
                        "mac": mac,
                        "interface": iface,
                        "known": is_known,
                    })

                    if not is_known and self.alert_unknown:
                        # Only alert first time we see it
                        if ip not in self.known_devices:
                            self.logger.log_network(
                                f"Unknown device: IP={ip} MAC={mac} IF={iface}", "WARNING"
                            )

        return devices

    def get_bandwidth(self) -> dict:
        """Get basic bandwidth statistics from /proc/net/dev"""
        stats = {}
        try:
            with open("/proc/net/dev") as f:
                lines = f.readlines()[2:]  # Skip header

            now = time.time()
            for line in lines:
                parts = line.split()
                if len(parts) < 10:
                    continue
                iface = parts[0].rstrip(":")
                if iface == "lo":
                    continue

                rx_bytes = int(parts[1])
                tx_bytes = int(parts[9])

                if iface in self.previous_bytes:
                    prev = self.previous_bytes[iface]
                    elapsed = now - prev["time"]
                    if elapsed > 0:
                        rx_rate = (rx_bytes - prev["rx"]) / elapsed
                        tx_rate = (tx_bytes - prev["tx"]) / elapsed
                        stats[iface] = {
                            "rx_bytes": rx_bytes,
                            "tx_bytes": tx_bytes,
                            "rx_rate": max(0, rx_rate),
                            "tx_rate": max(0, tx_rate),
                        }

                self.previous_bytes[iface] = {
                    "rx": rx_bytes,
                    "tx": tx_bytes,
                    "time": now,
                }

        except Exception as e:
            pass

        return stats

    def scan_network(self, subnet: str = None) -> list:
        """Quick network scan using ping sweep"""
        if not subnet:
            # Try to detect local subnet
            ifaces = self.get_network_interfaces()
            for iface in ifaces:
                if iface["ips"]:
                    ip = iface["ips"][0].split("/")[0]
                    parts = ip.split(".")
                    if len(parts) == 4:
                        subnet = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
                        break

        if not subnet:
            return []

        # Use nmap for network scan if available
        stdout, _, rc = run_command(["nmap", "-sn", subnet, "--open", "-T4"])
        if rc == 0:
            hosts = []
            ip_pattern = re.compile(r'Nmap scan report for (.+)')
            for line in stdout.split("\n"):
                match = ip_pattern.search(line)
                if match:
                    hosts.append(match.group(1))
            return hosts

        return []

    def get_summary(self) -> dict:
        """Return network summary for dashboard"""
        connections = self.get_active_connections()
        interfaces = self.get_network_interfaces()
        bandwidth = self.get_bandwidth()

        active_ifaces = [i for i in interfaces if i["state"] == "UP"]
        established = [c for c in connections if c.get("state") == "ESTAB"]

        return {
            "total_connections": len(connections),
            "established": len(established),
            "interfaces_up": len(active_ifaces),
            "interfaces": interfaces,
            "bandwidth": bandwidth,
            "connections": connections[:20],  # Limit for dashboard
        }
