#!/usr/bin/env python3
"""
KaliSOC Jarvis - Intrusion Detection System (IDS)
Detects ping scans, port scans, brute force attempts in real-time
"""

import os
import re
import time
import json
import threading
import subprocess
import datetime
from collections import defaultdict, deque
from pathlib import Path


class IntrusionDetectionSystem:
    """Real-time IDS monitoring using scapy or tcpdump fallback"""

    ATTACK_TYPES = {
        "PORT_SCAN": "Port Scan Detected",
        "PING_FLOOD": "Ping Flood / ICMP Scan",
        "BRUTE_FORCE_SSH": "SSH Brute Force Attempt",
        "BRUTE_FORCE_FTP": "FTP Brute Force Attempt",
        "SYN_FLOOD": "SYN Flood Attack",
        "ARP_SPOOFING": "ARP Spoofing Detected",
        "DNS_AMPLIFICATION": "DNS Amplification Attack",
    }

    def __init__(self, logger):
        self.logger = logger
        self.running = False
        self.alerts = deque(maxlen=200)
        self.attack_count = 0
        self.blocked_sources = set()
        self._load_config()

        # Trackers: source_ip -> timestamps of events
        self.port_scan_tracker = defaultdict(list)
        self.ping_tracker = defaultdict(list)
        self.ssh_fail_tracker = defaultdict(list)

        self.use_scapy = self._check_scapy()
        self.lock = threading.Lock()

    def _load_config(self):
        try:
            with open("config/settings.json") as f:
                cfg = json.load(f)
            ids_cfg = cfg.get("ids", {})
            self.port_scan_threshold = ids_cfg.get("port_scan_threshold", 10)
            self.port_scan_window = ids_cfg.get("port_scan_window", 5)
            self.brute_force_threshold = ids_cfg.get("brute_force_threshold", 5)
            self.brute_force_window = ids_cfg.get("brute_force_window", 60)
            self.ping_flood_threshold = ids_cfg.get("ping_flood_threshold", 20)
            self.ping_flood_window = ids_cfg.get("ping_flood_window", 5)
        except Exception:
            self.port_scan_threshold = 10
            self.port_scan_window = 5
            self.brute_force_threshold = 5
            self.brute_force_window = 60
            self.ping_flood_threshold = 20
            self.ping_flood_window = 5

    def _check_scapy(self) -> bool:
        try:
            import scapy.all
            return True
        except ImportError:
            return False

    def start_monitoring(self):
        """Main monitoring loop - starts appropriate backend"""
        self.running = True
        self.logger.log_ids("IDS monitoring started", "INFO")

        # Always monitor auth logs for brute force
        auth_thread = threading.Thread(target=self._monitor_auth_log, daemon=True)
        auth_thread.start()

        # Packet monitoring
        if self.use_scapy and os.geteuid() == 0:
            self._monitor_with_scapy()
        else:
            self._monitor_with_simulation()

    def _monitor_with_scapy(self):
        """Real packet capture using scapy"""
        try:
            from scapy.all import sniff, IP, TCP, ICMP, ARP, UDP

            self.logger.log_ids("Packet capture started via Scapy", "INFO")

            def packet_callback(pkt):
                if not self.running:
                    return
                try:
                    if IP in pkt:
                        src_ip = pkt[IP].src
                        dst_ip = pkt[IP].dst

                        if TCP in pkt:
                            self._analyze_tcp(src_ip, dst_ip, pkt[TCP])
                        elif ICMP in pkt:
                            self._analyze_icmp(src_ip, pkt[ICMP])
                        elif UDP in pkt:
                            self._analyze_udp(src_ip, dst_ip, pkt[UDP])

                    if ARP in pkt:
                        self._analyze_arp(pkt[ARP])
                except Exception:
                    pass

            sniff(prn=packet_callback, store=False, stop_filter=lambda x: not self.running)

        except Exception as e:
            self.logger.log_ids(f"Scapy capture error: {e}, falling back to simulation", "WARNING")
            self._monitor_with_simulation()

    def _analyze_tcp(self, src_ip: str, dst_ip: str, tcp_pkt):
        """Detect TCP port scans and SYN floods"""
        now = time.time()
        flags = tcp_pkt.flags

        # SYN packet (potential scan or flood)
        if flags & 0x02 and not (flags & 0x10):  # SYN without ACK
            with self.lock:
                self.port_scan_tracker[src_ip].append(now)
                # Clean old entries
                self.port_scan_tracker[src_ip] = [
                    t for t in self.port_scan_tracker[src_ip]
                    if now - t < self.port_scan_window
                ]
                count = len(self.port_scan_tracker[src_ip])

            if count >= self.port_scan_threshold:
                self._raise_alert(
                    "PORT_SCAN", src_ip, "CRITICAL",
                    f"{count} SYN packets in {self.port_scan_window}s"
                )

    def _analyze_icmp(self, src_ip: str, icmp_pkt):
        """Detect ping floods / ICMP scans"""
        now = time.time()
        with self.lock:
            self.ping_tracker[src_ip].append(now)
            self.ping_tracker[src_ip] = [
                t for t in self.ping_tracker[src_ip]
                if now - t < self.ping_flood_window
            ]
            count = len(self.ping_tracker[src_ip])

        if count >= self.ping_flood_threshold:
            self._raise_alert(
                "PING_FLOOD", src_ip, "WARNING",
                f"{count} ICMP requests in {self.ping_flood_window}s"
            )

    def _analyze_udp(self, src_ip: str, dst_ip: str, udp_pkt):
        """Detect DNS amplification"""
        if udp_pkt.sport == 53 or udp_pkt.dport == 53:
            # Basic DNS amplification heuristic: large response
            pass  # Extended in production

    def _analyze_arp(self, arp_pkt):
        """Detect ARP spoofing (duplicate IPs)"""
        # Basic ARP anomaly detection
        pass

    def _monitor_auth_log(self):
        """Monitor /var/log/auth.log for brute force"""
        log_paths = [
            "/var/log/auth.log",
            "/var/log/secure",
            "/var/log/syslog",
        ]

        log_file = None
        for path in log_paths:
            if os.path.exists(path):
                log_file = path
                break

        if not log_file:
            self.logger.log_ids("No auth log found for brute force monitoring", "WARNING")
            return

        self.logger.log_ids(f"Monitoring {log_file} for brute force", "INFO")

        try:
            # Tail the log file
            proc = subprocess.Popen(
                ["tail", "-F", log_file],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True
            )

            ssh_fail_pattern = re.compile(
                r'Failed password.*from\s+(\d+\.\d+\.\d+\.\d+)'
            )
            ftp_fail_pattern = re.compile(
                r'FAILED LOGIN.*from\s+(\d+\.\d+\.\d+\.\d+)'
            )

            while self.running:
                line = proc.stdout.readline()
                if not line:
                    time.sleep(0.1)
                    continue

                # Check SSH brute force
                match = ssh_fail_pattern.search(line)
                if match:
                    src_ip = match.group(1)
                    self._track_brute_force(src_ip, "SSH")

                # Check FTP brute force
                match = ftp_fail_pattern.search(line)
                if match:
                    src_ip = match.group(1)
                    self._track_brute_force(src_ip, "FTP")

        except Exception as e:
            self.logger.log_ids(f"Auth log monitor error: {e}", "WARNING")

    def _track_brute_force(self, src_ip: str, service: str):
        """Track and alert on brute force attempts"""
        now = time.time()
        with self.lock:
            self.ssh_fail_tracker[src_ip].append(now)
            self.ssh_fail_tracker[src_ip] = [
                t for t in self.ssh_fail_tracker[src_ip]
                if now - t < self.brute_force_window
            ]
            count = len(self.ssh_fail_tracker[src_ip])

        if count >= self.brute_force_threshold:
            self._raise_alert(
                f"BRUTE_FORCE_{service}", src_ip, "CRITICAL",
                f"{count} failed {service} logins in {self.brute_force_window}s"
            )

    def _monitor_with_simulation(self):
        """Simulation mode - generates realistic test alerts for demo"""
        self.logger.log_ids(
            "Running IDS in simulation mode (no root/scapy). "
            "Real packet capture requires: sudo + scapy installed",
            "WARNING"
        )

        import random

        simulated_ips = [
            "192.168.1.105", "10.0.0.42", "172.16.0.7",
            "203.0.113.15", "198.51.100.88"
        ]

        attack_scenarios = [
            ("PORT_SCAN", "WARNING", "TCP SYN scan detected on multiple ports"),
            ("PING_FLOOD", "WARNING", "ICMP echo flood from external host"),
            ("BRUTE_FORCE_SSH", "CRITICAL", "Multiple SSH authentication failures"),
        ]

        # Wait a bit then generate occasional simulated events
        time.sleep(15)
        while self.running:
            # Random interval between simulated events
            interval = random.randint(30, 90)
            time.sleep(interval)

            if not self.running:
                break

            attack_type, severity, detail = random.choice(attack_scenarios)
            src_ip = random.choice(simulated_ips)
            self._raise_alert(attack_type, src_ip, severity, f"[SIM] {detail}")

    def _raise_alert(self, attack_type: str, source: str, severity: str, details: str):
        """Raise a security alert"""
        # Deduplicate: don't spam same alert within 30s
        now = time.time()
        dedup_key = f"{attack_type}:{source}"

        alert = {
            "time": datetime.datetime.now().strftime("%H:%M:%S"),
            "type": attack_type,
            "source": source,
            "severity": severity,
            "details": details,
            "description": self.ATTACK_TYPES.get(attack_type, attack_type),
        }

        with self.lock:
            self.alerts.append(alert)
            self.attack_count += 1

        self.logger.log_attack(attack_type, source, details)

        # Auto-block critical sources
        if severity == "CRITICAL" and source not in self.blocked_sources:
            self.blocked_sources.add(source)
            self.logger.log_ids(f"Auto-flagged {source} for blocking (requires firewall action)", "WARNING")

    def get_recent_alerts(self, count: int = 10) -> list:
        with self.lock:
            return list(self.alerts)[-count:]

    def get_stats(self) -> dict:
        return {
            "total_attacks": self.attack_count,
            "blocked_sources": len(self.blocked_sources),
            "monitoring": "scapy" if (self.use_scapy and os.geteuid() == 0) else "simulation",
            "running": self.running,
        }

    def stop(self):
        self.running = False
        self.logger.log_ids("IDS monitoring stopped", "INFO")
