#!/usr/bin/env python3
"""
KaliSOC Jarvis - Process Monitor
Monitors running processes for suspicious activity
"""

import os
import re
from utils.system import run_command


SUSPICIOUS_PROCESSES = [
    "cryptominer", "xmrig", "minerd", "cpuminer",
    "nc -l", "ncat -l", "bash -i", "python -c",
    "perl -e", "ruby -e", "php -r",
    "wget http", "curl http",
    "base64 -d",
]


class ProcessMonitor:
    """Monitors running processes for suspicious activity"""

    def __init__(self, logger):
        self.logger = logger
        self.suspicious_found = []

    def get_all_processes(self) -> list:
        """Get list of running processes"""
        procs = []
        stdout, _, rc = run_command(["ps", "aux", "--no-headers"])
        if rc == 0:
            for line in stdout.strip().split("\n"):
                parts = line.split(None, 10)
                if len(parts) >= 11:
                    procs.append({
                        "user": parts[0],
                        "pid": parts[1],
                        "cpu": parts[2],
                        "mem": parts[3],
                        "cmd": parts[10],
                    })
        return procs

    def check_suspicious(self) -> list:
        """Scan for suspicious processes"""
        found = []
        procs = self.get_all_processes()
        for proc in procs:
            cmd = proc.get("cmd", "").lower()
            for sus in SUSPICIOUS_PROCESSES:
                if sus.lower() in cmd:
                    found.append({
                        "pid": proc["pid"],
                        "user": proc["user"],
                        "cmd": proc["cmd"],
                        "match": sus,
                    })
                    self.logger.log_ids(
                        f"Suspicious process: PID={proc['pid']} CMD={proc['cmd'][:80]}",
                        "WARNING"
                    )
        self.suspicious_found = found
        return found

    def get_top_cpu(self, n: int = 5) -> list:
        """Get top CPU consuming processes"""
        procs = self.get_all_processes()
        try:
            procs.sort(key=lambda p: float(p.get("cpu", 0)), reverse=True)
        except Exception:
            pass
        return procs[:n]

    def get_top_mem(self, n: int = 5) -> list:
        """Get top memory consuming processes"""
        procs = self.get_all_processes()
        try:
            procs.sort(key=lambda p: float(p.get("mem", 0)), reverse=True)
        except Exception:
            pass
        return procs[:n]

    def kill_process(self, pid: int) -> bool:
        """Kill a process by PID"""
        _, _, rc = run_command(["kill", "-9", str(pid)])
        if rc == 0:
            self.logger.log_system(f"Process {pid} terminated by JARVIS")
            return True
        return False
