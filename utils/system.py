#!/usr/bin/env python3
"""
KaliSOC Jarvis - System Utilities
System info gathering helpers
"""

import os
import subprocess
import platform
import datetime


def get_cpu_percent() -> float:
    """Get CPU usage without psutil if unavailable"""
    try:
        import psutil
        return psutil.cpu_percent(interval=0.1)
    except ImportError:
        try:
            with open("/proc/stat") as f:
                line = f.readline()
            vals = [float(x) for x in line.split()[1:]]
            idle = vals[3]
            total = sum(vals)
            return round((1 - idle / total) * 100, 1)
        except Exception:
            return 0.0


def get_ram_percent() -> float:
    """Get RAM usage percentage"""
    try:
        import psutil
        return psutil.virtual_memory().percent
    except ImportError:
        try:
            with open("/proc/meminfo") as f:
                data = {}
                for line in f:
                    parts = line.split()
                    if len(parts) >= 2:
                        data[parts[0].rstrip(":")] = int(parts[1])
            total = data.get("MemTotal", 1)
            available = data.get("MemAvailable", 0)
            return round((1 - available / total) * 100, 1)
        except Exception:
            return 0.0


def get_ram_info() -> dict:
    """Get detailed RAM information"""
    try:
        import psutil
        vm = psutil.virtual_memory()
        return {
            "total": vm.total // (1024 ** 2),
            "used": vm.used // (1024 ** 2),
            "free": vm.available // (1024 ** 2),
            "percent": vm.percent,
        }
    except ImportError:
        return {"total": 0, "used": 0, "free": 0, "percent": 0.0}


def get_disk_percent(path: str = "/") -> float:
    """Get disk usage percentage"""
    try:
        import psutil
        return psutil.disk_usage(path).percent
    except ImportError:
        try:
            st = os.statvfs(path)
            total = st.f_blocks * st.f_frsize
            free = st.f_bavail * st.f_frsize
            used = total - free
            return round(used / total * 100, 1) if total > 0 else 0.0
        except Exception:
            return 0.0


def run_command(cmd: list, timeout: int = 10) -> tuple:
    """Run a shell command and return (stdout, stderr, returncode)"""
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout
        )
        return result.stdout, result.stderr, result.returncode
    except subprocess.TimeoutExpired:
        return "", "Command timed out", 1
    except FileNotFoundError:
        return "", f"Command not found: {cmd[0]}", 127
    except Exception as e:
        return "", str(e), 1


def is_tool_installed(tool: str) -> bool:
    """Check if a system tool is installed"""
    stdout, _, rc = run_command(["which", tool])
    return rc == 0 and bool(stdout.strip())


def get_hostname() -> str:
    return platform.node()


def get_os_info() -> str:
    try:
        stdout, _, _ = run_command(["lsb_release", "-ds"])
        return stdout.strip().strip('"') or platform.system()
    except Exception:
        return platform.system()


def get_kernel() -> str:
    return platform.release()


def get_uptime() -> str:
    try:
        with open("/proc/uptime") as f:
            seconds = float(f.read().split()[0])
        hours = int(seconds // 3600)
        minutes = int((seconds % 3600) // 60)
        return f"{hours}h {minutes}m"
    except Exception:
        return "N/A"


def get_current_user() -> str:
    return os.environ.get("USER", os.environ.get("LOGNAME", "unknown"))


def format_bytes(size: int) -> str:
    """Format bytes to human readable"""
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if size < 1024:
            return f"{size:.1f}{unit}"
        size /= 1024
    return f"{size:.1f}PB"
