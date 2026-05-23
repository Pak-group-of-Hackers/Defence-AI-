#!/usr/bin/env python3
"""
KaliSOC Jarvis - Alert System
Color-coded terminal alerts with severity levels
"""

import sys
import datetime


class AlertSystem:
    """Manages terminal alert display with color coding"""

    COLORS = {
        "reset": "\033[0m",
        "red": "\033[31m",
        "red_blink": "\033[31;5m",
        "yellow": "\033[33m",
        "green": "\033[32m",
        "cyan": "\033[36m",
        "magenta": "\033[35m",
        "white": "\033[37m",
        "bold": "\033[1m",
        "bg_red": "\033[41m",
        "bg_yellow": "\033[43m",
    }

    SEVERITY_CONFIG = {
        "INFO": {
            "color": "green",
            "icon": "●",
            "prefix": "INFO   ",
        },
        "WARNING": {
            "color": "yellow",
            "icon": "▲",
            "prefix": "WARN   ",
        },
        "CRITICAL": {
            "color": "red_blink",
            "icon": "■",
            "prefix": "CRIT   ",
        },
        "ATTACK": {
            "color": "red_blink",
            "icon": "⚠",
            "prefix": "ATTACK ",
        },
        "SYSTEM": {
            "color": "cyan",
            "icon": "◆",
            "prefix": "SYSTEM ",
        },
    }

    def __init__(self):
        self.alert_count = 0
        self.suppressed_alerts = set()

    def _c(self, color: str) -> str:
        return self.COLORS.get(color, "")

    def show_alert(self, message: str, severity: str = "INFO", source: str = ""):
        """Display a formatted alert in terminal"""
        config = self.SEVERITY_CONFIG.get(severity, self.SEVERITY_CONFIG["INFO"])
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        color = self._c(config["color"])
        reset = self._c("reset")
        icon = config["icon"]
        prefix = config["prefix"]

        if source:
            line = f"\n  {color}[{ts}] {icon} {prefix} | {message} | FROM: {source}{reset}"
        else:
            line = f"\n  {color}[{ts}] {icon} {prefix} | {message}{reset}"

        print(line, file=sys.stderr)
        self.alert_count += 1

    def show_attack_banner(self, attack_type: str, source_ip: str, details: str = ""):
        """Show a prominent attack alert banner"""
        red = self._c("red")
        blink = self._c("red_blink")
        reset = self._c("reset")
        cyan = self._c("cyan")
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        banner = f"""
{red}╔══════════════════════════════════════════════════════════╗
║  ⚠  SECURITY ALERT — {attack_type:30} ⚠  ║
╠══════════════════════════════════════════════════════════╣
║  Time   : {ts:44}  ║
║  Source : {source_ip:44}  ║
║  Detail : {details[:44]:44}  ║
╚══════════════════════════════════════════════════════════╝{reset}"""
        print(banner, file=sys.stderr)

    def show_system_ready(self):
        """Display system ready banner"""
        green = self._c("green")
        cyan = self._c("cyan")
        reset = self._c("reset")
        print(f"\n{green}  ✓ JARVIS SECURITY SYSTEMS ONLINE{reset}")

    def format_for_dashboard(self, alerts: list, width: int = 60) -> list:
        """Format alerts list for dashboard display"""
        SEVERITY_COLORS_CURSES = {
            "CRITICAL": "red",
            "ATTACK": "red",
            "WARNING": "yellow",
            "INFO": "green",
            "SYSTEM": "cyan",
        }
        formatted = []
        for alert in alerts[-10:]:
            severity = alert.get("level", alert.get("severity", "INFO"))
            time_str = alert.get("time", "??:??:??")
            message = alert.get("message", alert.get("details", ""))
            color = SEVERITY_COLORS_CURSES.get(severity, "green")
            formatted.append({
                "time": time_str,
                "severity": severity,
                "message": message[:width - 20],
                "color": color,
            })
        return formatted
