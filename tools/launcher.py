#!/usr/bin/env python3
"""
KaliSOC Jarvis - Tool Launcher
Launches security tools via subprocess
"""

import json
import subprocess
import threading
import os
from utils.system import is_tool_installed


class ToolLauncher:
    """Manages launching of external security tools"""

    TOOLS = {
        "nmap": {
            "cmd": ["nmap", "--version"],
            "launch": ["x-terminal-emulator", "-e", "nmap"],
            "alt_launch": ["nmap"],
            "description": "Network scanner",
        },
        "burpsuite": {
            "cmd": ["burpsuite"],
            "launch": ["burpsuite"],
            "description": "Web proxy / security testing",
        },
        "wireshark": {
            "cmd": ["wireshark"],
            "launch": ["wireshark"],
            "description": "Packet analyzer",
        },
        "netcat": {
            "cmd": ["nc", "-h"],
            "launch": ["x-terminal-emulator", "-e", "nc", "-lvnp", "4444"],
            "description": "Network utility / listener",
        },
        "terminal": {
            "cmd": None,
            "launch": None,  # Will be resolved at launch time
            "description": "System terminal emulator",
        },
        "metasploit": {
            "cmd": ["msfconsole", "--version"],
            "launch": ["x-terminal-emulator", "-e", "msfconsole"],
            "description": "Exploitation framework",
        },
        "sqlmap": {
            "cmd": ["sqlmap", "--version"],
            "launch": ["x-terminal-emulator", "-e", "sqlmap"],
            "description": "SQL injection tool",
        },
        "hydra": {
            "cmd": ["hydra", "--version"],
            "launch": ["x-terminal-emulator", "-e", "hydra"],
            "description": "Password cracker",
        },
        "aircrack-ng": {
            "cmd": ["aircrack-ng", "--help"],
            "launch": ["x-terminal-emulator", "-e", "aircrack-ng"],
            "description": "Wireless security auditor",
        },
    }

    TERMINAL_EMULATORS = [
        "x-terminal-emulator",
        "gnome-terminal",
        "xfce4-terminal",
        "konsole",
        "xterm",
        "qterminal",
        "terminator",
        "tilix",
    ]

    def __init__(self, logger):
        self.logger = logger
        self.running_tools = {}
        self._load_config()

    def _load_config(self):
        try:
            with open("config/settings.json") as f:
                cfg = json.load(f)
            tool_paths = cfg.get("tools", {})
            for tool, path in tool_paths.items():
                if tool in self.TOOLS:
                    self.TOOLS[tool]["launch"] = [path]
        except Exception:
            pass

    def _find_terminal(self) -> str | None:
        """Find an available terminal emulator"""
        for term in self.TERMINAL_EMULATORS:
            if is_tool_installed(term):
                return term
        return None

    def is_available(self, tool: str) -> bool:
        """Check if a tool is installed"""
        tool_def = self.TOOLS.get(tool.lower())
        if not tool_def:
            return False
        if tool == "terminal":
            return self._find_terminal() is not None
        check_cmd = tool_def.get("cmd")
        if check_cmd:
            return is_tool_installed(check_cmd[0])
        return False

    def launch(self, tool: str, args: list = None) -> str:
        """Launch a security tool. Returns status message."""
        tool = tool.lower()

        if tool not in self.TOOLS:
            return f"\033[31m[LAUNCHER] Unknown tool: {tool}. Available: {', '.join(self.TOOLS.keys())}\033[0m"

        if not self.is_available(tool):
            return (
                f"\033[33m[LAUNCHER] {tool} is not installed.\033[0m\n"
                f"  Install: \033[36msudo apt install {tool}\033[0m"
            )

        tool_def = self.TOOLS[tool]

        if tool == "terminal":
            return self._launch_terminal()

        launch_cmd = tool_def.get("launch", []).copy()
        if not launch_cmd:
            return f"\033[31m[LAUNCHER] No launch command for {tool}\033[0m"

        # Add any extra args
        if args:
            launch_cmd.extend(args)

        try:
            # Launch in background
            proc = subprocess.Popen(
                launch_cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            self.running_tools[tool] = proc
            self.logger.log_system(f"Launched tool: {tool} (PID: {proc.pid})")
            return (
                f"\033[32m[LAUNCHER]\033[0m {tool_def['description']} launched "
                f"\033[36m(PID: {proc.pid})\033[0m"
            )
        except FileNotFoundError:
            # Try fallback: just the binary directly
            try:
                binary = tool_def["cmd"][0] if tool_def.get("cmd") else tool
                proc = subprocess.Popen(
                    [binary] + (args or []),
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
                self.running_tools[tool] = proc
                return f"\033[32m[LAUNCHER]\033[0m {tool} launched (PID: {proc.pid})"
            except Exception as e:
                return f"\033[31m[LAUNCHER] Failed to launch {tool}: {e}\033[0m"
        except Exception as e:
            self.logger.log_system(f"Tool launch error: {tool}: {e}")
            return f"\033[31m[LAUNCHER] Error launching {tool}: {e}\033[0m"

    def _launch_terminal(self) -> str:
        """Launch system terminal emulator"""
        term = self._find_terminal()
        if not term:
            return "\033[31m[LAUNCHER] No terminal emulator found.\033[0m"

        try:
            proc = subprocess.Popen(
                [term],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            self.running_tools["terminal"] = proc
            self.logger.log_system(f"Launched terminal: {term} (PID: {proc.pid})")
            return f"\033[32m[LAUNCHER]\033[0m Terminal ({term}) opened (PID: {proc.pid})"
        except Exception as e:
            return f"\033[31m[LAUNCHER] Terminal error: {e}\033[0m"

    def get_running_tools(self) -> list:
        """Return list of currently running tools"""
        running = []
        for tool, proc in list(self.running_tools.items()):
            if proc.poll() is None:  # Still running
                running.append({"name": tool, "pid": proc.pid})
            else:
                del self.running_tools[tool]
        return running

    def get_available_tools(self) -> dict:
        """Check which tools are installed"""
        status = {}
        for name in self.TOOLS:
            status[name] = {
                "installed": self.is_available(name),
                "description": self.TOOLS[name]["description"],
            }
        return status

    def kill_tool(self, tool: str) -> str:
        """Kill a running tool"""
        proc = self.running_tools.get(tool)
        if not proc:
            return f"\033[33m[LAUNCHER] {tool} is not running.\033[0m"
        if proc.poll() is None:
            proc.terminate()
            return f"\033[32m[LAUNCHER]\033[0m {tool} terminated."
        return f"\033[33m[LAUNCHER] {tool} was already stopped.\033[0m"
