#!/usr/bin/env python3
"""
KaliSOC Jarvis - SOC Dashboard
Cyberpunk-style TUI using rich library with curses fallback
"""

import os
import sys
import time
import threading
import datetime

# Try rich first (better looking), fall back to curses
try:
    from rich.console import Console
    from rich.layout import Layout
    from rich.panel import Panel
    from rich.table import Table
    from rich.live import Live
    from rich.text import Text
    from rich.columns import Columns
    from rich.progress import BarColumn, Progress
    from rich import box
    USING_RICH = True
except ImportError:
    USING_RICH = False

from utils.system import (
    get_cpu_percent, get_ram_percent, get_disk_percent,
    get_hostname, get_uptime, get_kernel, get_current_user,
    format_bytes
)


class SOCDashboard:
    """Main SOC Dashboard - renders cyberpunk TUI"""

    def __init__(self, firewall, ids, network, integrity, commands, logger):
        self.firewall = firewall
        self.ids = ids
        self.network = network
        self.integrity = integrity
        self.commands = commands
        self.logger = logger
        self.running = True
        self.output_buffer = []
        self.max_output = 20
        self.console = Console() if USING_RICH else None
        self.last_refresh = time.time()
        self.refresh_rate = 2.0  # seconds

    def run(self):
        """Start the dashboard"""
        if USING_RICH:
            self._run_rich_dashboard()
        else:
            self._run_curses_dashboard()

    # ─────────────────────────────── RICH DASHBOARD ───────────────────────────

    def _run_rich_dashboard(self):
        """Rich-based dashboard with live updates"""
        console = self.console

        # Start background refresh thread
        refresh_thread = threading.Thread(
            target=self._background_refresh,
            daemon=True
        )
        refresh_thread.start()

        console.clear()
        self._print_header(console)

        # Main command loop
        console.print(
            "\n[cyan]╔══════════════════════════════════════════════════════╗[/cyan]"
        )
        console.print(
            "[cyan]║[/cyan]  [green]JARVIS TERMINAL — Type [bold cyan]help[/bold cyan][green] for commands[/green]       [cyan]║[/cyan]"
        )
        console.print(
            "[cyan]╚══════════════════════════════════════════════════════╝[/cyan]\n"
        )

        while self.running:
            try:
                self._print_dashboard_snapshot(console)

                # Command input
                try:
                    user_input = input("\n  \033[36m[JARVIS]\033[0m \033[32m▶\033[0m ")
                except EOFError:
                    break

                if not user_input.strip():
                    continue

                cmd = user_input.strip().lower()

                if cmd in ("exit", "quit", "q"):
                    console.print("\n[cyan]  [JARVIS] Shutting down. Stay secure.[/cyan]\n")
                    self.running = False
                    break

                # Process command
                result = self.commands.process(
                    user_input,
                    confirm_callback=self._confirm_action
                )

                if result:
                    print(f"\n{result}\n")

                self.output_buffer.append({
                    "cmd": user_input,
                    "result": result,
                    "time": datetime.datetime.now().strftime("%H:%M:%S"),
                })
                if len(self.output_buffer) > self.max_output:
                    self.output_buffer.pop(0)

            except KeyboardInterrupt:
                console.print("\n[yellow]  Use 'exit' to quit JARVIS.[/yellow]")

    def _print_header(self, console):
        """Print cyberpunk header"""
        header = """[cyan]
    ██╗ █████╗ ██████╗ ██╗   ██╗██╗███████╗   ███████╗ ██████╗  ██████╗
    ██║██╔══██╗██╔══██╗██║   ██║██║██╔════╝   ██╔════╝██╔═══██╗██╔════╝
    ██║███████║██████╔╝██║   ██║██║███████╗   ███████╗██║   ██║██║
    ██║██╔══██║██╔══██╗╚██╗ ██╔╝██║╚════██║   ╚════██║██║   ██║██║
    ██║██║  ██║██║  ██║ ╚████╔╝ ██║███████║   ███████║╚██████╔╝╚██████╗
    ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝  ╚═══╝  ╚═╝╚══════╝   ╚══════╝ ╚═════╝  ╚═════╝[/cyan]
[green]    ╔═══════════════════════════════════════════════════════════════════╗
    ║  Offline Cyber Security Operations Center  │  v2.0  │  Kali Linux ║
    ╚═══════════════════════════════════════════════════════════════════╝[/green]"""
        console.print(header)

    def _print_dashboard_snapshot(self, console):
        """Print current system snapshot"""
        console.print("\n" + "─" * 70, style="cyan")

        # System row
        cpu = get_cpu_percent()
        ram = get_ram_percent()
        disk = get_disk_percent()
        uptime = get_uptime()
        hostname = get_hostname()

        fw_status = self.firewall.get_status()
        ids_stats = self.ids.get_stats()
        recent_alerts = self.ids.get_recent_alerts(5)

        # ── System Info ──
        sys_table = Table(box=box.SIMPLE, show_header=False, padding=(0, 1))
        sys_table.add_column(style="cyan", width=12)
        sys_table.add_column(style="white", width=20)
        sys_table.add_column(style="cyan", width=12)
        sys_table.add_column(style="white", width=20)

        cpu_color = "green" if cpu < 70 else ("yellow" if cpu < 90 else "red")
        ram_color = "green" if ram < 70 else ("yellow" if ram < 90 else "red")

        sys_table.add_row(
            "HOST", f"[green]{hostname}[/green]",
            "UPTIME", uptime
        )
        sys_table.add_row(
            "CPU", f"[{cpu_color}]{self._bar(cpu, 15)} {cpu:.1f}%[/{cpu_color}]",
            "RAM", f"[{ram_color}]{self._bar(ram, 15)} {ram:.1f}%[/{ram_color}]"
        )
        sys_table.add_row(
            "DISK", f"{self._bar(disk, 15)} {disk:.1f}%",
            "TIME", datetime.datetime.now().strftime("%H:%M:%S")
        )

        console.print(Panel(sys_table, title="[bold cyan]◈ SYSTEM[/bold cyan]",
                           border_style="cyan", padding=(0, 1)))

        # ── Security Status Row ──
        # Firewall panel
        fw_color = "green" if "ACTIVE" in fw_status["status"] or "SIMULATED" in fw_status["status"] else "red"
        fw_text = Text()
        fw_text.append(f"  Status : ", style="cyan")
        fw_text.append(f"{fw_status['status']}\n", style=fw_color)
        fw_text.append(f"  Engine : ", style="cyan")
        fw_text.append(f"{fw_status['using']}\n", style="white")
        fw_text.append(f"  Blocked: ", style="cyan")
        fw_text.append(f"{fw_status['blocked_count']} IPs\n", style="yellow" if fw_status['blocked_count'] > 0 else "white")

        # IDS panel
        ids_color = "green" if ids_stats["running"] else "red"
        ids_text = Text()
        ids_text.append(f"  Status   : ", style="cyan")
        ids_text.append(f"{'ACTIVE' if ids_stats['running'] else 'STOPPED'}\n", style=ids_color)
        ids_text.append(f"  Backend  : ", style="cyan")
        ids_text.append(f"{ids_stats['monitoring']}\n", style="white")
        ids_text.append(f"  Attacks  : ", style="cyan")
        ids_text.append(f"{ids_stats['total_attacks']}\n",
                       style="red" if ids_stats['total_attacks'] > 0 else "green")

        console.print(
            Columns([
                Panel(fw_text, title="[bold cyan]◈ FIREWALL[/bold cyan]",
                      border_style="cyan", width=35),
                Panel(ids_text, title="[bold cyan]◈ IDS STATUS[/bold cyan]",
                      border_style="cyan", width=35),
            ])
        )

        # ── Recent Alerts ──
        if recent_alerts:
            alert_table = Table(box=box.SIMPLE, show_header=True, padding=(0, 1))
            alert_table.add_column("TIME", style="cyan", width=10)
            alert_table.add_column("SEVERITY", width=10)
            alert_table.add_column("TYPE", width=22)
            alert_table.add_column("SOURCE", style="white", width=18)
            alert_table.add_column("DETAILS", style="white")

            for alert in recent_alerts[-5:]:
                sev = alert.get("severity", "INFO")
                sev_style = "red bold" if sev == "CRITICAL" else ("yellow" if sev == "WARNING" else "green")
                alert_table.add_row(
                    alert.get("time", ""),
                    f"[{sev_style}]{sev}[/{sev_style}]",
                    alert.get("type", ""),
                    f"[red]{alert.get('source', '')}[/red]",
                    alert.get("details", "")[:35],
                )

            console.print(Panel(
                alert_table,
                title="[bold red]◈ ACTIVE ALERTS[/bold red]",
                border_style="red"
            ))
        else:
            console.print(Panel(
                "[green]  ✓ No active threats. All systems nominal.[/green]",
                title="[bold green]◈ ALERTS[/bold green]",
                border_style="green"
            ))

        console.print("─" * 70, style="cyan")

    def _bar(self, pct: float, width: int = 10) -> str:
        filled = int(pct / 100 * width)
        return "█" * filled + "░" * (width - filled)

    def _background_refresh(self):
        """Background thread for periodic refresh prompts"""
        while self.running:
            time.sleep(self.refresh_rate)
            # Check for new critical alerts
            alerts = self.ids.get_recent_alerts(3)
            for alert in alerts:
                if alert.get("severity") == "CRITICAL":
                    pass  # Dashboard auto-shows on next input

    def _confirm_action(self, message: str) -> bool:
        """Ask user for confirmation of risky actions"""
        print(f"\n  \033[33m[JARVIS] CONFIRMATION REQUIRED\033[0m")
        print(f"  \033[33m► {message}\033[0m")
        try:
            ans = input("  \033[33mConfirm? [y/N]: \033[0m").strip().lower()
            return ans in ("y", "yes")
        except (KeyboardInterrupt, EOFError):
            return False

    # ─────────────────────────────── CURSES FALLBACK ──────────────────────────

    def _run_curses_dashboard(self):
        """Fallback curses dashboard when rich is not available"""
        import curses

        def curses_main(stdscr):
            curses.start_color()
            curses.use_default_colors()
            curses.init_pair(1, curses.COLOR_CYAN, -1)
            curses.init_pair(2, curses.COLOR_GREEN, -1)
            curses.init_pair(3, curses.COLOR_YELLOW, -1)
            curses.init_pair(4, curses.COLOR_RED, -1)
            curses.init_pair(5, curses.COLOR_MAGENTA, -1)
            curses.init_pair(6, curses.COLOR_WHITE, -1)

            stdscr.nodelay(True)
            curses.echo()
            curses.curs_set(1)

            CYAN = curses.color_pair(1) | curses.A_BOLD
            GREEN = curses.color_pair(2)
            YELLOW = curses.color_pair(3)
            RED = curses.color_pair(4) | curses.A_BOLD
            MAGENTA = curses.color_pair(5)

            input_buffer = ""
            output_lines = []
            scroll_offset = 0

            while self.running:
                try:
                    h, w = stdscr.getmaxyx()
                    stdscr.erase()

                    # Header
                    title = "[ JARVIS SOC — OFFLINE CYBER SECURITY ASSISTANT ]"
                    stdscr.addstr(0, max(0, (w - len(title)) // 2), title, CYAN)
                    stdscr.addstr(1, 0, "─" * w, CYAN)

                    # System stats row
                    cpu = get_cpu_percent()
                    ram = get_ram_percent()
                    uptime = get_uptime()
                    ts = datetime.datetime.now().strftime("%H:%M:%S")
                    fw = self.firewall.get_status()
                    ids_s = self.ids.get_stats()

                    row2 = (f"CPU:{cpu:5.1f}%  RAM:{ram:5.1f}%  UP:{uptime}  "
                            f"FW:{fw['status'][:8]}  THREATS:{ids_s['total_attacks']}  {ts}")
                    cpu_col = GREEN if cpu < 70 else (YELLOW if cpu < 90 else RED)
                    stdscr.addstr(2, 0, row2[:w-1], cpu_col)
                    stdscr.addstr(3, 0, "─" * w, CYAN)

                    # Alert section
                    alerts = self.ids.get_recent_alerts(5)
                    alert_y = 4
                    stdscr.addstr(alert_y, 0, " RECENT ALERTS:", CYAN)
                    alert_y += 1
                    if alerts:
                        for alert in alerts[-4:]:
                            sev = alert.get("severity", "INFO")
                            col = RED if sev == "CRITICAL" else (YELLOW if sev == "WARNING" else GREEN)
                            line = (f"  [{alert.get('time','')}] [{sev[:4]}] "
                                   f"{alert.get('type','')} from {alert.get('source','')}")
                            if alert_y < h - 8:
                                stdscr.addstr(alert_y, 0, line[:w-1], col)
                                alert_y += 1
                    else:
                        if alert_y < h - 8:
                            stdscr.addstr(alert_y, 0, "  ✓ No active threats", GREEN)
                            alert_y += 1

                    # Divider
                    div_y = max(alert_y + 1, h - 10)
                    stdscr.addstr(min(div_y, h-2), 0, "─" * w, CYAN)

                    # Output area
                    output_start = div_y + 1
                    for i, line in enumerate(output_lines[-6:]):
                        y = output_start + i
                        if y < h - 3:
                            stdscr.addstr(y, 0, line[:w-1], GREEN)

                    # Input line
                    input_y = h - 2
                    stdscr.addstr(h - 3, 0, "─" * w, CYAN)
                    prompt = "[JARVIS] ▶ "
                    stdscr.addstr(input_y, 0, prompt, CYAN)
                    if len(prompt) + len(input_buffer) < w:
                        stdscr.addstr(input_y, len(prompt), input_buffer, GREEN)

                    stdscr.refresh()

                    # Handle input
                    try:
                        ch = stdscr.getch()
                        if ch == -1:
                            time.sleep(0.1)
                        elif ch in (10, 13):  # Enter
                            cmd = input_buffer.strip()
                            input_buffer = ""
                            if cmd:
                                if cmd.lower() in ("exit", "quit"):
                                    self.running = False
                                    break
                                output_lines.append(f"[{datetime.datetime.now().strftime('%H:%M:%S')}] > {cmd}")
                                result = self.commands.process(cmd, confirm_callback=None)
                                if result:
                                    for line in result.split("\n"):
                                        clean = line.replace("\033[0m", "").replace("\033[32m", "").replace("\033[31m", "").replace("\033[33m", "").replace("\033[36m", "").replace("\033[35m", "")
                                        output_lines.append("  " + clean)
                                if len(output_lines) > 50:
                                    output_lines = output_lines[-50:]
                        elif ch == 127 or ch == curses.KEY_BACKSPACE:  # Backspace
                            input_buffer = input_buffer[:-1]
                        elif 32 <= ch < 127:
                            input_buffer += chr(ch)
                    except Exception:
                        pass

                except curses.error:
                    pass
                except Exception:
                    pass

        try:
            import curses
            curses.wrapper(curses_main)
        except Exception as e:
            # Last resort: simple terminal mode
            self._run_simple_terminal()

    def _run_simple_terminal(self):
        """Ultra-simple fallback terminal mode"""
        print("\n\033[36m[JARVIS] Running in simple terminal mode\033[0m")
        print("\033[36m[JARVIS] Type 'help' for commands, 'exit' to quit\033[0m\n")

        while self.running:
            try:
                user_input = input("\033[36m[JARVIS]\033[0m \033[32m▶\033[0m ")
                if not user_input.strip():
                    continue
                if user_input.strip().lower() in ("exit", "quit"):
                    print("\033[36m[JARVIS] Goodbye.\033[0m")
                    break
                result = self.commands.process(user_input, confirm_callback=self._confirm_action)
                if result:
                    print(f"\n{result}\n")
            except (KeyboardInterrupt, EOFError):
                print("\n\033[33m  Use 'exit' to quit.\033[0m")

    def _confirm_action(self, message: str) -> bool:
        print(f"\033[33m  ► {message}\033[0m")
        try:
            ans = input("  \033[33mConfirm? [y/N]: \033[0m").strip().lower()
            return ans in ("y", "yes")
        except Exception:
            return False
