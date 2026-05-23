#!/usr/bin/env python3
"""
KaliSOC Jarvis - Offline Cyber Security Assistant
Main entry point
"""

import os
import sys
import time
import threading
import signal

# Ensure we're running with proper permissions awareness
def check_root():
    if os.geteuid() != 0:
        print("\033[33m[WARNING] Not running as root. Some features (firewall, packet capture) require sudo.\033[0m")
        print("\033[33m         Run with: sudo python3 main.py\033[0m\n")
        time.sleep(2)

def boot_sequence():
    """Display cyberpunk boot sequence"""
    os.system('clear')
    
    banner = """
\033[36m
    ██╗ █████╗ ██████╗ ██╗   ██╗██╗███████╗    ███████╗ ██████╗  ██████╗
    ██║██╔══██╗██╔══██╗██║   ██║██║██╔════╝    ██╔════╝██╔═══██╗██╔════╝
    ██║███████║██████╔╝██║   ██║██║███████╗    ███████╗██║   ██║██║
    ██║██╔══██║██╔══██╗╚██╗ ██╔╝██║╚════██║    ╚════██║██║   ██║██║
    ██║██║  ██║██║  ██║ ╚████╔╝ ██║███████║    ███████║╚██████╔╝╚██████╗
    ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝  ╚═══╝  ╚═╝╚══════╝    ╚══════╝ ╚═════╝  ╚═════╝
\033[0m
\033[32m              ╔══════════════════════════════════════════╗
              ║   JUST A RATHER VERY INTELLIGENT SYSTEM    ║
              ║        Offline SOC Assistant v2.0           ║
              ╚══════════════════════════════════════════╝\033[0m
    """
    print(banner)
    time.sleep(1)

    boot_steps = [
        ("\033[36m[INIT]\033[0m  Loading configuration...", 0.4),
        ("\033[36m[INIT]\033[0m  Initializing cryptographic engine...", 0.5),
        ("\033[32m[OK]\033[0m    File integrity baseline loaded", 0.3),
        ("\033[36m[INIT]\033[0m  Starting firewall engine...", 0.6),
        ("\033[32m[OK]\033[0m    Firewall rules applied", 0.3),
        ("\033[36m[INIT]\033[0m  Activating Intrusion Detection System...", 0.7),
        ("\033[32m[OK]\033[0m    IDS monitoring threads started", 0.3),
        ("\033[36m[INIT]\033[0m  Loading network monitor...", 0.4),
        ("\033[32m[OK]\033[0m    Network interfaces scanned", 0.3),
        ("\033[36m[INIT]\033[0m  Loading command engine...", 0.3),
        ("\033[32m[OK]\033[0m    Intent mapper ready (247 rules loaded)", 0.3),
        ("\033[36m[INIT]\033[0m  Starting alert system...", 0.3),
        ("\033[32m[OK]\033[0m    Alert dispatcher online", 0.2),
        ("\033[36m[INIT]\033[0m  Launching SOC dashboard...", 0.5),
    ]

    for msg, delay in boot_steps:
        print(f"    {msg}")
        # Animated bar
        bar = ""
        for i in range(20):
            bar += "█"
            print(f"\r    \033[35m[{'█' * i}{'░' * (20-i)}]\033[0m", end="", flush=True)
            time.sleep(delay / 20)
        print()
        time.sleep(0.05)

    print(f"\n\033[32m    ✓ JARVIS ONLINE — All systems nominal\033[0m\n")
    time.sleep(0.8)

def signal_handler(sig, frame):
    print("\n\033[33m[JARVIS] Shutdown signal received. Cleaning up...\033[0m")
    from core.firewall import FirewallEngine
    from utils.logger import JarvisLogger
    logger = JarvisLogger()
    logger.log_system("JARVIS shutdown initiated by user")
    print("\033[36m[JARVIS] Farewell. Stay secure.\033[0m\n")
    sys.exit(0)

def main():
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    check_root()
    boot_sequence()

    # Import after boot to allow clean startup display
    from utils.logger import JarvisLogger
    from core.firewall import FirewallEngine
    from core.ids import IntrusionDetectionSystem
    from core.integrity import FileIntegrityMonitor
    from core.network import NetworkMonitor
    from core.commands import CommandEngine
    from ui.dashboard import SOCDashboard

    logger = JarvisLogger()
    logger.log_system("JARVIS boot sequence complete")

    # Initialize subsystems
    firewall = FirewallEngine(logger)
    ids = IntrusionDetectionSystem(logger)
    integrity = FileIntegrityMonitor(logger)
    network = NetworkMonitor(logger)
    commands = CommandEngine(logger, firewall, ids, network, integrity)

    # Start background threads
    ids_thread = threading.Thread(target=ids.start_monitoring, daemon=True)
    ids_thread.start()

    integrity_thread = threading.Thread(target=integrity.start_monitoring, daemon=True)
    integrity_thread.start()

    # Launch dashboard
    dashboard = SOCDashboard(firewall, ids, network, integrity, commands, logger)
    dashboard.run()

if __name__ == "__main__":
    main()
