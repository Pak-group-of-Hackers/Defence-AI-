#!/usr/bin/env python3
"""
KaliSOC Jarvis - File Integrity Monitor
SHA256 hash monitoring for critical system files
"""

import os
import json
import time
import hashlib
import datetime
import threading
from pathlib import Path


class FileIntegrityMonitor:
    """Monitors critical system files for unauthorized modifications"""

    def __init__(self, logger):
        self.logger = logger
        self.baseline = {}
        self.violations = []
        self.running = False
        self.last_check = None
        self._load_config()
        self._establish_baseline()

    def _load_config(self):
        try:
            with open("config/settings.json") as f:
                cfg = json.load(f)
            integ = cfg.get("integrity", {})
            self.monitored_files = integ.get("monitored_files", [
                "/etc/passwd",
                "/etc/shadow",
                "/etc/sudoers",
                "/etc/ssh/sshd_config",
                "/etc/hosts",
            ])
            self.check_interval = integ.get("check_interval", 30)
            self.hash_algo = integ.get("hash_algorithm", "sha256")
        except Exception:
            self.monitored_files = ["/etc/passwd", "/etc/shadow", "/etc/sudoers"]
            self.check_interval = 30
            self.hash_algo = "sha256"

        # Baseline file
        self.baseline_path = Path("config/fim_baseline.json")

    def _hash_file(self, filepath: str) -> dict:
        """Compute SHA256 hash and metadata for a file"""
        result = {
            "path": filepath,
            "hash": None,
            "size": None,
            "mtime": None,
            "accessible": False,
            "error": None,
        }

        try:
            stat = os.stat(filepath)
            result["size"] = stat.st_size
            result["mtime"] = stat.st_mtime
            result["permissions"] = oct(stat.st_mode)[-4:]
            result["owner_uid"] = stat.st_uid
            result["owner_gid"] = stat.st_gid

            h = hashlib.new(self.hash_algo)
            with open(filepath, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
            result["hash"] = h.hexdigest()
            result["accessible"] = True

        except PermissionError:
            result["error"] = "Permission denied (requires root)"
        except FileNotFoundError:
            result["error"] = "File not found"
        except Exception as e:
            result["error"] = str(e)

        return result

    def _establish_baseline(self):
        """Create or load file hash baseline"""
        if self.baseline_path.exists():
            try:
                with open(self.baseline_path) as f:
                    self.baseline = json.load(f)
                self.logger.log_integrity(
                    f"Loaded FIM baseline: {len(self.baseline)} files", "INFO"
                )
                return
            except Exception:
                pass

        # Create fresh baseline
        self._create_baseline()

    def _create_baseline(self):
        """Hash all monitored files and save as baseline"""
        self.baseline = {}
        baseline_time = datetime.datetime.now().isoformat()

        for filepath in self.monitored_files:
            result = self._hash_file(filepath)
            result["baseline_time"] = baseline_time
            self.baseline[filepath] = result

            if result["accessible"]:
                self.logger.log_integrity(
                    f"Baseline: {filepath} [{result['hash'][:16]}...]", "INFO"
                )
            else:
                self.logger.log_integrity(
                    f"Baseline: {filepath} [{result.get('error', 'unknown')}]", "WARNING"
                )

        # Save baseline
        try:
            self.baseline_path.parent.mkdir(exist_ok=True)
            with open(self.baseline_path, "w") as f:
                json.dump(self.baseline, f, indent=2)
            self.logger.log_integrity("FIM baseline saved", "INFO")
        except Exception as e:
            self.logger.log_integrity(f"Could not save baseline: {e}", "WARNING")

    def check_integrity(self) -> list:
        """Check all monitored files against baseline. Returns list of violations."""
        violations = []
        self.last_check = datetime.datetime.now()

        for filepath in self.monitored_files:
            current = self._hash_file(filepath)
            baseline = self.baseline.get(filepath, {})

            if not current["accessible"] and not baseline.get("accessible", False):
                # Both inaccessible - not a violation
                continue

            if not baseline:
                # New file not in baseline
                violations.append({
                    "file": filepath,
                    "type": "NEW_FILE",
                    "severity": "WARNING",
                    "detail": "File not in baseline",
                    "time": self.last_check.strftime("%H:%M:%S"),
                })
                continue

            if current["accessible"] and baseline.get("accessible"):
                # Compare hashes
                if current["hash"] != baseline.get("hash"):
                    violations.append({
                        "file": filepath,
                        "type": "HASH_MISMATCH",
                        "severity": "CRITICAL",
                        "detail": f"Hash changed: {baseline['hash'][:16]}... → {current['hash'][:16]}...",
                        "time": self.last_check.strftime("%H:%M:%S"),
                    })
                    self.logger.log_integrity(
                        f"INTEGRITY VIOLATION: {filepath} hash changed!", "CRITICAL"
                    )

                # Check permission changes
                if current.get("permissions") != baseline.get("permissions"):
                    violations.append({
                        "file": filepath,
                        "type": "PERM_CHANGE",
                        "severity": "WARNING",
                        "detail": f"Permissions: {baseline.get('permissions')} → {current.get('permissions')}",
                        "time": self.last_check.strftime("%H:%M:%S"),
                    })
                    self.logger.log_integrity(
                        f"PERM CHANGE: {filepath} permissions changed", "WARNING"
                    )

                # Check owner changes
                if current.get("owner_uid") != baseline.get("owner_uid"):
                    violations.append({
                        "file": filepath,
                        "type": "OWNER_CHANGE",
                        "severity": "CRITICAL",
                        "detail": f"UID: {baseline.get('owner_uid')} → {current.get('owner_uid')}",
                        "time": self.last_check.strftime("%H:%M:%S"),
                    })

        # Add to violations history
        self.violations.extend(violations)
        if len(self.violations) > 500:
            self.violations = self.violations[-500:]

        return violations

    def start_monitoring(self):
        """Continuous monitoring loop"""
        self.running = True
        self.logger.log_integrity("FIM monitoring started", "INFO")

        while self.running:
            violations = self.check_integrity()
            if violations:
                for v in violations:
                    self.logger.log_integrity(
                        f"{v['type']}: {v['file']} - {v['detail']}", v["severity"]
                    )
            time.sleep(self.check_interval)

    def update_baseline(self, filepath: str = None):
        """Update baseline for a specific file or all files"""
        if filepath:
            result = self._hash_file(filepath)
            self.baseline[filepath] = result
            self.logger.log_integrity(f"Baseline updated: {filepath}", "INFO")
        else:
            self._create_baseline()
            self.logger.log_integrity("Full baseline refresh", "INFO")

    def get_status(self) -> dict:
        """Return FIM status for dashboard"""
        accessible = sum(1 for v in self.baseline.values() if v.get("accessible"))
        return {
            "monitored_count": len(self.monitored_files),
            "accessible": accessible,
            "violations_total": len(self.violations),
            "recent_violations": self.violations[-5:],
            "last_check": self.last_check.strftime("%H:%M:%S") if self.last_check else "Never",
            "check_interval": self.check_interval,
            "files": [
                {
                    "path": fp,
                    "status": "OK" if (
                        self.baseline.get(fp, {}).get("accessible") and
                        not any(v["file"] == fp for v in self.violations[-20:])
                    ) else ("VIOLATION" if any(
                        v["file"] == fp and v["severity"] == "CRITICAL"
                        for v in self.violations[-20:]
                    ) else "WARNING"),
                    "hash": self.baseline.get(fp, {}).get("hash", "N/A"),
                }
                for fp in self.monitored_files
            ],
        }

    def stop(self):
        self.running = False
