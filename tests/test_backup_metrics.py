"""Static contract tests for backup script, Prometheus alert rules, and configs."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestBackupArtifacts(unittest.TestCase):
    def test_backup_script_exists_and_avoids_silent_errors(self) -> None:
        script = REPO_ROOT / "scripts" / "backup.sh"
        content = script.read_text(encoding="utf-8")
        self.assertIn("set -euo pipefail", content)
        self.assertIn("tar_strict", content)
        self.assertNotIn("2>/dev/null || true", content)
        self.assertIn("backup_cross_cloud_push_success", content)
        self.assertIn("backup_offsite_push_success", content)
        self.assertIn("rrsync", content)
        self.assertNotIn("--protect-args", content)
        self.assertNotIn("--delete", content)

    def test_shell_scripts_syntax_when_bash_available(self) -> None:
        bash = shutil.which("bash")
        if bash and "system32" in bash.lower():
            git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
            bash = str(git_bash) if git_bash.exists() else None
        if not bash:
            self.skipTest("POSIX bash not available on this host")
        for rel in ("scripts/backup.sh", "scripts/setup-receiver.sh", "scripts/restore-drill.sh"):
            path = REPO_ROOT / rel
            self.assertTrue(path.exists(), msg=f"missing {rel}")
            proc = subprocess.run(
                [bash, "-n", str(path)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(proc.returncode, 0, msg=f"{rel}: {proc.stderr}")

    def test_prometheus_alert_rules_cover_required_metrics(self) -> None:
        alerts = (REPO_ROOT / "config" / "prometheus-alerts.yml").read_text(encoding="utf-8")
        for metric in (
            "backup_exit_code",
            "backup_last_success_timestamp_seconds",
            "backup_offsite_push_success",
            "backup_cross_cloud_push_success",
            "backup_cross_cloud_last_success_timestamp_seconds",
        ):
            self.assertIn(metric, alerts)

    def test_no_unmasked_private_keys_or_real_secrets(self) -> None:
        forbidden = [
            re.compile(r"BEGIN [A-Z ]*PRIVATE KEY"),
            re.compile(r"ghp_[A-Za-z0-9]{20,}"),
            re.compile(r"gho_[A-Za-z0-9]{20,}"),
            re.compile(r"AKIA[0-9A-Z]{16}"),
        ]
        extra = os.environ.get("SECRET_AUDIT_BLOCKLIST", "")
        for token in (t.strip() for t in extra.split(",") if t.strip()):
            forbidden.append(re.compile(re.escape(token)))
        for path in REPO_ROOT.rglob("*"):
            if not path.is_file() or ".git" in path.parts or "__pycache__" in path.parts:
                continue
            if path.name == "test_backup_metrics.py":
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for pat in forbidden:
                self.assertIsNone(pat.search(text), msg=f"Forbidden pattern {pat.pattern} in {path}")


if __name__ == "__main__":
    unittest.main()
