"""TDD test suite for restore_drill.py."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import restore_drill  # noqa: E402


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _create_sample_sqlite(path: Path, rows: int = 5) -> None:
    conn = sqlite3.connect(str(path))
    try:
        conn.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, name TEXT NOT NULL)")
        conn.executemany(
            "INSERT INTO events (name) VALUES (?)",
            [(f"event-{i}",) for i in range(rows)],
        )
        conn.commit()
    finally:
        conn.close()


class TestRestoreDrill(unittest.TestCase):
    def test_verify_outer_sha256_pass_and_tamper_fail(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            archive = d / "primary-node-20261231T120000Z.tar.gpg"
            archive.write_bytes(b"encrypted-payload-bytes")
            digest = _sha256_file(archive)
            sha_file = d / f"{archive.name}.sha256"
            sha_file.write_text(f"{digest}  {archive.name}\n", encoding="utf-8")

            self.assertEqual(restore_drill.verify_outer_sha256(archive, sha_file), digest)

            archive.write_bytes(b"tampered-payload-bytes")
            with self.assertRaises(ValueError):
                restore_drill.verify_outer_sha256(archive, sha_file)

    def test_verify_manifest_checks_hashes_and_rejects_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            payload = d / "sample.bin"
            payload.write_bytes(b"hello-321")
            manifest = {
                "version": "2.1",
                "run_id": "20261231T120000Z",
                "host": "primary-node",
                "files": {
                    "sample.bin": {
                        "bytes": payload.stat().st_size,
                        "sha256": _sha256_file(payload),
                    }
                },
            }
            (d / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

            result = restore_drill.verify_manifest(d)
            self.assertEqual(result["verified_count"], 1)
            self.assertEqual(result["run_id"], "20261231T120000Z")

            # Tamper payload byte
            payload.write_bytes(b"hello-999")
            with self.assertRaises(ValueError):
                restore_drill.verify_manifest(d)

            # Path traversal attempt in manifest
            bad_manifest = {
                "version": "2.1",
                "run_id": "20261231T120000Z",
                "host": "primary-node",
                "files": {"../escape.txt": {"bytes": 1, "sha256": "0" * 64}},
            }
            (d / "manifest.json").write_text(json.dumps(bad_manifest), encoding="utf-8")
            with self.assertRaises(ValueError):
                restore_drill.verify_manifest(d)

    def test_verify_sqlite_ok_and_corrupt(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            db = d / "ok.db"
            _create_sample_sqlite(db, rows=7)
            info = restore_drill.verify_sqlite(db)
            self.assertEqual(info["integrity"], "ok")
            self.assertEqual(info["tables"], 1)
            self.assertEqual(info["table_rows"]["events"], 7)

            corrupt = d / "corrupt.db"
            corrupt.write_bytes(b"SQLite format 3\x00" + b"\xff" * 4096)
            with self.assertRaises(RuntimeError):
                restore_drill.verify_sqlite(corrupt)

    def test_safe_extract_tar_rejects_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            evil_tar = d / "evil.tar"
            raw = d / "x.txt"
            raw.write_text("bad", encoding="utf-8")
            with tarfile.open(evil_tar, "w") as tf:
                tf.add(raw, arcname="../outside.txt")
            dest = d / "out"
            dest.mkdir()
            with self.assertRaises(ValueError):
                restore_drill.safe_extract_tar(evil_tar, dest)

    def test_compute_rpo_seconds(self) -> None:
        now = datetime(2026, 12, 31, 14, 0, 0, tzinfo=timezone.utc).timestamp()
        rpo = restore_drill.compute_rpo_seconds("20261231T120000Z", now_epoch=now)
        self.assertEqual(rpo, 7200)

    def test_retain_cold_copies_keeps_latest_n(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            stamps = [
                "20261227T000000Z",
                "20261228T000000Z",
                "20261229T000000Z",
                "20261230T000000Z",
                "20261231T000000Z",
            ]
            for s in stamps:
                (d / f"primary-node-{s}.tar.gpg").write_bytes(b"x")
                (d / f"primary-node-{s}.tar.gpg.sha256").write_text("y\n", encoding="utf-8")

            removed = restore_drill.retain_cold_copies(d, keep_latest=3)
            self.assertEqual(len(removed), 4)
            remaining = sorted(p.name for p in d.glob("*.tar.gpg"))
            self.assertEqual(
                remaining,
                [
                    "primary-node-20261229T000000Z.tar.gpg",
                    "primary-node-20261230T000000Z.tar.gpg",
                    "primary-node-20261231T000000Z.tar.gpg",
                ],
            )

    def test_mock_end_to_end_drill_and_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            report_json = d / "report.json"
            report_md = d / "report.md"
            work_base = d / "work"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "scripts" / "restore_drill.py"),
                    "--mock",
                    "--work-base",
                    str(work_base),
                    "--report-json",
                    str(report_json),
                    "--report-md",
                    str(report_md),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
            report = json.loads(report_json.read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "passed")
            self.assertTrue(report["plaintext_cleaned"])
            self.assertIsInstance(report["rto_seconds"], float)
            self.assertGreaterEqual(report["rpo_seconds"], 0)
            self.assertEqual(report["sqlite_checks"][0]["integrity"], "ok")
            # Ensure no decrypted temp directories remain
            leftovers = list(work_base.glob("*")) if work_base.exists() else []
            self.assertEqual(leftovers, [])
            md = report_md.read_text(encoding="utf-8")
            self.assertIn("RTO", md)
            self.assertIn("RPO", md)


if __name__ == "__main__":
    unittest.main()
