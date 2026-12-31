#!/usr/bin/env python3
"""Isolated 3-2-1 backup restore-drill verifier (Python 3 stdlib only).

Verifies an encrypted backup archive strictly inside a temporary directory
(never touching production paths):
  1. Optional read-only rsync pull (rrsync -ro) from off-site backup node
  2. Optional cold-backup copy & latest-N retention on offline media
  3. Outer SHA256 checksum validation
  4. GPG asymmetric decryption (only on isolated drill host with private key)
  5. Safe tar extraction (blocks path traversal / absolute paths / symlinks)
  6. Inner manifest.json size + SHA256 verification
  7. SQLite PRAGMA integrity_check + table/row count summary
  8. PostgreSQL dump verification (pg_restore --list, plus optional live import
     into a disposable isolated PostgreSQL container/DSN)
  9. Guaranteed temporary plaintext cleanup in `finally`
 10. Structured JSON + Markdown report with measured RTO / RPO
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

RUN_ID_RE = re.compile(r"(\d{8}T\d{6}Z)")
ARCHIVE_RE = re.compile(r"^([A-Za-z0-9._-]+-(\d{8}T\d{6}Z)\.tar\.gpg)$")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_run_id(text: str) -> str | None:
    m = RUN_ID_RE.search(text)
    return m.group(1) if m else None


def compute_rpo_seconds(run_id: str, now_epoch: float | None = None) -> int:
    dt = datetime.strptime(run_id, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc)
    now = time.time() if now_epoch is None else now_epoch
    return max(0, int(round(now - dt.timestamp())))


def verify_outer_sha256(archive_path: Path, sha_path: Path) -> str:
    if not archive_path.is_file():
        raise FileNotFoundError(f"Archive not found: {archive_path}")
    if not sha_path.is_file():
        raise FileNotFoundError(f"SHA256 file not found: {sha_path}")

    line = sha_path.read_text(encoding="utf-8").strip().splitlines()[0]
    parts = line.split()
    if not parts or not re.fullmatch(r"[0-9a-fA-F]{64}", parts[0]):
        raise ValueError(f"Invalid SHA256 file format: {sha_path}")
    expected = parts[0].lower()
    actual = sha256_file(archive_path)
    if actual != expected:
        raise ValueError(
            f"Outer SHA256 mismatch for {archive_path.name}: expected {expected}, got {actual}"
        )
    return actual


def _ensure_safe_relpath(rel_name: str, base_dir: Path) -> Path:
    norm = rel_name.replace("\\", "/")
    if norm.startswith("/") or ".." in Path(norm).parts or ":" in norm.split("/")[0]:
        raise ValueError(f"Unsafe path rejected: {rel_name!r}")
    base_resolved = base_dir.resolve()
    target = (base_resolved / norm).resolve()
    if target != base_resolved and base_resolved not in target.parents:
        raise ValueError(f"Path escapes destination directory: {rel_name!r}")
    return target


def safe_extract_tar(tar_path: Path, dest_dir: Path) -> list[str]:
    extracted: list[str] = []
    with tarfile.open(tar_path, "r:*") as tf:
        for member in tf.getmembers():
            name = member.name
            if name in (".", "./"):
                continue
            target = _ensure_safe_relpath(name, dest_dir)
            if member.issym() or member.islnk() or member.isdev():
                raise ValueError(f"Unsupported tar entry type rejected: {name!r}")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(member)
                if src is None:
                    raise RuntimeError(f"Failed reading tar member: {name!r}")
                with src, target.open("wb") as out:
                    shutil.copyfileobj(src, out)
                extracted.append(name.lstrip("./"))
    return extracted


def verify_manifest(extracted_dir: Path) -> dict[str, Any]:
    manifest_path = extracted_dir / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError("manifest.json missing from decrypted archive")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    files = manifest.get("files")
    if not isinstance(files, dict) or not files:
        raise ValueError("manifest.json contains no file entries")

    verified: list[str] = []
    for rel_name, meta in files.items():
        target = _ensure_safe_relpath(rel_name, extracted_dir)
        if not target.is_file():
            raise ValueError(f"Manifest entry missing on disk: {rel_name}")
        expected_bytes = int(meta["bytes"])
        actual_bytes = target.stat().st_size
        if actual_bytes != expected_bytes:
            raise ValueError(
                f"Size mismatch for {rel_name}: expected {expected_bytes}, got {actual_bytes}"
            )
        expected_sha = str(meta["sha256"]).lower()
        actual_sha = sha256_file(target)
        if actual_sha != expected_sha:
            raise ValueError(
                f"SHA256 mismatch for {rel_name}: expected {expected_sha}, got {actual_sha}"
            )
        verified.append(rel_name)

    return {
        "version": manifest.get("version", "unknown"),
        "run_id": manifest.get("run_id"),
        "host": manifest.get("host"),
        "verified_count": len(verified),
        "verified_files": sorted(verified),
    }


def verify_sqlite(db_path: Path) -> dict[str, Any]:
    if not db_path.is_file():
        raise FileNotFoundError(f"SQLite file not found: {db_path}")
    uri = f"file:{db_path.as_posix()}?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=30)
        try:
            row = conn.execute("PRAGMA integrity_check;").fetchone()
            status = row[0] if row else "empty"
            if status != "ok":
                raise RuntimeError(f"SQLite integrity_check failed for {db_path.name}: {status}")
            tables = [
                r[0]
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
                ).fetchall()
            ]
            table_rows: dict[str, int] = {}
            for tbl in tables:
                safe_tbl = tbl.replace('"', '""')
                cnt = conn.execute(f'SELECT COUNT(*) FROM "{safe_tbl}"').fetchone()[0]
                table_rows[tbl] = int(cnt)
        finally:
            conn.close()
    except sqlite3.DatabaseError as exc:
        raise RuntimeError(f"SQLite verification failed for {db_path.name}: {exc}") from exc

    return {
        "file": db_path.name,
        "bytes": db_path.stat().st_size,
        "integrity": "ok",
        "tables": len(table_rows),
        "table_rows": table_rows,
    }


def verify_postgres_dump(dump_path: Path, pg_dsn: str | None = None) -> dict[str, Any]:
    pg_restore = shutil.which("pg_restore")
    if not pg_restore:
        return {
            "file": dump_path.name,
            "bytes": dump_path.stat().st_size,
            "toc_entries": None,
            "live_restore": "skipped (pg_restore not installed)",
        }

    toc = subprocess.run(
        [pg_restore, "--list", str(dump_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if toc.returncode != 0:
        raise RuntimeError(f"pg_restore --list failed: {toc.stderr.strip()}")
    toc_lines = [ln for ln in toc.stdout.splitlines() if ln.strip() and not ln.startswith(";")]

    result: dict[str, Any] = {
        "file": dump_path.name,
        "bytes": dump_path.stat().st_size,
        "toc_entries": len(toc_lines),
        "live_restore": "skipped",
    }

    if pg_dsn:
        restore = subprocess.run(
            [
                pg_restore,
                "--no-owner",
                "--no-acl",
                "--exit-on-error",
                "-d",
                pg_dsn,
                str(dump_path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if restore.returncode != 0:
            raise RuntimeError(f"pg_restore live import failed: {restore.stderr.strip()}")

        psql = shutil.which("psql")
        if psql:
            q_tables = subprocess.run(
                [
                    psql,
                    pg_dsn,
                    "-t",
                    "-A",
                    "-c",
                    "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='public';",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            table_count = int(q_tables.stdout.strip()) if q_tables.returncode == 0 else None
            q_rows = subprocess.run(
                [
                    psql,
                    pg_dsn,
                    "-t",
                    "-A",
                    "-c",
                    (
                        "SELECT table_name || '=' || "
                        "(xpath('/row/cnt/text()', query_to_xml(format('SELECT count(*) AS cnt FROM %I.%I', table_schema, table_name), false, true, '')))[1]::text "
                        "FROM information_schema.tables "
                        "WHERE table_schema='public' AND table_type='BASE TABLE' "
                        "ORDER BY table_name;"
                    ),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            non_empty = 0
            if q_rows.returncode == 0:
                for ln in q_rows.stdout.splitlines():
                    if "=" in ln:
                        _, val = ln.rsplit("=", 1)
                        if val.isdigit() and int(val) > 0:
                            non_empty += 1
            result["live_restore"] = "ok"
            result["restored_public_tables"] = table_count
            result["non_empty_tables"] = non_empty
        else:
            result["live_restore"] = "ok (psql unavailable for row count)"

    return result


def retain_cold_copies(cold_dir: Path, keep_latest: int = 3) -> list[str]:
    if keep_latest < 1:
        raise ValueError("keep_latest must be >= 1")
    cold_dir.mkdir(parents=True, exist_ok=True)
    grouped: dict[str, list[Path]] = {}
    for p in cold_dir.iterdir():
        if not p.is_file():
            continue
        name = p.name[:-7] if p.name.endswith(".sha256") else p.name
        m = ARCHIVE_RE.match(name)
        if m:
            grouped.setdefault(m.group(2), []).append(p)

    stamps_desc = sorted(grouped.keys(), reverse=True)
    removed: list[str] = []
    for stamp in stamps_desc[keep_latest:]:
        for f in grouped[stamp]:
            f.unlink()
            removed.append(f.name)
    return sorted(removed)


def decrypt_gpg_archive(
    archive_path: Path,
    out_tar: Path,
    gpg_private_key: Path,
    passphrase_file: Path | None = None,
) -> None:
    gpg = shutil.which("gpg")
    if not gpg:
        raise RuntimeError("gpg binary not found")
    with tempfile.TemporaryDirectory(prefix="drill-gpg-") as gpg_home_str:
        gpg_home = Path(gpg_home_str)
        os.chmod(gpg_home, 0o700)
        imp = subprocess.run(
            [gpg, "--homedir", str(gpg_home), "--batch", "--yes", "--import", str(gpg_private_key)],
            capture_output=True,
            text=True,
            check=False,
        )
        if imp.returncode != 0:
            raise RuntimeError(f"GPG key import failed: {imp.stderr.strip()}")

        cmd = [gpg, "--homedir", str(gpg_home), "--batch", "--yes", "--pinentry-mode", "loopback"]
        if passphrase_file and passphrase_file.is_file():
            cmd.extend(["--passphrase-file", str(passphrase_file)])
        cmd.extend(["--decrypt", "-o", str(out_tar), str(archive_path)])
        dec = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if dec.returncode != 0:
            raise RuntimeError(f"GPG decrypt failed: {dec.stderr.strip()}")


def pull_latest_ro(
    remote_user: str,
    remote_host: str,
    remote_port: int,
    ssh_key: Path,
    known_hosts: Path,
    dest_dir: Path,
) -> tuple[Path, Path]:
    rsync = shutil.which("rsync")
    if not rsync:
        raise RuntimeError("rsync binary not found")
    dest_dir.mkdir(parents=True, exist_ok=True)
    ssh_cmd = (
        f"ssh -p {remote_port} -i {ssh_key} "
        f"-o UserKnownHostsFile={known_hosts} -o StrictHostKeyChecking=yes "
        f"-o BatchMode=yes -o ConnectTimeout=20"
    )
    list_proc = subprocess.run(
        [rsync, "--list-only", "-e", ssh_cmd, f"{remote_user}@{remote_host}:/"],
        capture_output=True,
        text=True,
        check=False,
    )
    if list_proc.returncode != 0:
        raise RuntimeError(f"Remote listing failed: {list_proc.stderr.strip()}")

    candidates: list[tuple[str, str]] = []
    for line in list_proc.stdout.splitlines():
        tokens = line.split()
        if not tokens:
            continue
        name = tokens[-1]
        m = ARCHIVE_RE.match(name)
        if m:
            candidates.append((m.group(2), m.group(1)))
    if not candidates:
        raise RuntimeError("No encrypted backup archives found on remote")

    _, latest_name = sorted(candidates, key=lambda x: x[0])[-1]
    sha_name = f"{latest_name}.sha256"

    for fname in (latest_name, sha_name):
        pull_proc = subprocess.run(
            [
                rsync,
                "-rtpv",
                "--timeout=60",
                "-e",
                ssh_cmd,
                f"{remote_user}@{remote_host}:/{fname}",
                str(dest_dir / fname),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if pull_proc.returncode != 0:
            raise RuntimeError(f"Pull failed for {fname}: {pull_proc.stderr.strip()}")

    return dest_dir / latest_name, dest_dir / sha_name


def render_summary_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# 3-2-1 备份自动恢复演练报告",
        "",
        f"- **演练结果**：`{report['status'].upper()}`",
        f"- **演练模式**：`{report['mode']}`",
        f"- **备份 Run ID**：`{report.get('run_id') or 'unknown'}`",
        f"- **归档体积**：`{report.get('archive_bytes', 0):,}` 字节（约 `{report.get('archive_bytes', 0) / (1024 * 1024):.1f} MiB`）",
        f"- **外层 SHA256**：`{report.get('outer_sha256_ok')}`",
        f"- **清单校验文件数**：`{report.get('manifest', {}).get('verified_count', 0)}`",
        f"- **实测 RTO（恢复校验总耗时）**：**`{report['rto_seconds']:.2f}` 秒**",
        f"- **实测 RPO（距该备份快照时间）**：**`{report['rpo_seconds']}` 秒（约 `{report['rpo_seconds'] / 3600:.2f}` 小时）**",
        f"- **临时明文清理确认**：`{report['plaintext_cleaned']}`",
        "",
        "## 数据库恢复校验明细",
        "",
    ]
    if report.get("postgres_checks"):
        for pg in report["postgres_checks"]:
            extra = ""
            if pg.get("restored_public_tables") is not None:
                extra = f", tables={pg['restored_public_tables']}, non_empty={pg.get('non_empty_tables')}"
            lines.append(
                f"- **PostgreSQL** `{pg['file']}`：toc_entries=`{pg['toc_entries']}`, live_restore=`{pg['live_restore']}`{extra}"
            )
    for sq in report.get("sqlite_checks", []):
        lines.append(
            f"- **SQLite** `{sq['file']}`：integrity=`{sq['integrity']}`, tables=`{sq['tables']}`, bytes=`{sq['bytes']}`"
        )
    if report.get("cold_removed"):
        lines.extend(["", f"- **离线冷备轮转清理**：移除 {len(report['cold_removed'])} 个过期文件"])
    if report.get("error"):
        lines.extend(["", f"## 失败原因", "", f"```text\n{report['error']}\n```"])
    lines.append("")
    return "\n".join(lines)


def _build_mock_archive(work_dir: Path) -> tuple[Path, Path]:
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    payload_dir = work_dir / "mock_payload"
    payload_dir.mkdir(parents=True, exist_ok=True)

    db_path = payload_dir / "sample-app.db"
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("CREATE TABLE checks (id INTEGER PRIMARY KEY, label TEXT NOT NULL)")
        conn.executemany("INSERT INTO checks (label) VALUES (?)", [("alpha",), ("beta",), ("gamma",)])
        conn.commit()
    finally:
        conn.close()

    (payload_dir / "service-state.json").write_text(json.dumps({"ok": True}), encoding="utf-8")

    files: dict[str, dict[str, Any]] = {}
    for f in sorted(payload_dir.iterdir()):
        if f.is_file():
            files[f.name] = {"bytes": f.stat().st_size, "sha256": sha256_file(f)}
    manifest = {"version": "2.1", "run_id": run_id, "host": "mock-node", "files": files}
    (payload_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    archive_path = work_dir / f"mock-node-{run_id}.tar"
    with tarfile.open(archive_path, "w") as tf:
        for f in sorted(payload_dir.iterdir()):
            tf.add(f, arcname=f.name)
    sha_path = work_dir / f"{archive_path.name}.sha256"
    sha_path.write_text(f"{sha256_file(archive_path)}  {archive_path.name}\n", encoding="utf-8")
    shutil.rmtree(payload_dir, ignore_errors=True)
    return archive_path, sha_path


def run_drill(args: argparse.Namespace) -> dict[str, Any]:
    work_base = Path(args.work_base)
    work_base.mkdir(parents=True, exist_ok=True)
    drill_dir = Path(tempfile.mkdtemp(prefix="restore-drill-", dir=str(work_base)))
    os.chmod(drill_dir, 0o700)

    start_wall = time.monotonic()
    report: dict[str, Any] = {
        "status": "failed",
        "mode": "mock" if args.mock else ("pull-ro" if args.pull_ro else "local-archive"),
        "started_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "outer_sha256_ok": False,
        "manifest": {},
        "sqlite_checks": [],
        "postgres_checks": [],
        "plaintext_cleaned": False,
        "rto_seconds": 0.0,
        "rpo_seconds": 0,
    }

    try:
        if args.mock:
            archive_path, sha_path = _build_mock_archive(drill_dir)
            raw_tar = archive_path
            report["archive_bytes"] = archive_path.stat().st_size
            report["outer_sha256"] = verify_outer_sha256(archive_path, sha_path)
            report["outer_sha256_ok"] = True
        else:
            if args.pull_ro:
                cold_dir = Path(args.cold_dir) if args.cold_dir else drill_dir / "fetched"
                archive_path, sha_path = pull_latest_ro(
                    remote_user=args.remote_user,
                    remote_host=args.remote_host,
                    remote_port=args.remote_port,
                    ssh_key=Path(args.ro_ssh_key),
                    known_hosts=Path(args.known_hosts),
                    dest_dir=cold_dir,
                )
                if args.cold_dir and args.cold_retain:
                    report["cold_removed"] = retain_cold_copies(cold_dir, keep_latest=args.cold_retain)
            else:
                archive_path = Path(args.archive)
                sha_path = Path(args.sha256) if args.sha256 else Path(f"{archive_path}.sha256")

            report["archive_name"] = archive_path.name
            report["archive_bytes"] = archive_path.stat().st_size
            report["outer_sha256"] = verify_outer_sha256(archive_path, sha_path)
            report["outer_sha256_ok"] = True

            raw_tar = drill_dir / "decrypted.tar"
            decrypt_gpg_archive(
                archive_path=archive_path,
                out_tar=raw_tar,
                gpg_private_key=Path(args.gpg_private_key),
                passphrase_file=Path(args.gpg_passphrase_file) if args.gpg_passphrase_file else None,
            )

        extract_dir = drill_dir / "extracted"
        extract_dir.mkdir(parents=True, exist_ok=True)
        safe_extract_tar(raw_tar, extract_dir)

        manifest_info = verify_manifest(extract_dir)
        report["manifest"] = manifest_info
        run_id = manifest_info.get("run_id") or parse_run_id(archive_path.name)
        report["run_id"] = run_id
        if run_id:
            report["rpo_seconds"] = compute_rpo_seconds(run_id)

        for db_file in sorted(extract_dir.glob("*.db")):
            report["sqlite_checks"].append(verify_sqlite(db_file))

        for dump_file in sorted(extract_dir.glob("*.dump")):
            report["postgres_checks"].append(
                verify_postgres_dump(dump_file, pg_dsn=args.pg_dsn or None)
            )

        report["status"] = "passed"
    except Exception as exc:
        report["status"] = "failed"
        report["error"] = str(exc)
    finally:
        report["rto_seconds"] = round(time.monotonic() - start_wall, 2)
        shutil.rmtree(drill_dir, ignore_errors=True)
        report["plaintext_cleaned"] = not drill_dir.exists()

    return report


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Isolated 3-2-1 backup restore-drill verifier")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--mock", action="store_true", help="Run synthetic CI drill with no secrets")
    src.add_argument("--archive", help="Path to local encrypted .tar.gpg archive")
    src.add_argument("--pull-ro", action="store_true", help="Pull latest archive via rrsync -ro")

    p.add_argument("--sha256", help="Path to outer .sha256 file (default: <archive>.sha256)")
    p.add_argument("--remote-user", default="backup-rx")
    p.add_argument("--remote-host", default="")
    p.add_argument("--remote-port", type=int, default=22)
    p.add_argument("--ro-ssh-key", default="")
    p.add_argument("--known-hosts", default="")
    p.add_argument("--cold-dir", default="", help="Keep pulled encrypted copies here (offline media)")
    p.add_argument("--cold-retain", type=int, default=3)

    p.add_argument("--gpg-private-key", default="", help="Path to offline GPG private key")
    p.add_argument("--gpg-passphrase-file", default="", help="Optional GPG passphrase file")
    p.add_argument("--pg-dsn", default="", help="Optional disposable PostgreSQL DSN for live import")
    p.add_argument("--work-base", default=str(Path(tempfile.gettempdir()) / "backup-drill"))
    p.add_argument("--report-json", default="")
    p.add_argument("--report-md", default="")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    report = run_drill(args)
    summary_md = render_summary_markdown(report)

    if args.report_json:
        out_json = Path(args.report_json)
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    if args.report_md:
        out_md = Path(args.report_md)
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text(summary_md, encoding="utf-8")

    print(summary_md)
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
