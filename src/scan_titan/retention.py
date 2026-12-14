"""Retention: remove raw tool outputs from previous days, keep everything the Daily needs.

Kept (the Daily history and the state are built from these):
  * <target>_<date>.json / .txt   per-target reports (history, coverage embedded)
  * scan_titan_state.json, scan_titan_runtime.json, finding_triage.json
  * recon_intelligence_*.json, Recon_Matrix.xlsx, Daily, exports, Formal_Audit_Report_Latest.html
  * screenshots referenced by any finding in the state (evidence/browser/console artifacts)

Removed when older than the cutoff (start of today by default):
  * external reports/ raw outputs (Nmap XML, Nuclei JSONL, ZAP alerts, httpx, katana, process logs)
  * ffuf_out_*, whatweb_out_*, nuclei_targets_*, coverage_* (coverage is embedded in the report JSON)
  * ZAP daemon sessions (zap_runtime/session), dated formal reports beyond the newest N
  * screenshots no finding references any more
The append-only tool logs are trimmed to the last `log_keep_days` days.
"""
from __future__ import annotations

import datetime as dt
import json
import re
from pathlib import Path
from typing import Any, Iterable

ROOT_EPHEMERAL = re.compile(r"^(ffuf_out_|whatweb_out_|nuclei_targets_|coverage_).+\.(json|txt)$", re.I)
FORMAL_DATED = re.compile(r"^Formal_Audit_Report_(?!Latest)\S+\.html$", re.I)
EVIDENCE_DIRS = ("evidence_screenshots", "browser_evidence")
ARTIFACT_KEYS = ("evidence_artifact", "console_artifact", "browser_artifact")


def _older(path: Path, cutoff: float) -> bool:
    try:
        return path.stat().st_mtime < cutoff
    except OSError:
        return False


def _inside(path: Path, root: Path) -> bool:
    try:
        return path.resolve().is_relative_to(root.resolve()) and not path.is_symlink()
    except OSError:
        return False


def referenced_artifacts(state_path: Path) -> set[str]:
    """File names of screenshots any finding (active or historical) still points to."""
    try:
        findings = json.loads(state_path.read_text(encoding="utf-8", errors="ignore")).get("findings", {})
    except (OSError, ValueError, AttributeError):
        return set()
    names = set()
    for record in findings.values() if isinstance(findings, dict) else []:
        for key in ARTIFACT_KEYS:
            value = str((record or {}).get(key) or "")
            if value:
                names.add(Path(value.replace("\\", "/")).name.lower())
    return names


def plan_cleanup(reports_dir: Path, external_dir: Path, state_path: Path, *, keep_days: int = 0,
                 keep_formal_reports: int = 7, now: dt.datetime | None = None) -> list[Path]:
    now = now or dt.datetime.now()
    start_of_today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    cutoff = (start_of_today - dt.timedelta(days=max(0, keep_days))).timestamp()
    plan: list[Path] = []
    if reports_dir.is_dir():
        for path in reports_dir.iterdir():
            if path.is_file() and ROOT_EPHEMERAL.match(path.name) and _older(path, cutoff):
                plan.append(path)
        formal = sorted((p for p in reports_dir.iterdir() if p.is_file() and FORMAL_DATED.match(p.name)),
                        key=lambda p: p.stat().st_mtime, reverse=True)
        plan.extend(p for p in formal[max(0, keep_formal_reports):] if _older(p, cutoff))
        referenced = referenced_artifacts(state_path)
        for folder in EVIDENCE_DIRS:
            base = reports_dir / folder
            if base.is_dir():
                plan.extend(p for p in base.rglob("*")
                            if p.is_file() and p.name.lower() not in referenced and _older(p, cutoff))
    if external_dir.is_dir():
        zap_home = external_dir / "zap_runtime"
        for path in external_dir.rglob("*"):
            if not path.is_file() or not _older(path, cutoff):
                continue
            if zap_home in path.parents and (zap_home / "session") not in path.parents:
                continue  # ZAP add-ons and drivers are reused; only old sessions are disposable
            plan.append(path)
    roots = [reports_dir, external_dir]
    return sorted({p for p in plan if any(_inside(p, root) for root in roots if root.exists())})


def trim_jsonl(path: Path, keep_days: int, now: dt.datetime | None = None) -> int:
    """Keep observability entries of the last `keep_days` days; returns removed lines."""
    if not path.is_file():
        return 0
    limit = ((now or dt.datetime.now()) - dt.timedelta(days=keep_days)).strftime("%Y-%m-%d")
    lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    kept = []
    for line in lines:
        try:
            stamp = str(json.loads(line).get("timestamp", ""))[:10]
        except (ValueError, AttributeError):
            stamp = ""
        if not stamp or stamp >= limit:
            kept.append(line)
    if len(kept) != len(lines):
        path.write_text("\n".join(kept) + ("\n" if kept else ""), encoding="utf-8")
    return len(lines) - len(kept)


def trim_log(path: Path, keep_days: int, now: dt.datetime | None = None) -> int:
    """Drop lines whose leading date is older than `keep_days`; undated lines follow their block."""
    if not path.is_file():
        return 0
    limit = ((now or dt.datetime.now()) - dt.timedelta(days=keep_days)).strftime("%Y-%m-%d")
    lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    kept, keep_block = [], True
    for line in lines:
        match = re.match(r"^\[?(\d{4}-\d{2}-\d{2})", line)
        if match:
            keep_block = match.group(1) >= limit
        if keep_block:
            kept.append(line)
    if len(kept) != len(lines):
        path.write_text("\n".join(kept) + ("\n" if kept else ""), encoding="utf-8")
    return len(lines) - len(kept)


def _remove(paths: Iterable[Path]) -> tuple[int, int, int]:
    removed = size = failed = 0
    for path in paths:
        try:
            length = path.stat().st_size
            path.unlink()
            removed, size = removed + 1, size + length
        except OSError:
            failed += 1  # locked (e.g. a running ZAP) or already gone: retried next run
    return removed, size, failed


def _prune_empty_dirs(root: Path) -> None:
    if not root.is_dir():
        return
    for folder in sorted((p for p in root.rglob("*") if p.is_dir()), key=lambda p: len(p.parts), reverse=True):
        try:
            folder.rmdir()  # only succeeds when empty
        except OSError:
            pass


def run_cleanup(reports_dir: Path, external_dir: Path, state_path: Path, config: dict[str, Any] | None = None,
                *, dry_run: bool = False) -> dict[str, Any]:
    config = config or {}
    keep_days = int(config.get("keep_days", 0) or 0)
    project_root = reports_dir.resolve().parent
    external_skipped = ""
    if not _inside(external_dir, project_root):
        # A local config may point raw outputs to another audit's folder; never clean what
        # this project does not own.
        external_skipped = str(external_dir)
        external_dir = reports_dir / "external reports"
    plan = plan_cleanup(reports_dir, external_dir, state_path, keep_days=keep_days,
                        keep_formal_reports=int(config.get("keep_formal_reports", 7) or 7))
    planned_bytes = sum(p.stat().st_size for p in plan if p.exists())
    if dry_run:
        return {"dry_run": True, "files": len(plan), "bytes": planned_bytes, "paths": [str(p) for p in plan],
                "external_skipped": external_skipped}
    removed, size, failed = _remove(plan)
    log_days = int(config.get("log_keep_days", 30) or 30)
    trimmed = trim_jsonl(reports_dir / "external_tools_observability.jsonl", log_days)
    trimmed += trim_log(reports_dir / "external_tools.log", log_days)
    _prune_empty_dirs(external_dir)
    return {"dry_run": False, "files": removed, "bytes": size, "failed": failed, "log_lines_trimmed": trimmed,
            "external_skipped": external_skipped}
