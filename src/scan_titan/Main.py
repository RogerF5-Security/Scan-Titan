# -*- coding: utf-8 -*-
"""
Scan Titan - Orquestador asincrono empresarial

Escaner zero-touch de vulnerabilidades para auditorias autorizadas.
Ejecutar con:

    python main.py

El escaner lee automaticamente targets/targets.txt, carga wordlists, ejecuta recon,
dispara modulos asincronos de vulnerabilidades, orquesta Nmap/Nuclei cuando existen,
actualiza reports/Recon_Matrix.xlsx, escribe reportes TXT TITAN y deduplica hallazgos con
Primera Deteccion / Ultima Deteccion en reports/scan_titan_state.json.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import dataclasses
from types import SimpleNamespace
import html
import ipaddress
import json
import os
import re
import secrets
import signal
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
import uuid
import warnings
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import aiohttp

from modules import DEFAULT_MODULES
from modules.common import (
    AsyncHttpClient,
    Finding,
    ScanContext,
    ScanLimits,
    powershell_quote,
    ScanPolicy,
    SEVERITY_ORDER,
    Target,
    build_manual_command,
    NMAP_PSEUDO_SOURCES,
    finding_guidance,
    verification_catalog,
    canonical_vulnerability_family,
    canonical_vulnerability_id,
    category_label_es,
    correlate_findings,
    clean_text,
    confidence_label_es,
    evidence_strength_label_es,
    false_positive_risk_label_es,
    field_label_es,
    finding_quality_exclusion,
    is_authentication_url,
    is_soft_auth_redirect,
    normalize_severity,
    severity_label_es,
    soft_auth_redirect_reason,
    translate_visible_text,
    vulnerability_occurrence_key,
)
from evidence_manager import EvidenceManager
from version_intelligence import VersionAuditor, VersionCatalog
from scope_guard import ScopeGuard
from download_guard import DownloadGuard, static_asset_regex
from external_recon import (
    ExternalCommandQueue,
    httpx_command,
    is_projectdiscovery_httpx_help,
    katana_command,
    parse_katana,
    parse_projectdiscovery_httpx,
    system_dns_servers,
    working_resolvers,
)
from knowledge_manager import KnowledgeBase
from owasp_2025 import normalize_owasp_2025
from recon_manager import ReconMatrixManager
from resource_monitor import ProcessTreeSampler
from session_manager import SessionManager
from finding_triage import is_discarded, load_decisions
from modules.injection_validation import InjectionValidator
from modules.adaptive_guard import AdaptiveResponseGuard
from modules.soft_not_found import SoftNotFoundOracle
from ssh_audit import NmapSSHAuditor
from network_audit import NmapNetworkAuditor
from service_exposure import (
    EXTRA_SAFE_SCRIPTS,
    UDP_PORTS,
    UDP_SCRIPTS,
    classify_script,
    classify_script_all,
    classify_service,
    finding_kwargs,
)

try:
    from technical_detail_exporter import TechnicalDetailExporter, TechnicalDetailOptions
except Exception:

    class TechnicalDetailOptions:  # type: ignore[no-redef]
        """Public build fallback: private workbook exports are disabled."""

        enabled = False

        def __init__(self) -> None:
            self.enabled = False
            self.output_dir = Path("reports") / "technical_details"
            self.audit_id = ""

        @classmethod
        def from_config(
            cls,
            _config: dict[str, Any],
            _base_dir: Path,
            reports_dir: Path,
        ) -> "TechnicalDetailOptions":
            instance = cls()
            instance.output_dir = reports_dir / "technical_details"
            return instance

    class TechnicalDetailExporter:  # type: ignore[no-redef]
        """No-op exporter used by the public community template."""

        def __init__(self, _options: TechnicalDetailOptions) -> None:
            pass

        def export_results(self, _results: list[dict[str, Any]]) -> Path | None:
            return None

try:
    import yaml

    YAML_AVAILABLE = True
except ImportError:
    yaml = None  # type: ignore[assignment]
    YAML_AVAILABLE = False

try:
    from colorama import Fore, Style, init as colorama_init

    colorama_init(autoreset=True)
except ImportError:

    class Fore:  # type: ignore[no-redef]
        RED = GREEN = YELLOW = BLUE = MAGENTA = CYAN = WHITE = LIGHTRED_EX = ""
        LIGHTBLACK_EX = LIGHTGREEN_EX = LIGHTCYAN_EX = LIGHTYELLOW_EX = LIGHTMAGENTA_EX = ""

    class Style:  # type: ignore[no-redef]
        RESET_ALL = BRIGHT = DIM = ""


def configure_output_encoding() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


configure_output_encoding()
warnings.filterwarnings("ignore", category=ResourceWarning, message=r".*unclosed transport.*")


_DEFAULT_UNRAISABLE_HOOK = sys.unraisablehook


def _is_windows_asyncio_transport_noise(exc: BaseException | None, message: str = "", context: Any = None) -> bool:
    if exc is None:
        return False
    if not isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, OSError)):
        return False
    code = getattr(exc, "winerror", None) or getattr(exc, "errno", None)
    if code not in {64, 995, 10053, 10054, 10058}:
        return False
    haystack = " ".join([str(message or ""), str(exc), str(context or "")]).lower()
    return any(
        token in haystack
        for token in (
            "_proactorbasepipetransport",
            "proactor",
            "_call_connection_lost",
            "connection_lost",
            "pipe",
            "socket.shutdown",
            "connection reset",
            "se ha forzado la interrup",
        )
    )


def _scan_titan_unraisable_hook(unraisable: Any) -> None:
    message = str(getattr(unraisable, "exc_value", ""))
    if getattr(unraisable, "exc_type", None) is ValueError and "I/O operation on closed pipe" in message:
        return
    if _is_windows_asyncio_transport_noise(getattr(unraisable, "exc_value", None), message, unraisable):
        return
    _DEFAULT_UNRAISABLE_HOOK(unraisable)


sys.unraisablehook = _scan_titan_unraisable_hook


def install_asyncio_noise_filter() -> None:
    loop = asyncio.get_running_loop()
    previous_handler = loop.get_exception_handler()

    def handler(active_loop: asyncio.AbstractEventLoop, context: dict[str, Any]) -> None:
        exc = context.get("exception")
        message = str(context.get("message", ""))
        context_hint = {
            "handle": context.get("handle"),
            "transport": context.get("transport"),
            "protocol": context.get("protocol"),
        }
        if _is_windows_asyncio_transport_noise(exc, message, context_hint):
            return
        if previous_handler:
            previous_handler(active_loop, context)
        else:
            active_loop.default_exception_handler(context)

    loop.set_exception_handler(handler)

def _path_from_env(name: str, default: Path) -> Path:
    return Path(os.environ.get(name, str(default))).expanduser().resolve()


def _first_existing(*paths: Path) -> Path:
    for path in paths:
        if path.exists():
            return path
    return paths[0]


ENGINE_DIR = Path(__file__).resolve().parent
BASE_DIR = _path_from_env("SCAN_TITAN_BASE_DIR", ENGINE_DIR)
TARGETS_FILE = _path_from_env(
    "SCAN_TITAN_TARGETS_FILE",
    _first_existing(BASE_DIR / "targets" / "targets.txt", BASE_DIR / "targets.txt"),
)
TARGETS_DIR = _path_from_env("SCAN_TITAN_TARGETS_DIR", BASE_DIR / "targets")
WORDLISTS_DIR = _path_from_env("SCAN_TITAN_WORDLISTS_DIR", BASE_DIR / "wordlists")
REPORTS_DIR = _path_from_env(
    "SCAN_TITAN_REPORTS_DIR",
    _first_existing(BASE_DIR / "reports", BASE_DIR / "audit_reports"),
)
HISTORY_DIR = _path_from_env(
    "SCAN_TITAN_HISTORY_DIR",
    _first_existing(REPORTS_DIR / "history", BASE_DIR / "audit_history"),
)
STATE_FILE = _path_from_env("SCAN_TITAN_STATE_FILE", REPORTS_DIR / "scan_titan_state.json")
RUNTIME_FILE = _path_from_env("SCAN_TITAN_RUNTIME_FILE", REPORTS_DIR / "scan_titan_runtime.json")
RECON_FILE = _path_from_env("SCAN_TITAN_RECON_FILE", REPORTS_DIR / "Recon_Matrix.xlsx")
CONFIG_FILE = _path_from_env(
    "SCAN_TITAN_CONFIG_FILE",
    _first_existing(BASE_DIR / "config" / "config.yaml", BASE_DIR / "config.yaml"),
)
LOCAL_CONFIG_FILE = _path_from_env(
    "SCAN_TITAN_LOCAL_CONFIG_FILE",
    CONFIG_FILE.with_name("config.local.yaml"),
)
KNOWLEDGE_FILE = _path_from_env(
    "SCAN_TITAN_KNOWLEDGE_FILE",
    _first_existing(BASE_DIR / "data" / "scan_titan_knowledge.json", BASE_DIR / "scan_titan_knowledge.json"),
)
SCAN_VERSION = "TITAN v22.6.2 COMMUNITY ZERO-TOUCH"
HEADER_SEPARATOR = "=" * 72
REPORT_SEPARATOR = "─" * 72


def load_scope_file_patterns() -> tuple[list[str], str]:
    """P3: lee el scope.txt del engagement para el guardia de alcance interno.

    scope.txt define QUE hosts se permite atacar (la allowlist de objetivos), y es
    distinto de targets.txt (QUE escanear). Se busca, en orden, en el directorio
    base de Scan Titan, su carpeta padre (p. ej. la carpeta de la auditoria) y el
    directorio de trabajo. Devuelve (patrones, origen) y nunca lanza: si no hay
    scope.txt la allowlist queda vacia (sin restriccion, comportamiento historico).
    """
    # Solo BASE_DIR y CWD: NO se buscan carpetas padre, para que un scope.txt de
    # otro engagement (p. ej. en la carpeta superior) no restrinja por sorpresa.
    candidates = [
        BASE_DIR / "scope.txt",
        Path.cwd() / "scope.txt",
    ]
    seen: set[str] = set()
    for path in candidates:
        key = str(path).lower()
        if key in seen:
            continue
        seen.add(key)
        try:
            if not path.is_file():
                continue
            patterns: list[str] = []
            for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
                text = line.strip()
                if not text or text.startswith("#"):
                    continue
                # scope.txt puede traer URLs o host:puerto; el guardia razona por
                # host, asi que se normaliza a host (sin esquema, ruta ni puerto).
                # Un CIDR/rango se conserva entero (su "/" o "-" no es ruta ni puerto).
                negate = text.startswith("!")
                if negate:
                    text = text[1:].strip()
                if "://" in text:
                    text = text.split("://", 1)[1]
                if not _looks_like_cidr_or_range(text):
                    text = text.split("/", 1)[0].strip()   # quita ruta
                    text = text.split(":", 1)[0].strip()   # quita puerto
                if text:
                    patterns.append(("!" + text) if negate else text)
            if patterns:
                return patterns, f"scope.txt ({path})"
        except OSError:
            continue
    return [], "sin restriccion (allowlist vacia)"


def _looks_like_cidr_or_range(text: str) -> bool:
    """True solo para CIDR (a.b.c.d/n) o rango IPv4 (a.b.c.d-e).

    Debe distinguirlos de una URL con ruta (host/ruta) o con puerto (host:8443):
    un CIDR lleva dígitos a la izquierda del '/' y solo dígitos a la derecha.
    """
    if "/" in text:
        left, _, right = text.partition("/")
        return bool(left[:1].isdigit() and right.isdigit())
    return "-" in text and text[:1].isdigit()


class RuntimeTelemetry:
    SCHEMA = "scan_titan_runtime_v2"

    def __init__(self, path: Path) -> None:
        self.path = path
        self.started_monotonic = time.monotonic()
        self.state: dict[str, Any] = {
            "schema": self.SCHEMA,
            "scanner": SCAN_VERSION,
            "base_dir": str(BASE_DIR),
            "pid": None,
            "status": "idle",
            "started_at": "",
            "updated_at": "",
            "elapsed_seconds": 0.0,
            "target_total": 0,
            "target_index": 0,
            "targets_completed": 0,
            "current_target": "",
            "current_phase": "",
            "current_module": "",
            "current_detail": "",
            "module_tested": 0,
            "module_total": 0,
            "module_hits": 0,
            "module_percent": 0.0,
            "global_percent": 0.0,
            "last_error": "",
            "last_warning": "",
            "finding_unique": 0,
            "finding_occurrences": 0,
            "findings": {severity: 0 for severity in ("Critical", "High", "Medium", "Low", "Info")},
            "recent_findings": [],
            "events": [],
            "modules": [],
            "external_tools": [],
            "resources": {},
            "resource_peaks": {"cpu_percent": 0.0, "ram_mb": 0.0, "process_count": 0},
        }
        self._module_started = 0.0
        self._target_started = 0.0
        self._target_names: list[str] = []
        self._targets_by_name: dict[str, Target] = {}
        self._current_module_index = 0
        self._module_total_estimate = max(1, len(DEFAULT_MODULES))
        self._active_module_name = ""
        # Parent module currently running per target; sub-module heartbeats
        # (e.g. xss_reflected) are attributed to it instead of creating rows.
        self._active_module_by_target: dict[str, str] = {}
        self._module_started_by_target: dict[tuple[str, str], float] = {}
        self._module_index_by_target: dict[str, int] = {}
        self._active_targets: set[str] = set()
        self._completed_targets: set[str] = set()
        self._findings_by_target: dict[str, list[Finding]] = {}
        self._active_external: tuple[str, str, str] | None = None

    def start(self, targets: list[Target], config: Any) -> None:
        self.started_monotonic = time.monotonic()
        self._target_names = [target.display for target in targets]
        self._targets_by_name = {target.display: target for target in targets}
        self._active_targets.clear()
        self._completed_targets.clear()
        self._findings_by_target.clear()
        self._module_started_by_target.clear()
        self._module_index_by_target.clear()
        self._active_module_by_target.clear()
        self.state.update(
            {
                "pid": os.getpid(),
                "status": "running",
                "started_at": now_text(),
                "profile": config.policy.profile,
                "full_power": bool(config.full_power),
                "target_total": len(targets),
                "target_index": 0,
                "targets_completed": 0,
                "current_phase": "startup",
                "current_module": "",
                "last_error": "",
                "last_warning": "",
                "finding_unique": 0,
                "finding_occurrences": 0,
                "modules": [],
                "external_tools": [],
                "events": [],
            }
        )
        self.event("INFO", f"Sesion iniciada con {len(targets)} objetivo(s)")
        self.write()

    def finish(self, status: str = "finished") -> None:
        self.state["status"] = status
        self.state["current_phase"] = status
        self.state["current_module"] = ""
        self.event("INFO", f"Session {status}")
        self.write()

    def phase(self, name: str, detail: str = "") -> None:
        self.state["current_phase"] = name
        if detail:
            self.state["current_detail"] = detail
        self.event("PHASE", f"{name}: {detail}" if detail else name)
        self.write()

    def target_start(self, target: Target) -> None:
        ScanStatus.target_start(target.display)
        self._target_started = time.monotonic()
        self._active_targets.add(target.display)
        self._module_index_by_target[target.display] = 0
        try:
            index = self._target_names.index(target.display) + 1
        except ValueError:
            index = int(self.state.get("target_index") or 0) + 1
        self._current_module_index = 0
        self.state.update(
            {
                "status": "running",
                "target_index": index,
                "current_target": target.display,
                "current_target_url": target.url,
                "current_target_ip": target.ip,
                "current_phase": "target",
                "current_module": "",
                "current_detail": target.url,
                "module_tested": 0,
                "module_total": 0,
                "module_hits": 0,
                "module_percent": 0.0,
            }
        )
        self.event("TARGET", f"Objetivo iniciado {target.display}")
        self.write()

    def target_end(self, target: Target, findings: list[Finding], duration: float) -> None:
        elapsed = ScanStatus.target_done(target.display)
        Console.ok(f"{Style.BRIGHT}OBJETIVO TERMINADO{Style.RESET_ALL} {target.display} en {ScanStatus.clock(elapsed)} | "
                   f"{ScanStatus.by_target.get(target.display, 0)} vulns | "
                   f"objetivos {ScanStatus.targets_done}/{ScanStatus.targets_total}")
        self._active_targets.discard(target.display)
        self._completed_targets.add(target.display)
        completed = len(self._completed_targets)
        total_targets = max(1, int(self.state.get("target_total") or 1))
        self.state["targets_completed"] = completed
        self.state["global_percent"] = max(
            float(self.state.get("global_percent") or 0),
            round(min(100.0, (completed / total_targets) * 100.0), 2),
        )
        if self.state.get("current_target") == target.display and self._active_targets:
            active = self._targets_by_name[sorted(self._active_targets)[0]]
            self.state.update({"current_target": active.display,
                               "current_target_url": active.url,
                               "current_target_ip": active.ip})
        self._findings_by_target[target.display] = findings
        self._set_counts([item for group in self._findings_by_target.values() for item in group])
        self.event("TARGET", f"Objetivo finalizado {target.display} en {duration:.1f}s con {len(findings)} hallazgo(s)")
        self.write()

    def target_failed(self, target: Target, error: Any) -> None:
        ScanStatus.target_done(target.display)
        self._active_targets.discard(target.display)
        self._completed_targets.add(target.display)
        total = max(1, int(self.state.get("target_total") or 1))
        self.state["targets_completed"] = len(self._completed_targets)
        self.state["global_percent"] = max(
            float(self.state.get("global_percent") or 0),
            round(100 * len(self._completed_targets) / total, 2),
        )
        self.state["last_error"] = clean_text(error, 600)
        self.event("ERROR", f"Objetivo fallido {target.display}: {error}")
        self.write()

    def module_start(self, target: Target, module_name: str, total: int, timeout: int) -> None:
        ScanStatus.set_doing(target.display, module_name)
        self._module_started = time.monotonic()
        self._module_started_by_target[(target.display, module_name)] = self._module_started
        self._module_index_by_target[target.display] = self._module_index_by_target.get(target.display, 0) + 1
        self._active_module_name = module_name
        self._active_module_by_target[target.display] = module_name
        self._current_module_index += 1
        self.state.update(
            {
                "current_target": target.display,
                "current_phase": "module",
                "current_module": module_name,
                "current_detail": f"timeout={timeout}s",
                "module_tested": 0,
                "module_total": int(total or 0),
                "module_hits": 0,
                "module_percent": 0.0,
            }
        )
        self._upsert_module(
            module_name,
            {
                "target": target.display,
                "module": module_name,
                "status": "running",
                "started_at": now_text(),
                "duration_seconds": 0.0,
                "tested": 0,
                "hits": 0,
                "findings": 0,
                "total": int(total or 0),
                "timeout_seconds": timeout,
            },
        )
        self.event("MODULE", f"{target.display} » {module_name} iniciado")
        self.write()

    def heartbeat(self, module: str, detail: str, tested: int, hits: int,
                  target: str | None = None) -> None:
        target = target or str(self.state.get("current_target") or "")
        record = next((item for item in self.state.get("modules", [])
                       if item.get("module") == module and item.get("target") == target), {})
        active_module = module
        visible_detail = detail
        parent = self._active_module_by_target.get(target, "")
        if not record and parent and parent != module:
            # Sub-module heartbeat: keep the parent row, its total and progress.
            active_module = parent
            visible_detail = f"{module}: {detail}"
            record = next((item for item in self.state.get("modules", [])
                           if item.get("module") == parent and item.get("target") == target), {})
        total = int(record.get("total") or self.state.get("module_total") or 0)
        percent = min(100.0, (float(tested) / total) * 100.0) if total > 0 else 0.0
        hits_text = f" | {hits} hit(s)" if hits else ""
        ScanStatus.set_progress(f"{clean_text(visible_detail, 38)} | {tested} pruebas{hits_text}", target=target)
        self.state.update(
            {
                "current_target": target,
                "current_module": active_module,
                "current_detail": clean_text(visible_detail, 220),
                "module_tested": tested,
                "module_hits": hits,
                "module_percent": round(percent, 2),
            }
        )
        self._upsert_module(
            active_module,
            {
                "target": target,
                "module": active_module,
                "detail": clean_text(f"{module}: {detail}", 220),
                "tested": tested,
                "hits": hits,
                "duration_seconds": round(time.monotonic() - self._module_started_by_target.get((target, active_module), time.monotonic()), 1),
            },
        )
        self._update_global_percent(percent / 100.0 if total else 0.0, target=target)
        self.write()

    def module_end(self, module: str, findings: list[Finding], status: str = "finished",
                   error: str = "", target: str | None = None) -> None:
        target = target or str(self.state.get("current_target") or "")
        if error and status in {"failed", "timeout"}:
            self.state["last_error"] = clean_text(error, 600)
        elif error:
            self.state["last_warning"] = clean_text(error, 600)
        self.state["module_percent"] = 100.0 if status == "finished" else self.state.get("module_percent", 0.0)
        # F-04: distinguir hallazgos reportables (severidad > Info) de los
        # informativos. El contador global por defecto solo suma Low o superior,
        # así que el conteo por módulo debe explicar la diferencia en vez de
        # mostrar un total que no cuadra con el resumen final.
        info_count = sum(
            1 for f in findings
            if normalize_severity(getattr(f, "severity", "Info")) == "Info"
        )
        reportable_count = len(findings) - info_count
        self._upsert_module(
            module,
            {
                "target": target,
                "status": status,
                "finished_at": now_text(),
                "duration_seconds": round(time.monotonic() - self._module_started_by_target.pop((target, module), time.monotonic()), 1),
                "findings": len(findings),
                "findings_reportable": reportable_count,
                "findings_info": info_count,
                "error": clean_text(error, 500) if error else "",
            },
        )
        estados = {
            "finished": "finalizado",
            "failed": "fallido",
            "timeout": "timeout",
            "skipped": "omitido",
            "running": "en ejecucion",
        }
        prefix = f"{target} » " if target else ""
        detalle = f"{reportable_count} hallazgo(s)"
        if info_count:
            detalle += f" (+{info_count} informativo(s))"
        self.event("MODULE", f"{prefix}{module} {estados.get(status, status)} con {detalle}")
        self._active_module_name = ""
        if self._active_module_by_target.get(target) == module:
            self._active_module_by_target.pop(target, None)
        self.write()

    def module_activity(self, module: str, detail: str, http: dict[str, Any],
                        target: str | None = None) -> None:
        target = target or str(self.state.get("current_target") or "")
        self.state["current_target"] = target
        self.state["current_module"] = module
        self.state["current_detail"] = detail
        self.state["http_activity"] = http
        self._upsert_module(module, {
            "target": target,
            "detail": detail,
            "http_activity": http,
            "duration_seconds": round(time.monotonic() - self._module_started_by_target.get((target, module), time.monotonic()), 1),
        })
        self.write()

    def external_start(self, tool: str, profile: str, target: str, command: list[str] | None = None) -> None:
        key = f"{tool}:{profile}"
        ScanStatus.set_doing(target, f"{tool} {profile}")
        ScanStatus.external_target = target
        self._active_external = (tool, profile, target)
        self.state.update(
            {
                "current_target": target,
                "current_phase": "external",
                "current_module": key,
                "current_detail": target,
            }
        )
        self._upsert_external(
            key,
            {
                "tool": tool,
                "profile": profile,
                "target": target,
                "status": "running",
                "started_at": now_text(),
                "duration_seconds": 0.0,
                "command": command or [],
                "returncode": "",
                "findings": 0,
                "timed_out": False,
                "error": "",
            },
        )
        self.event("TOOL", f"{key} iniciado")
        self.write()

    def external_heartbeat(self, process_id: int | None, elapsed: float) -> None:
        if self._active_external is None:
            return
        tool, profile, target = self._active_external
        key = f"{tool}:{profile}"
        self.state["current_target"] = target
        self.state["current_detail"] = f"{target} | running {elapsed:.0f}s | pid={process_id or '-'}"
        self._upsert_external(
            key,
            {
                "tool": tool,
                "profile": profile,
                "target": target,
                "status": "running",
                "pid": process_id,
                "duration_seconds": round(elapsed, 1),
            },
        )
        self.write()

    def external_end(
        self,
        tool: str,
        profile: str,
        returncode: int | None,
        timed_out: bool,
        duration: float,
        parsed_count: int,
        error: str = "",
    ) -> None:
        key = f"{tool}:{profile}"
        if timed_out and parsed_count > 0:
            status = "degraded"
        elif timed_out:
            status = "timeout"
        elif returncode not in {0, None} and parsed_count > 0:
            status = "degraded"
        elif returncode not in {0, None}:
            status = "failed"
        else:
            status = "finished"
        if error and status in {"failed", "timeout"}:
            self.state["last_error"] = clean_text(error, 600)
        elif error and status == "degraded":
            self.state["last_warning"] = clean_text(error, 600)
        self._upsert_external(
            key,
            {
                "target": self._active_external[2] if self._active_external else self.state.get("current_target", ""),
                "status": status,
                "finished_at": now_text(),
                "duration_seconds": round(float(duration or 0), 1),
                "returncode": "" if returncode is None else returncode,
                "findings": parsed_count,
                "timed_out": bool(timed_out),
                "error": clean_text(error, 700) if error else "",
            },
        )
        estados = {
            "finished": "finalizado",
            "failed": "fallido",
            "timeout": "timeout",
            "degraded": "degradado",
            "running": "en ejecucion",
        }
        self.event("TOOL", f"{key} {estados.get(status, status)} parseados={parsed_count}")
        if self._active_external and self._active_external[:2] == (tool, profile):
            self._active_external = None
        self.write()

    def add_findings(self, findings: list[Finding]) -> None:
        if not findings:
            return
        counts = Counter(normalize_severity(finding.severity) for finding in findings)
        total_counts = self.state.setdefault("findings", {severity: 0 for severity in ("Critical", "High", "Medium", "Low", "Info")})
        for severity, count in counts.items():
            total_counts[severity] = int(total_counts.get(severity, 0)) + int(count)
        recent = list(self.state.get("recent_findings", []))
        for finding in findings:
            recent.insert(
                0,
                {
                    "time": now_text(),
                    "severity": finding.severity,
                    "target": finding.target,
                    "title": finding.title,
                    "source": finding.source,
                    "fingerprint": finding.fingerprint[:16],
                },
            )
        self.state["recent_findings"] = recent[:40]

    def set_counts_from_records(self, records: list[dict[str, Any]]) -> None:
        counts = Counter(normalize_severity(record.get("severity", "Info")) for record in records)
        self.state["findings"] = {severity: counts.get(severity, 0) for severity in ("Critical", "High", "Medium", "Low", "Info")}
        self.state["finding_unique"] = len(records)
        self.state["finding_occurrences"] = sum(max(1, int(record.get("occurrences") or 1)) for record in records)
        self.write()

    def resource_sample(self, sample: dict[str, Any]) -> None:
        self.state["resources"] = sample
        if sample.get("available"):
            peaks = self.state.setdefault(
                "resource_peaks",
                {"cpu_percent": 0.0, "ram_mb": 0.0, "process_count": 0},
            )
            peaks["cpu_percent"] = max(float(peaks.get("cpu_percent") or 0.0), float(sample.get("cpu_percent") or 0.0))
            peaks["ram_mb"] = max(float(peaks.get("ram_mb") or 0.0), float(sample.get("ram_mb") or 0.0))
            peaks["process_count"] = max(int(peaks.get("process_count") or 0), int(sample.get("process_count") or 0))
        self.write()

    def event(self, level: str, message: str) -> None:
        events = list(self.state.get("events", []))
        events.insert(0, {"time": now_text(), "level": level, "message": clean_text(message, 360)})
        self.state["events"] = events[:80]

    def write(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.state["updated_at"] = now_text()
            self.state["elapsed_seconds"] = round(time.monotonic() - self.started_monotonic, 1)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.state, indent=2, ensure_ascii=False), encoding="utf-8")
            tmp.replace(self.path)
        except Exception:
            pass

    def _upsert_module(self, module: str, values: dict[str, Any]) -> None:
        items = list(self.state.get("modules", []))
        values.setdefault("module", module)
        values.setdefault("target", self.state.get("current_target", ""))
        for item in items:
            if item.get("module") == module and item.get("target") == values.get("target", item.get("target")):
                item.update(values)
                break
        else:
            items.insert(0, values)
        self.state["modules"] = items[:80]

    def _upsert_external(self, key: str, values: dict[str, Any]) -> None:
        items = list(self.state.get("external_tools", []))
        values.setdefault("target", self.state.get("current_target", ""))
        target = str(values.get("target") or "")
        for item in items:
            if f"{item.get('tool')}:{item.get('profile')}" == key and str(item.get("target") or "") == target:
                item.update(values)
                break
        else:
            items.insert(0, values)
        self.state["external_tools"] = items[:60]

    def _set_counts(self, findings: list[Finding]) -> None:
        counts = Counter(normalize_severity(finding.severity) for finding in findings)
        self.state["findings"] = {severity: counts.get(severity, 0) for severity in ("Critical", "High", "Medium", "Low", "Info")}
        self.state["finding_unique"] = len({finding.fingerprint for finding in findings})
        self.state["finding_occurrences"] = len(findings)

    def _update_global_percent(self, module_fraction: float, target: str | None = None) -> None:
        total_targets = max(1, int(self.state.get("target_total") or 1))
        completed = max(0, int(self.state.get("targets_completed") or 0))
        index = self._module_index_by_target.get(target or "", self._current_module_index)
        module_slot = min(1.0, max(0.0, (index - 1 + module_fraction) / self._module_total_estimate))
        calculated = round(min(100.0, ((completed + module_slot) / total_targets) * 100.0), 2)
        previous = float(self.state.get("global_percent") or 0.0)
        self.state["global_percent"] = max(previous, calculated)

class ScanStatus:
    """Run-wide status: what each target is doing, elapsed time and vulnerabilities.

    Updated from telemetry hooks and from the output the tools already print,
    so it costs no extra request; it is only rendered by the console.
    """

    started = time.monotonic()
    targets_total = 0
    targets_done = 0
    active: dict[str, float] = {}
    doing: dict[str, dict[str, Any]] = {}
    external_target = ""
    activity = ""
    severities: Counter[str] = Counter()
    by_target: Counter[str] = Counter()
    last_output = time.monotonic()
    paused = False
    SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
    spin = 0

    @classmethod
    def reset(cls, targets_total: int) -> None:
        cls.started = time.monotonic()
        cls.targets_total, cls.targets_done = targets_total, 0
        cls.active, cls.doing, cls.activity, cls.external_target = {}, {}, "", ""
        cls.severities, cls.by_target = Counter(), Counter()

    @staticmethod
    def clock(seconds: float) -> str:
        seconds = max(0, int(seconds))
        return f"{seconds // 3600:02d}:{seconds % 3600 // 60:02d}:{seconds % 60:02d}"

    @staticmethod
    def short_clock(seconds: float) -> str:
        seconds = max(0, int(seconds))
        return f"{seconds // 3600}:{seconds % 3600 // 60:02d}:{seconds % 60:02d}" if seconds >= 3600 \
            else f"{seconds // 60:02d}:{seconds % 60:02d}"

    @classmethod
    def elapsed(cls) -> str:
        return cls.clock(time.monotonic() - cls.started)

    @classmethod
    def target_start(cls, name: str) -> None:
        cls.active[name] = time.monotonic()

    @classmethod
    def target_done(cls, name: str) -> float:
        started = cls.active.pop(name, time.monotonic())
        cls.doing.pop(name, None)
        cls.targets_done += 1
        return time.monotonic() - started

    SHORT_NAMES = {
        "network_vulnerability_scan": "base", "ssl_tls_surface": "tls", "vulners_cvss": "vulners",
        "ssh_security": "ssh", "smb_security": "smb", "udp_services": "udp", "http_slowloris_check": "slowloris",
        "route_fuzzing": "", "technology_fingerprint": "", "waf_fingerprint": "", "passive_subdomains": "",
        "reconocimiento": "", "vulnerability_scan": "vulns", "cve_scan": "cves", "network_services_scan": "red",
        "dast_scan": "dast", "conservative_scan": "exposiciones", "active": "activo",
    }

    @classmethod
    def set_doing(cls, target: str, what: str) -> None:
        tool, _, profile = what.partition(" ")
        if profile in cls.SHORT_NAMES:
            what = f"{tool} {cls.SHORT_NAMES[profile]}".strip()
        if target:
            cls.doing[target] = {"what": what, "progress": "", "since": time.monotonic()}
        cls.activity = what

    @classmethod
    def set_progress(cls, progress: str, target: str | None = None) -> None:
        target = target or cls.external_target
        if target in cls.doing:
            cls.doing[target]["progress"] = progress

    @classmethod
    def add_finding(cls, severity: str, target: str) -> None:
        if severity in {"Critical", "High", "Medium", "Low"}:
            cls.severities[severity] += 1
            cls.by_target[target] += 1

    @classmethod
    def vulns(cls) -> str:
        total = sum(cls.severities.values())
        parts = [(Fore.LIGHTRED_EX, "C", "Critical"), (Fore.RED, "A", "High"),
                 (Fore.YELLOW, "M", "Medium"), (Fore.CYAN, "B", "Low")]
        detail = " ".join(f"{color}{label}{cls.severities.get(key, 0)}{Style.RESET_ALL}" for color, label, key in parts)
        return f"{Fore.LIGHTRED_EX if total else Fore.LIGHTGREEN_EX}{Style.BRIGHT}{total} vulns{Style.RESET_ALL} {detail}"

    @staticmethod
    def host(target: str) -> str:
        host = re.sub(r"^https?://", "", str(target)).split("/")[0]
        if re.fullmatch(r"[\d.:]+", host):
            return host
        # First label is enough to tell targets apart in the bar (app, api, portal...).
        return host.split(".")[0][:18] if host.count(".") >= 2 else host[:18]

    @classmethod
    def bar(cls, width: int) -> str:
        cls.spin = (cls.spin + 1) % len(cls.SPINNER)
        state = (f"{Fore.YELLOW}{Style.BRIGHT}PAUSA{Style.RESET_ALL}" if cls.paused
                 else f"{Fore.LIGHTGREEN_EX}{cls.SPINNER[cls.spin]}{Style.RESET_ALL}")
        head = (f"{state} {Fore.WHITE}{Style.BRIGHT}{cls.elapsed()}{Style.RESET_ALL} {Fore.LIGHTBLACK_EX}│{Style.RESET_ALL} "
                f"obj {cls.targets_done}/{cls.targets_total} {Fore.LIGHTBLACK_EX}│{Style.RESET_ALL} {cls.vulns()}")
        room = width - visible_len(head) - 4
        if room < 12:
            return head
        lanes = sorted(cls.doing.items())
        if not lanes:
            return f"{head} {Fore.LIGHTBLACK_EX}│ preparando{Style.RESET_ALL}"
        # Every running target gets an equal share of the line, so none disappears.
        budget = max(12, (room - 3 * (len(lanes) - 1)) // len(lanes))
        rendered = []
        for target, info in lanes:
            clock = f"[{cls.short_clock(time.monotonic() - info['since'])}]"
            text = f"{cls.host(target)} » {info['what']}" + (f" {info['progress']}" if info.get("progress") else "")
            if len(text) + len(clock) + 1 > budget:
                text = text[:max(1, budget - len(clock) - 2)] + "…"
            rendered.append(f"{Fore.CYAN}{text}{Style.RESET_ALL} {Fore.LIGHTBLACK_EX}{clock}{Style.RESET_ALL}")
        return f"{head} {Fore.LIGHTBLACK_EX}│{Style.RESET_ALL} " + f" {Fore.LIGHTBLACK_EX}│{Style.RESET_ALL} ".join(rendered)

    @classmethod
    def stamp(cls) -> str:
        cls.last_output = time.monotonic()
        return f"{Fore.LIGHTBLACK_EX}{cls.elapsed()}{Style.RESET_ALL} "


_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def visible_len(text: str) -> int:
    return len(_ANSI.sub("", text))


_NMAP_TIMING = re.compile(r"(\w+(?: \w+){0,3}) Timing: About ([\d.]+)% done(?:; ETC: [\d:]+ \((\d+:\d{2}:\d{2}) remaining\))?")
_FFUF_PROGRESS = re.compile(r":: Progress: \[(\d+)/(\d+)\] :: Job \[\d+/\d+\] :: (\d+) req/sec :: Duration: \[([\d:]+)\] :: Errors: (\d+)")


def compact_number(value: int) -> str:
    return f"{value / 1_000_000:.1f}M" if value >= 1_000_000 else f"{value / 1000:.1f}k" if value >= 1000 else str(value)


def tool_progress_from_text(text: str) -> str:
    """Progress printed by Nmap (--stats-every) or FFUF; empty when the chunk has none.

    A substring test gates each regex, so ordinary output (MB of results) costs
    a single linear scan and never reaches the regex engine.
    """
    matches = list(_FFUF_PROGRESS.finditer(text)) if ":: Progress: [" in text else []
    if matches:
        done, total, rate, _duration, errors = matches[-1].groups()
        percent = int(done) * 100 // max(1, int(total))
        remaining = (int(total) - int(done)) / max(1, int(rate))
        errors_text = f" | {errors} errores" if errors != "0" else ""
        return (f"{percent}% {compact_number(int(done))}/{compact_number(int(total))} {rate}r/s "
                f"~{ScanStatus.short_clock(remaining)}{errors_text}")
    matches = list(_NMAP_TIMING.finditer(text)) if " Timing: About " in text else []
    if matches:
        phase, percent, remaining = matches[-1].groups()
        phase = phase.strip().lower().replace(" scan", "")
        eta = f" ~{remaining[2:] if remaining.startswith('0:') else remaining}" if remaining else ""
        return f"{phase} {float(percent):.0f}%{eta}"
    return ""


def tool_progress_from_nuclei(stats: dict[str, Any]) -> str:
    """Nuclei -stats-json line: percent, requests, rate and matches."""
    try:
        percent = int(float(stats.get("percent", 0)))
        requests, total = int(stats.get("requests", 0)), int(stats.get("total", 0))
        rate, matched = int(float(stats.get("rps", 0))), int(stats.get("matched", 0))
    except (TypeError, ValueError):
        return ""
    matched_text = f" | {matched} match" if matched else ""
    return f"{percent}% {compact_number(requests)}/{compact_number(total)} req {rate}r/s{matched_text}"


class LiveBar:
    """One status line pinned under the log in interactive terminals.

    Events are printed above it (the line is cleared and redrawn), so the log
    scrolls normally and the bar never mixes with it. Redirected output (files,
    pipes, CI) gets a periodic status line instead of control characters.
    """

    enabled = bool(getattr(sys.stdout, "isatty", lambda: False)())
    visible = False

    @classmethod
    def clear(cls) -> None:
        if cls.visible:
            sys.stdout.write("\r\x1b[2K")
            cls.visible = False

    @classmethod
    def draw(cls) -> None:
        if not cls.enabled:
            return
        width = max(40, shutil.get_terminal_size((140, 24)).columns - 1)
        sys.stdout.write("\r\x1b[2K" + ScanStatus.bar(width))
        sys.stdout.flush()
        cls.visible = True

    @classmethod
    def stop(cls) -> None:
        cls.clear()
        cls.enabled = False
        sys.stdout.flush()


def emit(*lines: str) -> None:
    """Print log lines above the live bar."""
    LiveBar.clear()
    for line in lines:
        print(line)
    sys.stdout.flush()
    if LiveBar.enabled:
        LiveBar.draw()


_COMMAND_LINE = re.compile(r"^[\w.-]+ comando(?: \[[^\]]*\])?:", re.I)


class Console:
    verbose = False
    _last_heartbeat: dict[str, tuple[float, int]] = {}
    _last_tool_line = 0.0

    @staticmethod
    def banner() -> None:
        print(
            f"""
{Fore.RED}  ███████╗ ██████╗ █████╗ ███╗   ██╗    ████████╗██╗████████╗ █████╗ ███╗   ██╗
{Fore.RED}  ██╔════╝██╔════╝██╔══██╗████╗  ██║    ╚══██╔══╝██║╚══██╔══╝██╔══██╗████╗  ██║
{Fore.RED}  ███████╗██║     ███████║██╔██╗ ██║       ██║   ██║   ██║   ███████║██╔██╗ ██║
{Fore.RED}  ╚════██║██║     ██╔══██║██║╚██╗██║       ██║   ██║   ██║   ██╔══██║██║╚██╗██║
{Fore.RED}  ███████║╚██████╗██║  ██║██║ ╚████║       ██║   ██║   ██║   ██║  ██║██║ ╚████║
{Fore.RED}  ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝       ╚═╝   ╚═╝   ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═══╝
{Fore.YELLOW}        [ SCAN TITAN :: WALL-BREACH VULNERABILITY ENGINE ]
{Fore.CYAN}        [ ZERO-TOUCH | RECON | DAST | NMAP | NUCLEI | EVIDENCE ]
{Fore.MAGENTA}        [ SCAN TITAN COMMUNITY | TATAKAE | ⚔️ v22.6.2 ⚔️ ]
{Fore.LIGHTBLACK_EX}        [*] evento  [+] terminado  [!] aviso  [VULN] hallazgo  |  C/A/M/B = critica/alta/media/baja
"""
        )

    @staticmethod
    def phase(message: str, target: str = "") -> None:
        if message.startswith("MODULE: "):
            # One line per module: the live bar already shows what runs and for how long.
            # With several targets in parallel the host tells the lines apart.
            name = message.split(": ", 1)[1]
            ScanStatus.activity = name
            where = f"{Fore.WHITE}{target}{Style.RESET_ALL} {Fore.LIGHTBLACK_EX}»{Style.RESET_ALL} " if target else ""
            emit(f"{ScanStatus.stamp()}{Fore.BLUE}{Style.BRIGHT}[>]{Style.RESET_ALL} {where}"
                 f"{Fore.BLUE}modulo {name}{Style.RESET_ALL}")
            return
        title = message.split(": ", 1)[1] if message.startswith("TARGET: ") else message
        rule = "─" * max(10, 70 - visible_len(title))
        emit("",
             f"{Fore.LIGHTRED_EX}{Style.BRIGHT}┌─[ {'OBJETIVO' if message.startswith('TARGET: ') else 'FASE'} ]─ "
             f"{Fore.WHITE}{title} {Fore.LIGHTRED_EX}{rule}{Style.RESET_ALL}",
             f"{Fore.LIGHTRED_EX}└─{Style.RESET_ALL} {Fore.LIGHTBLACK_EX}{ScanStatus.elapsed()} | objetivos "
             f"{ScanStatus.targets_done}/{ScanStatus.targets_total} | {sum(ScanStatus.severities.values())} vulns"
             f"{Style.RESET_ALL}")
        ScanStatus.stamp()

    @staticmethod
    def step(message: str) -> None:
        if not Console.verbose and _COMMAND_LINE.match(message):
            return  # full commands stay in External_Tools_Observability / jsonl
        emit(f"{ScanStatus.stamp()}{Fore.CYAN}[*]{Style.RESET_ALL} {message}")

    @staticmethod
    def heartbeat(module: str, detail: str, tested: int, found: int) -> None:
        """Module progress: the bar shows it live; the log only gets new hits (or a slow breadcrumb)."""
        now = time.monotonic()
        last_at, last_found = Console._last_heartbeat.get(module, (0.0, 0))
        new_hits = found > last_found
        breadcrumb = (not LiveBar.enabled) and now - last_at >= 30.0
        if not (new_hits or breadcrumb):
            return
        Console._last_heartbeat[module] = (now, found)
        hits = f"{Fore.LIGHTGREEN_EX}{found} hallazgo(s){Style.RESET_ALL}" if found else "0 hallazgos"
        emit(f"{ScanStatus.stamp()}{Fore.CYAN}[~]{Style.RESET_ALL} {module:<18} {tested:>6} pruebas | {hits} | "
             f"{Fore.LIGHTBLACK_EX}{clean_text(detail, 90)}{Style.RESET_ALL}")

    @staticmethod
    def tool_heartbeat(tool: str, elapsed: float, detail: str) -> None:
        """External process alive: live bar in a terminal, a line per minute in redirected logs."""
        if LiveBar.enabled:
            return
        now = time.monotonic()
        if now - Console._last_tool_line < 60.0:
            return
        Console._last_tool_line = now
        emit(f"{ScanStatus.stamp()}{Fore.CYAN}[~]{Style.RESET_ALL} {tool:<18} activo {ScanStatus.clock(elapsed)}  "
             f"{Fore.LIGHTBLACK_EX}{clean_text(detail, 110)}{Style.RESET_ALL}")

    @staticmethod
    def ok(message: str) -> None:
        emit(f"{ScanStatus.stamp()}{Fore.GREEN}[+]{Style.RESET_ALL} {message}")

    @staticmethod
    def warn(message: str) -> None:
        emit(f"{ScanStatus.stamp()}{Fore.YELLOW}[!] {message}{Style.RESET_ALL}")

    @staticmethod
    def error(message: str) -> None:
        emit(f"{ScanStatus.stamp()}{Fore.RED}{Style.BRIGHT}[x] {message}{Style.RESET_ALL}")

    @staticmethod
    def pulse(percent: float = 0.0, paused: bool = False) -> None:
        """Status line for redirected output (the terminal uses the live bar instead)."""
        ScanStatus.paused = paused
        if LiveBar.enabled:
            return
        emit(f"{ScanStatus.stamp()}{Fore.LIGHTMAGENTA_EX}[=]{Style.RESET_ALL} "
             + _ANSI.sub("", ScanStatus.bar(200)) + f" | avance {percent:.0f}%")

    @staticmethod
    def final_summary() -> None:
        LiveBar.stop()
        total = sum(ScanStatus.severities.values())
        lines = ["", f"{Fore.LIGHTGREEN_EX}{Style.BRIGHT}┌─[ ESCANEO TERMINADO ]─ {ScanStatus.elapsed()} "
                     f"{'─' * 44}{Style.RESET_ALL}",
                 f"{Fore.LIGHTGREEN_EX}│{Style.RESET_ALL} objetivos {ScanStatus.targets_done}/{ScanStatus.targets_total}"
                 f"   vulnerabilidades reportadas en esta ejecucion: {total}",
                 f"{Fore.LIGHTGREEN_EX}│{Style.RESET_ALL} {ScanStatus.vulns()}"]
        lines += [f"{Fore.LIGHTGREEN_EX}│{Style.RESET_ALL}   {Fore.LIGHTBLACK_EX}{clean_text(target, 60)}: {count}{Style.RESET_ALL}"
                  for target, count in ScanStatus.by_target.most_common(10)]
        lines.append(f"{Fore.LIGHTGREEN_EX}└{'─' * 72}{Style.RESET_ALL}")
        emit(*lines)

    @staticmethod
    def finding(finding: Finding) -> None:
        if not getattr(finding, "manual_command", ""):
            finding.manual_command = build_manual_command(finding)
        if finding.severity == "Info":
            emit(f"{ScanStatus.stamp()}{Fore.WHITE}[i] {category_label_es(finding.category)}: "
                 f"{translate_visible_text(finding.title)}{Style.RESET_ALL}")
            return
        color = {
            "Critical": Fore.LIGHTRED_EX,
            "High": Fore.RED,
            "Medium": Fore.YELLOW,
            "Low": Fore.CYAN,
        }.get(finding.severity, Fore.WHITE)
        ScanStatus.add_finding(finding.severity, finding.target)
        number = sum(ScanStatus.severities.values())
        bar = f"{color}{Style.BRIGHT}┃{Style.RESET_ALL}"
        pad = " " * 9
        lines = ["", f"{ScanStatus.stamp()}{color}{Style.BRIGHT}[VULN #{number}] "
                     f"{severity_label_es(finding.severity).upper()}{Style.RESET_ALL} "
                     f"{Style.BRIGHT}{translate_visible_text(finding.title)}{Style.RESET_ALL}  {ScanStatus.vulns()}"]
        facts = [
            ("Objetivo", finding.target),
            ("URL", finding.url or finding.endpoint),
            ("Parametro", " ".join(part for part in (finding.method, finding.param) if part)),
            ("Payload", finding.payload),
            ("Evidencia", translate_visible_text(clean_text(finding.evidence, 320))),
            ("Clasificacion", " | ".join(part for part in (
                finding.cwe, clean_text(finding.owasp, 40), f"CVSS {finding.cvss}" if finding.cvss else "",
                f"confianza {confidence_label_es(finding.confidence)}" if finding.confidence else "",
                f"motor {', '.join(finding.correlated_sources or [finding.source])}") if part)),
            ("Verificar", finding.manual_command),
            ("ID", finding.canonical_id),
        ]
        for label, value in facts:
            if value in ("", None):
                continue
            limit = 900 if label == "Verificar" else 400
            lines.append(f"{pad}{bar} {Fore.LIGHTBLACK_EX}{label:<13}{Style.RESET_ALL} {clean_text(value, limit)}")
        lines.append("")
        emit(*lines)


class RuntimeControl:
    def __init__(self) -> None:
        self._pause_event = asyncio.Event()
        self._pause_event.set()
        self.finish_requested = False
        self._listener_active = True
        self._paused_logged = False
        self.telemetry: Any | None = None

    @property
    def is_paused(self) -> bool:
        return not self._pause_event.is_set()

    def pause(self) -> None:
        if self.finish_requested:
            return
        if not self.is_paused:
            self._pause_event.clear()
            self._paused_logged = False
            Console.warn("SCAN TITAN EN PAUSA | Presione R para reanudar o F para finalizar con dashboard.")
            if self.telemetry:
                self.telemetry.state["status"] = "paused"
                self.telemetry.event("CONTROL", "Scan paused by operator")
                self.telemetry.write()

    def resume(self) -> None:
        if self.finish_requested:
            return
        if self.is_paused:
            self._pause_event.set()
            Console.ok("SCAN TITAN REANUDADO")
            if self.telemetry:
                self.telemetry.state["status"] = "running"
                self.telemetry.event("CONTROL", "Scan resumed by operator")
                self.telemetry.write()

    def request_finish(self) -> None:
        if self.finish_requested:
            return
        self.finish_requested = True
        self._pause_event.set()
        Console.warn("FINALIZACION ORDENADA SOLICITADA | Los reportes incluiran lo encontrado hasta ahora.")
        if self.telemetry:
            self.telemetry.state["status"] = "finishing"
            self.telemetry.event("CONTROL", "Finalizacion controlada solicitada por el operador")
            self.telemetry.write()

    async def wait_if_paused(self) -> None:
        while self.is_paused and not self.finish_requested:
            if not self._paused_logged:
                self._paused_logged = True
                Console.warn("Escaneo en pausa. Esperando R=reanudar o F=finalizar.")
            await asyncio.sleep(0.5)

    async def keyboard_loop(self) -> None:
        try:
            import msvcrt
        except ImportError:
            Console.warn("Runtime hotkeys unavailable on this platform.")
            return
        Console.ok("Controles en ejecucion: P=pausa | R=reanudar | F=finalizar+dashboard | Ctrl+C=detencion dura")
        while self._listener_active and not self.finish_requested:
            try:
                if msvcrt.kbhit():
                    key = msvcrt.getwch().lower()
                    if key == "p":
                        self.pause()
                    elif key == "r":
                        self.resume()
                    elif key == "f":
                        self.request_finish()
                await asyncio.sleep(0.2)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                Console.warn(f"Runtime hotkey listener stopped: {exc}")
                return

    def stop_listener(self) -> None:
        self._listener_active = False
        self._pause_event.set()


class CleanupManager:
    TRASH_SUFFIXES = {".tmp", ".temp", ".bak", ".old", ".swp", ".swo", ".part", ".retry", ".pid", ".cache", ".log"}
    TRASH_NAMES = {"thumbs.db", "desktop.ini", ".ds_store", "scan.tmp", "targets.tmp"}
    TRASH_PREFIXES = ("ffuf_", "nmap_", "nuclei_", "scan_", "tmp_", "temp_", "~")
    PROTECTED = {"wordlists", "audit_reports", "reports", "config", "src", "data", "templates"}

    def __init__(self, targets_dir: Path) -> None:
        self.targets_dir = targets_dir.resolve()

    def run(self) -> None:
        self.targets_dir.mkdir(parents=True, exist_ok=True)
        deleted = 0
        for path in self.targets_dir.rglob("*"):
            try:
                if path.is_dir() or path.is_symlink():
                    continue
                resolved = path.resolve()
                if any(part.lower() in self.PROTECTED for part in resolved.parts):
                    continue
                if self._is_trash(path):
                    path.unlink()
                    deleted += 1
            except Exception as exc:
                Console.warn(f"Limpieza omitio {path}: {exc}")
        Console.ok(f"Cleanup targets/: {deleted} temporary file(s) removed")

    def _is_trash(self, path: Path) -> bool:
        name = path.name.lower()
        return (
            name in self.TRASH_NAMES
            or path.suffix.lower() in self.TRASH_SUFFIXES
            or any(name.startswith(prefix) for prefix in self.TRASH_PREFIXES)
        )


class PolicyEngine:
    MODULE_GROUPS = {
        "recon": {"recon_surface", "headers", "infra_network", "crypto_tls"},
        "mapping": {
            "api_spa",
            "api_dast",
            "status_route_filter",
            "unauthenticated_map",
            "path_discovery",
            "client_side",
            "browser_audit",
        },
        "fuzzing": {"path_discovery", "recon_surface", "unauthenticated_map"},
        "injections": {"sqli", "lfi", "ssrf", "open_redirect", "injection", "xss", "client_side", "stored_xss"},
        "auth": {"auth_session", "authorization", "role_audit", "session_lifecycle"},
        "advanced": {"advanced_logic", "browser_audit", "race_conditions", "websocket_analyzer"},
    }

    PROFILE_DEFAULTS = {
        "safe": {
            "allow_state": False,
            "upload": False,
            "bruteforce": False,
            "rate_limit": False,
            "api_json_body": True,
            "browser": False,
            "console_screenshots": False,
        },
        "balanced": {
            "allow_state": True,
            "upload": False,
            "bruteforce": False,
            "rate_limit": True,
            "api_json_body": True,
            "browser": True,
            "console_screenshots": False,
        },
        "precision": {
            "allow_state": True,
            "upload": True,
            "bruteforce": False,
            "rate_limit": True,
            "api_json_body": True,
            "browser": True,
            "console_screenshots": False,
        },
        "daily": {
            "allow_state": True,
            "upload": False,
            "bruteforce": False,
            "rate_limit": True,
            "api_json_body": True,
            "browser": True,
            "console_screenshots": False,
        },
        "deep": {
            "allow_state": True,
            "upload": True,
            "bruteforce": True,
            "rate_limit": True,
            "api_json_body": True,
            "browser": True,
            "console_screenshots": False,
        },
        "zero-touch": {
            "allow_state": True,
            "upload": True,
            "bruteforce": False,
            "rate_limit": True,
            "api_json_body": True,
            "browser": True,
            "console_screenshots": False,
        },
    }

    def __init__(self, config_data: dict[str, Any], args: argparse.Namespace) -> None:
        self.config_data = config_data
        self.args = args

    def build(self) -> ScanPolicy:
        scan_cfg = self._section("scan")
        active_cfg = self._section("active_testing")
        api_cfg = self._section("api_dast")
        browser_cfg = self._section("browser")
        evidence_cfg = self._section("evidence")
        tools_cfg = self._section("tools")
        external_cfg = self._section("external_observability")
        requested_profile = str(
            getattr(self.args, "profile", "")
            or scan_cfg.get("profile", "")
            or "zero-touch"
        ).strip().lower()
        profile = "deep" if getattr(self.args, "full", False) else requested_profile
        if profile not in self.PROFILE_DEFAULTS:
            profile = "zero-touch"
        defaults = self.PROFILE_DEFAULTS[profile]
        policy = ScanPolicy(
            profile=profile,
            enabled_modules=self._configured_modules("enabled_modules"),
            disabled_modules=self._configured_modules("disabled_modules"),
            skip_external=bool(getattr(self.args, "skip_external", False)),
            enable_nmap=self._tool_enabled(tools_cfg, "nmap", True),
            enable_nuclei=self._tool_enabled(tools_cfg, "nuclei", True),
            enable_ffuf=self._tool_enabled(tools_cfg, "ffuf", True),
            enable_whatweb=self._tool_enabled(tools_cfg, "whatweb", True),
            enable_subfinder=self._tool_enabled(tools_cfg, "subfinder", True),
            enable_wafw00f=self._tool_enabled(tools_cfg, "wafw00f", True),
            enable_katana=self._tool_enabled(tools_cfg, "katana", True),
            enable_httpx=self._tool_enabled(tools_cfg, "httpx", True),
            enable_zap=self._tool_enabled(tools_cfg, "zap", False),
            external_observability=self._bool(external_cfg, "enabled", True),
            allow_cloud_ssrf=bool(getattr(self.args, "allow_cloud_ssrf", False))
            or self._bool(active_cfg, "allow_cloud_ssrf", False),
            allow_state_changing_api_tests=self._bool(
                active_cfg, "allow_state_changing_api_tests", defaults["allow_state"]
            ),
            perform_upload_attempts=self._bool(active_cfg, "perform_upload_attempts", defaults["upload"]),
            allow_bruteforce=self._bool(active_cfg, "allow_bruteforce", defaults["bruteforce"]),
            allow_rate_limit_probes=self._bool(active_cfg, "allow_rate_limit_probes", defaults["rate_limit"]),
            rate_limit_probe_requests=int(active_cfg.get("rate_limit_probe_requests", 12) or 12),
            api_openapi=self._bool(api_cfg, "openapi", True),
            api_graphql=self._bool(api_cfg, "graphql", True),
            api_sourcemaps=self._bool(api_cfg, "sourcemaps", True),
            api_json_body_tests=self._bool(api_cfg, "json_body_tests", defaults["api_json_body"]),
            lab_profile=str(
                getattr(self.args, "lab_profile", None)
                or active_cfg.get("lab_profile", "")
                or ""
            ).strip().lower(),
            enable_browser=self._bool(browser_cfg, "enabled", defaults["browser"]),
            browser_max_pages=int(browser_cfg.get("max_pages", 12) or 12),
            browser_timeout_seconds=int(browser_cfg.get("timeout_seconds", 20) or 20),
            evidence_cards=self._bool(evidence_cfg, "cards", True),
            console_screenshots=self._bool(
                evidence_cfg, "console_screenshot_on_new_findings", defaults["console_screenshots"]
            ),
            browser_evidence=self._bool(evidence_cfg, "browser_screenshots_on_findings", True),
            browser_evidence_max_per_target=int(
                evidence_cfg.get("browser_screenshot_max_per_target", 150) or 150
            ),
            auth_profiles=self._auth_profiles(),
            stateful=self._section("stateful"),
        )
        if getattr(self.args, "full", False):
            policy.skip_external = False
            policy.enable_nmap = True
            policy.enable_nuclei = True
            policy.enable_ffuf = True
            policy.enable_whatweb = True
            policy.enable_subfinder = True
            policy.enable_wafw00f = True
            policy.enable_katana = True
            policy.enable_httpx = True
            policy.enable_zap = True
            policy.external_observability = True
            policy.allow_cloud_ssrf = True
            policy.allow_state_changing_api_tests = True
            policy.perform_upload_attempts = True
            policy.allow_bruteforce = True
            policy.allow_rate_limit_probes = True
            policy.api_openapi = True
            policy.api_graphql = True
            policy.api_sourcemaps = True
            policy.api_json_body_tests = True
            policy.enable_browser = True
            policy.evidence_cards = True
            policy.browser_evidence = True
            policy.console_screenshots = bool(getattr(self.args, "console_screenshots", False))
            policy.enabled_modules.clear()
            policy.disabled_modules.clear()
        self._apply_legacy_module_switches(policy)
        if getattr(self.args, "full", False):
            policy.enabled_modules.clear()
            policy.disabled_modules.clear()
        if getattr(self.args, "enable_browser", False):
            policy.enable_browser = True
        if getattr(self.args, "disable_browser", False):
            policy.enable_browser = False
            policy.browser_evidence = False
        if getattr(self.args, "evidence_cards", False):
            policy.evidence_cards = True
        if getattr(self.args, "no_evidence_cards", False):
            policy.evidence_cards = False
        if getattr(self.args, "console_screenshots", False):
            policy.console_screenshots = True
        if getattr(self.args, "enable_zap", False):
            policy.enable_zap = True
        if getattr(self.args, "disable_zap", False):
            policy.enable_zap = False
        return policy

    def _section(self, key: str) -> dict[str, Any]:
        value = self.config_data.get(key, {})
        return value if isinstance(value, dict) else {}

    def _bool(self, section: dict[str, Any], key: str, default: bool) -> bool:
        if key not in section:
            return bool(default)
        value = section.get(key)
        if isinstance(value, str):
            return value.strip().lower() in {"1", "true", "yes", "on", "enabled"}
        return bool(value)

    def _configured_modules(self, key: str) -> set[str]:
        policy_cfg = self._section("module_policy")
        values = policy_cfg.get(key, [])
        if isinstance(values, str):
            values = [values]
        return {str(item).strip().lower() for item in values if str(item).strip()}

    def _tool_enabled(self, tools_cfg: dict[str, Any], name: str, default: bool) -> bool:
        tool_cfg = tools_cfg.get(name, {}) if isinstance(tools_cfg.get(name), dict) else {}
        return self._bool(tool_cfg, "enabled", default)

    def _auth_profiles(self) -> list[dict[str, Any]]:
        raw = self.config_data.get("auth_profiles", [])
        if not isinstance(raw, list):
            return []
        profiles = []
        for item in raw:
            if isinstance(item, dict) and item.get("name"):
                profiles.append(item)
        return profiles[:8]

    def _apply_legacy_module_switches(self, policy: ScanPolicy) -> None:
        modules_cfg = self._section("modules")
        if not modules_cfg:
            return
        if isinstance(modules_cfg.get("active"), dict):
            active_cfg = modules_cfg["active"]
            if active_cfg.get("injections") is False:
                policy.disabled_modules.update(self.MODULE_GROUPS["injections"])
            if active_cfg.get("file_upload") is False:
                policy.perform_upload_attempts = False
            if active_cfg.get("traffic_control") is False:
                policy.allow_rate_limit_probes = False
        if isinstance(modules_cfg.get("auth_api"), dict):
            auth_cfg = modules_cfg["auth_api"]
            if auth_cfg.get("authentication") is False and auth_cfg.get("sessions_api") is False:
                policy.disabled_modules.update(self.MODULE_GROUPS["auth"])
            if auth_cfg.get("bruteforce") is True:
                policy.allow_bruteforce = True
        if isinstance(modules_cfg.get("fuzzing"), dict):
            fuzz_cfg = modules_cfg["fuzzing"]
            if fuzz_cfg.get("directories") is False:
                policy.disabled_modules.add("path_discovery")
                policy.enable_ffuf = False
            if fuzz_cfg.get("nuclei") is False:
                policy.enable_nuclei = False
        if isinstance(modules_cfg.get("mapping"), dict):
            mapping_cfg = modules_cfg["mapping"]
            if mapping_cfg.get("spider") is False:
                policy.disabled_modules.add("browser_audit")
            if mapping_cfg.get("unauthenticated_routes") is False:
                policy.disabled_modules.add("unauthenticated_map")

class RuntimeConfig:
    DEFAULT_MIN_WORDLIST_ENTRIES = 10_000
    # P2/seguridad: tope absoluto de entradas de ffuf (incluido --full). A 100 req/s
    # son ~10 min, caben en el timeout y no inundan el objetivo como la lista de 1.6M.
    FFUF_FULL_MAX_WORDS = 60_000
    DEFAULT_MIN_WORDLIST_TESTS = 10_000
    PAYLOAD_JITTER_MODULES = {
        "api_dast",
        "auth_session",
        "authorization",
        "client_side",
        "injection",
        "lfi",
        "sqli",
        "ssrf",
        "waf_resilience",
        "xss",
    }
    ROUTE_JITTER_MODULES = {
        "api_spa",
        "path_discovery",
        "recon_surface",
        "status_route_filter",
        "unauthenticated_map",
    }
    WORDLIST_HEAVY_MODULES = {
        "api_dast",
        "api_spa",
        "auth_session",
        "authorization",
        "client_side",
        "injection",
        "lfi",
        "path_discovery",
        "recon_surface",
        "sqli",
        "ssrf",
        "ssti",
        "unauthenticated_map",
        "xss",
    }
    # P2: techos absolutos de pruebas por módulo que se aplican INCLUSO en --full.
    # Los módulos de inyección activa son secuenciales con jitter (0.35-1.0 s/petición):
    # sin techo, --full vacía los presupuestos y les asigna max_tests_per_module (50000),
    # que a ~0.67 s/petición son horas (el timeout los corta a ~15 min dando 0). Un techo
    # curado cubre los parámetros reales sin inflar el tiempo. Solo acota módulos basados
    # en parámetros con pocas rutas útiles; no toca sqli/xss (motores primarios).
    FULL_MODULE_BUDGET_CEILINGS = {
        "injection": 600,
        "waf_resilience": 500,
    }

    def __init__(self, args: argparse.Namespace) -> None:
        config_data = self._load_yaml(CONFIG_FILE)
        config_data = self._merge_config(config_data, self._load_yaml(LOCAL_CONFIG_FILE))
        scan_cfg = config_data.get("scan", {}) if isinstance(config_data.get("scan"), dict) else {}
        self.verbose_startup = bool(getattr(args, "verbose_startup", False))
        self.full_power = bool(getattr(args, "full", False))
        self.policy = PolicyEngine(config_data, args).build()
        self.runtime_control = RuntimeControl()
        self.telemetry: RuntimeTelemetry | None = None

        self.target = args.target
        self.targets_file = self._path_config(scan_cfg.get("targets_file"), TARGETS_FILE)
        self.targets_dir = self._path_config(scan_cfg.get("targets_dir"), TARGETS_DIR)
        # F-07/P3: guardia de alcance interno para los subprocesos externos.
        # Precedencia de la allowlist de OBJETIVOS (no confundir con targets.txt,
        # que es la lista de QUE escanear; scope.txt/authorized es QUE se PERMITE
        # atacar): --scope CLI > config.scope.authorized > scope.txt del engagement.
        scope_cfg = config_data.get("scope", {}) if isinstance(config_data.get("scope"), dict) else {}
        cli_scope = getattr(args, "scope", None) or []
        file_scope, self.scope_source = load_scope_file_patterns()
        authorized = list(cli_scope) or list(scope_cfg.get("authorized", []) or []) or file_scope
        if cli_scope:
            self.scope_source = "--scope (CLI)"
        elif scope_cfg.get("authorized"):
            self.scope_source = "config.yaml scope.authorized"
        elif not authorized:
            self.scope_source = "sin restriccion (allowlist vacia)"
        self.scope_guard = ScopeGuard.from_patterns(
            authorized, extra_excludes=list(scope_cfg.get("exclude", []) or [])
        )
        # Bypass COORDINADO del WAF (no es evasion). Solo surte efecto si el
        # administrador del WAF crea una regla de allowlist para esta cabecera:
        # sin la cooperacion del defensor, la cabecera es inerte. Permite auditar
        # la aplicacion de origen sin que el WAF corte cada peticion del escaner.
        eng_cfg = config_data.get("engagement", {}) if isinstance(config_data.get("engagement"), dict) else {}
        header_cfg = (eng_cfg.get("authorization_header", {})
                      if isinstance(eng_cfg.get("authorization_header"), dict) else {})
        header_name = str(header_cfg.get("name", "") or "").strip()
        header_value = str(header_cfg.get("value", "") or "").strip()
        self.engagement_headers = {header_name: header_value} if header_name and header_value else {}
        self.resume = bool(getattr(args, "resume", False))
        self.timeout = float(
            args.timeout
            if args.timeout is not None
            else (20 if self.full_power else scan_cfg.get("timeout_seconds", 10))
        )
        requested_concurrency = int(
            args.concurrency
            if args.concurrency is not None
            else (20 if self.full_power else scan_cfg.get("http_concurrency", 20))
        )
        requested_target_concurrency = int(
            args.target_concurrency
            if args.target_concurrency is not None
            else scan_cfg.get("target_concurrency", 2)
        )
        self.concurrency = max(1, min(requested_concurrency, 20))
        self.target_concurrency = max(1, min(requested_target_concurrency, 2))
        requested_max_tests = int(
            args.max_tests
            if args.max_tests is not None
            else (50000 if self.full_power else scan_cfg.get("max_tests_per_module", self.DEFAULT_MIN_WORDLIST_TESTS))
        )
        self.max_tests_per_module = (
            requested_max_tests
            if args.max_tests is not None
            else max(self.DEFAULT_MIN_WORDLIST_TESTS, requested_max_tests)
        )
        requested_wordlist_entries = int(
            args.max_wordlist_entries
            if args.max_wordlist_entries is not None
            else (0 if self.full_power else scan_cfg.get("max_wordlist_entries", self.DEFAULT_MIN_WORDLIST_ENTRIES))
        )
        self.max_wordlist_entries = (
            requested_wordlist_entries
            if args.max_wordlist_entries is not None or requested_wordlist_entries == 0
            else max(self.DEFAULT_MIN_WORDLIST_ENTRIES, requested_wordlist_entries)
        )
        self.delay_seconds = float(
            args.delay if args.delay is not None else scan_cfg.get("delay_seconds", 0.02)
        )
        self.jitter_min_seconds = float(scan_cfg.get("jitter_min_seconds", 0.5))
        self.jitter_max_seconds = float(scan_cfg.get("jitter_max_seconds", 1.5))
        if self.jitter_max_seconds < self.jitter_min_seconds:
            self.jitter_max_seconds = self.jitter_min_seconds
        self.throttle_batch_size = int(scan_cfg.get("throttle_batch_size", 25) or 25)
        self.adaptive_waf_block_threshold = max(
            3, int(scan_cfg.get("adaptive_waf_block_threshold", 6) or 6)
        )
        self.adaptive_plateau_threshold = max(
            4, int(scan_cfg.get("adaptive_plateau_threshold", 8) or 8)
        )
        self.payload_delay_seconds = float(scan_cfg.get("payload_delay_seconds", self.delay_seconds) or 0.0)
        self.payload_jitter_min_seconds = float(scan_cfg.get("payload_jitter_min_seconds", 1.0) or 0.0)
        self.payload_jitter_max_seconds = float(scan_cfg.get("payload_jitter_max_seconds", 2.0) or self.payload_jitter_min_seconds)
        self.payload_throttle_batch_size = int(scan_cfg.get("payload_throttle_batch_size", 1) or 1)
        self.route_delay_seconds = float(scan_cfg.get("route_delay_seconds", self.delay_seconds) or 0.0)
        self.route_jitter_min_seconds = float(scan_cfg.get("route_jitter_min_seconds", 0.5) or 0.0)
        self.route_jitter_max_seconds = float(scan_cfg.get("route_jitter_max_seconds", 1.5) or self.route_jitter_min_seconds)
        self.route_throttle_batch_size = int(scan_cfg.get("route_throttle_batch_size", 10) or 10)
        module_throttles = scan_cfg.get("module_throttle_overrides", {})
        self.module_throttle_overrides = module_throttles if isinstance(module_throttles, dict) else {}
        if self.full_power:
            self.payload_jitter_min_seconds = max(1.0, self.payload_jitter_min_seconds)
            self.payload_jitter_max_seconds = max(2.0, self.payload_jitter_max_seconds)
            self.payload_throttle_batch_size = 1
            self.route_jitter_min_seconds = max(0.5, self.route_jitter_min_seconds)
            self.route_jitter_max_seconds = max(1.5, self.route_jitter_max_seconds)
            self.route_throttle_batch_size = max(5, min(self.route_throttle_batch_size, 10))
        if self.payload_jitter_max_seconds < self.payload_jitter_min_seconds:
            self.payload_jitter_max_seconds = self.payload_jitter_min_seconds
        if self.route_jitter_max_seconds < self.route_jitter_min_seconds:
            self.route_jitter_max_seconds = self.route_jitter_min_seconds
        self.module_test_budgets = {} if self.full_power else self._int_map(scan_cfg.get("module_test_budgets", {}))
        self.module_timeout_overrides = self._int_map(
            scan_cfg.get("module_timeout_overrides", {}), minimum=1
        )
        self.verify_tls = bool(args.verify_tls or scan_cfg.get("verify_tls", False))
        tools_cfg = config_data.get("tools", {}) if isinstance(config_data.get("tools"), dict) else {}
        nmap_cfg = tools_cfg.get("nmap", {}) if isinstance(tools_cfg.get("nmap"), dict) else {}
        nuclei_cfg = tools_cfg.get("nuclei", {}) if isinstance(tools_cfg.get("nuclei"), dict) else {}
        ffuf_cfg = tools_cfg.get("ffuf", {}) if isinstance(tools_cfg.get("ffuf"), dict) else {}
        whatweb_cfg = tools_cfg.get("whatweb", {}) if isinstance(tools_cfg.get("whatweb"), dict) else {}
        subfinder_cfg = tools_cfg.get("subfinder", {}) if isinstance(tools_cfg.get("subfinder"), dict) else {}
        wafw00f_cfg = tools_cfg.get("wafw00f", {}) if isinstance(tools_cfg.get("wafw00f"), dict) else {}
        katana_cfg = tools_cfg.get("katana", {}) if isinstance(tools_cfg.get("katana"), dict) else {}
        httpx_cfg = tools_cfg.get("httpx", {}) if isinstance(tools_cfg.get("httpx"), dict) else {}
        zap_cfg = tools_cfg.get("zap", {}) if isinstance(tools_cfg.get("zap"), dict) else {}
        self.nmap_timeout = self._timeout_value(
            args.nmap_timeout,
            3600 if self.full_power else nmap_cfg.get("timeout_seconds", 1800),
        )
        self.nuclei_timeout = max(
            0, int(args.nuclei_timeout if args.nuclei_timeout is not None
                   else nuclei_cfg.get("timeout_seconds", 0))
        )
        self.nuclei_timeout_override = args.nuclei_timeout is not None
        self.nuclei_templates_path = str(nuclei_cfg.get("templates_path", "nuclei-templates") or "nuclei-templates")
        self.nuclei_origin_only = bool(nuclei_cfg.get("origin_only_broad_profiles", True))
        self.nuclei_idle_timeout = max(30, int(nuclei_cfg.get("idle_timeout_seconds", 180)))
        self.zap_progress_timeout = max(30, int(zap_cfg.get("progress_timeout_seconds", 180)))
        self.ssh_username = str(nmap_cfg.get("ssh_username", "scan_titan_probe"))
        self.nuclei_system_resolvers = bool(nuclei_cfg.get("system_resolvers", True))
        self.nuclei_disable_host_error_skip = bool(nuclei_cfg.get("disable_host_error_skip", True))
        # Previously documented in config.yaml but never applied to the commands.
        self.nuclei_severity = ",".join(
            part.strip().lower() for part in str(nuclei_cfg.get("severity", "low,medium,high,critical")).split(",")
            if part.strip().lower() in {"info", "low", "medium", "high", "critical", "unknown"}
        ) or "low,medium,high,critical"
        self.nuclei_retries = max(0, min(int(nuclei_cfg.get("retries", 1) or 0), 5))
        self.nuclei_request_timeout = max(3, min(int(nuclei_cfg.get("request_timeout_seconds", 10) or 10), 60))
        self.nuclei_update_templates = self._bool_config(nuclei_cfg.get("update_templates", True))
        self.nuclei_templates_max_age_days = max(1, int(nuclei_cfg.get("templates_max_age_days", 7) or 7))
        self.nuclei_dast_max_urls = max(1, min(int(nuclei_cfg.get("dast_max_urls", 40) or 40), 500))
        if self.full_power:
            self.nuclei_dast_max_urls = max(self.nuclei_dast_max_urls, 200)
        configured_seeds = int(nuclei_cfg.get("max_seed_urls", 4) or 4)
        self.nuclei_max_seed_urls = max(1, min(max(12, configured_seeds) if self.full_power
                                                else configured_seeds, 250))
        self.whatweb_aggression = int(whatweb_cfg.get("aggression", 3 if self.full_power else 1) or 1)
        if self.full_power:
            self.whatweb_aggression = max(self.whatweb_aggression, 4)
        self.whatweb_aggression = max(1, min(self.whatweb_aggression, 4))
        self.whatweb_follow_redirect = str(whatweb_cfg.get("follow_redirect", "always") or "always")
        self.whatweb_max_redirects = int(whatweb_cfg.get("max_redirects", 10) or 10)
        self.whatweb_open_timeout = int(whatweb_cfg.get("open_timeout_seconds", 15) or 15)
        self.whatweb_read_timeout = int(whatweb_cfg.get("read_timeout_seconds", 30) or 30)
        self.whatweb_max_threads = int(whatweb_cfg.get("max_threads", 1) or 1)
        self.nmap_profiles = (
            set()
            if self.full_power
            else self._string_set(nmap_cfg.get("profiles", ["network_vulnerability_scan"]))
        )
        self.nuclei_profiles = (
            set()
            if self.full_power
            else self._string_set(nuclei_cfg.get("profiles", ["vulnerability_scan"]))
        )
        self.nmap_profile_timeouts = self._int_map(nmap_cfg.get("profile_timeouts", {}), minimum=1)
        self.nuclei_profile_timeouts = self._int_map(nuclei_cfg.get("profile_timeouts", {}), minimum=0)
        self.ffuf_timeout = int(1800 if self.full_power else (ffuf_cfg.get("timeout_seconds", 600) or 600))
        self.ffuf_threads = int(50 if self.full_power else (ffuf_cfg.get("threads", 20) or 20))
        self.ffuf_rate = int(100 if self.full_power else (ffuf_cfg.get("rate", 35) or 35))
        # P2/seguridad: ffuf NUNCA debe quedar sin tope. Una wordlist ilimitada
        # (1.6M en --full) no cabe en el timeout y, a 100 req/s, llega a tumbar el
        # objetivo (OOM). 0/ilimitado se mapea a un tope absoluto que sí termina.
        requested_ffuf_max_words = int(ffuf_cfg.get("max_words", self.DEFAULT_MIN_WORDLIST_ENTRIES) or 0)
        if self.full_power:
            self.ffuf_max_words = self.FFUF_FULL_MAX_WORDS
        elif requested_ffuf_max_words <= 0:
            self.ffuf_max_words = self.FFUF_FULL_MAX_WORDS
        else:
            self.ffuf_max_words = min(
                self.FFUF_FULL_MAX_WORDS,
                max(self.DEFAULT_MIN_WORDLIST_ENTRIES, requested_ffuf_max_words),
            )
        self.whatweb_timeout = int(whatweb_cfg.get("timeout_seconds", 90) or 90)
        self.subfinder_timeout = int(subfinder_cfg.get("timeout_seconds", 180) or 180)
        self.wafw00f_timeout = int(300 if self.full_power else (wafw00f_cfg.get("timeout_seconds", 180) or 180))
        self.katana_timeout = max(15, min(int(katana_cfg.get("timeout_seconds", 90) or 90), 300))
        # F-01: navegador headless de Katana para SPAs. Opt-in: requiere un Chrome
        # instalado; si falta, Katana fallaria, por eso por defecto esta en false.
        self.katana_headless = bool(katana_cfg.get("headless", False))
        self.httpx_timeout = max(10, min(int(httpx_cfg.get("timeout_seconds", 30) or 30), 120))
        self.zap_host = str(zap_cfg.get("host", "127.0.0.1") or "127.0.0.1")
        self.zap_port = int(zap_cfg.get("port", 8090) or 8090)
        self.zap_api_url = str(zap_cfg.get("api_url") or f"http://{self.zap_host}:{self.zap_port}").rstrip("/")
        self.zap_api_key = os.environ.get("SCAN_TITAN_ZAP_API_KEY", str(zap_cfg.get("api_key", "") or ""))
        self.zap_mode = str(
            getattr(args, "zap_mode", None)
            or ("active" if self.full_power else zap_cfg.get("mode", "baseline"))
            or "baseline"
        ).lower()
        if self.zap_mode not in {"passive", "baseline", "active"}:
            self.zap_mode = "baseline"
        self.zap_start_daemon = self._bool_config(zap_cfg.get("start_daemon", True))
        self.zap_shutdown_after_scan = self._bool_config(zap_cfg.get("shutdown_after_scan", True))
        self.zap_timeout = self._timeout_value(
            7200 if self.full_power else zap_cfg.get("timeout_seconds", 3600),
            3600,
        )
        self.zap_startup_timeout = int(180 if self.full_power else (zap_cfg.get("startup_timeout_seconds", 90) or 90))
        self.zap_spider_timeout = self._timeout_value(
            1200 if self.full_power else zap_cfg.get("spider_timeout_seconds", 600),
            600,
        )
        self.zap_passive_timeout = self._timeout_value(
            1200 if self.full_power else zap_cfg.get("passive_timeout_seconds", 600),
            600,
        )
        self.zap_active_timeout = self._timeout_value(
            3600 if self.full_power else zap_cfg.get("active_timeout_seconds", 1800),
            1800,
        )
        # The active scan keeps running past active_timeout_seconds while it is
        # still progressing (status or requests), up to active_max_seconds; the
        # progress watchdog stops it only when it is really stalled.
        self.zap_active_max_timeout = max(self.zap_active_timeout, self._timeout_value(
            7200 if self.full_power else zap_cfg.get("active_max_seconds", 3600), 3600) or 0)
        self.zap_threads_per_host = max(1, min(int(zap_cfg.get("threads_per_host", 6 if self.full_power else 4) or 4), 10))
        self.zap_max_rule_minutes = max(0, int(zap_cfg.get("max_rule_minutes", 15 if self.full_power else 8) or 0))
        self.zap_max_seed_urls = int(500 if self.full_power else (zap_cfg.get("max_seed_urls", 160) or 160))
        self.zap_max_alerts = int(
            max(4000, int(zap_cfg.get("max_alerts", 2000) or 2000)) if self.full_power
            else (zap_cfg.get("max_alerts", 2000) or 2000)
        )
        self.zap_max_children = int(120 if self.full_power else (zap_cfg.get("max_children", 40) or 40))
        # AJAX spider drives a headless browser so SPA routes rendered by
        # JavaScript reach the site tree before the active scan.
        self.zap_ajax_spider = self._bool_config(zap_cfg.get("ajax_spider", True))
        self.zap_ajax_spider_browser = str(zap_cfg.get("ajax_spider_browser", "firefox-headless") or "firefox-headless")
        # Fonts, icons and binaries are excluded from the active scan: the DOM XSS
        # rule opens them in a real browser, which saves them to Downloads.
        self.zap_exclude_static_assets = self._bool_config(zap_cfg.get("exclude_static_assets", True))
        self.zap_ajax_spider_timeout = max(30, int(
            600 if self.full_power else (zap_cfg.get("ajax_spider_timeout_seconds", 240) or 240)))
        self.zap_import_api_definitions = self._bool_config(zap_cfg.get("import_api_definitions", True))
        self.module_timeout = self._timeout_value(
            args.module_timeout,
            3600 if self.full_power else scan_cfg.get("module_timeout_seconds", 900),
        )
        self.skip_external = bool(args.skip_external or self.policy.skip_external)
        self.allow_cloud_ssrf = self.policy.allow_cloud_ssrf
        self.config_data = config_data
        retention_cfg = config_data.get("retention", {})
        self.retention = retention_cfg if isinstance(retention_cfg, dict) else {}
        knowledge_cfg = config_data.get("knowledge_base", {})
        if not isinstance(knowledge_cfg, dict):
            knowledge_cfg = {}
        self.knowledge_enabled = self._bool_config(knowledge_cfg.get("enabled", True))
        self.knowledge_path = self._path_config(knowledge_cfg.get("path"), KNOWLEDGE_FILE)
        self.knowledge_min_score = float(knowledge_cfg.get("min_score", 5.0) or 5.0)
        reporting_cfg = config_data.get("reporting", {}) if isinstance(config_data.get("reporting"), dict) else {}
        self.external_reports_dir = self._path_config(
            reporting_cfg.get("external_reports_dir"),
            REPORTS_DIR / "external reports",
        )
        self.report_min_severity = "Info" if self.full_power else normalize_severity(reporting_cfg.get("min_severity", "Low"))
        self.include_recon_info_findings = (
            True if self.full_power else self._bool_config(reporting_cfg.get("include_recon_info_findings", False))
        )
        self.include_pipeline_findings = (
            True if self.full_power else self._bool_config(reporting_cfg.get("include_pipeline_findings", False))
        )
        technical_cfg = reporting_cfg.get("technical_detail", {})
        self.technical_detail = TechnicalDetailOptions.from_config(technical_cfg, BASE_DIR, REPORTS_DIR)
        self.audit_id_argument = str(getattr(args, "audit_id", "") or "").strip()
        self.audit_id_automatic = False

    @classmethod
    def _merge_config(cls, base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
        merged = dict(base)
        for key, value in override.items():
            if isinstance(value, dict) and isinstance(merged.get(key), dict):
                merged[key] = cls._merge_config(merged[key], value)
            else:
                merged[key] = value
        return merged

    def _load_yaml(self, path: Path) -> dict[str, Any]:
        if not path.exists():
            return {}
        if not YAML_AVAILABLE:
            raise ValueError("PyYAML is required to read an existing configuration file")
        try:
            with path.open("r", encoding="utf-8") as handle:
                data = yaml.safe_load(handle)
            if data is None:
                return {}
            if not isinstance(data, dict):
                raise ValueError("Configuration root must be a mapping")
            return data
        except Exception:
            # Do not fall back to permissive defaults or echo credential-bearing YAML.
            raise ValueError(f"Invalid configuration file: {path.name}") from None

    def _bool_config(self, value: Any) -> bool:
        if isinstance(value, str):
            return value.strip().lower() in {"1", "true", "yes", "on", "enabled"}
        return bool(value)

    def _timeout_value(self, value: Any, default: Any = 1) -> int:
        raw = default if value in (None, "") else value
        try:
            parsed = int(raw)
            return parsed if parsed > 0 else max(1, int(default or 1))
        except (TypeError, ValueError):
            try:
                return max(1, int(default or 1))
            except (TypeError, ValueError):
                return 1

    def _int_map(self, value: Any, minimum: int = 1) -> dict[str, int]:
        if not isinstance(value, dict):
            return {}
        out: dict[str, int] = {}
        for key, raw in value.items():
            try:
                if int(raw) >= minimum:
                    out[str(key).strip().lower()] = max(minimum, int(raw))
            except (TypeError, ValueError):
                continue
        return out

    def _string_set(self, value: Any) -> set[str]:
        if isinstance(value, str):
            value = [item.strip() for item in value.split(",")]
        if not isinstance(value, list):
            return set()
        return {str(item).strip().lower() for item in value if str(item).strip()}

    def _path_config(self, value: Any, default: Path) -> Path:
        if not value:
            return default
        path = Path(str(value))
        if not path.is_absolute():
            path = BASE_DIR / path
        return path

    def module_test_budget(self, module_name: str) -> int:
        normalized = str(module_name or "").strip().lower()
        budget = max(1, int(self.module_test_budgets.get(normalized, self.max_tests_per_module)))
        if self.policy.profile == "deep" and normalized in self.WORDLIST_HEAVY_MODULES:
            budget = max(self.DEFAULT_MIN_WORDLIST_TESTS, budget)
        # P2: techo absoluto (incluido --full) para los módulos de inyección activa
        # que, al ser secuenciales con jitter, se dispararían a horas con 50000.
        ceiling = self.FULL_MODULE_BUDGET_CEILINGS.get(normalized)
        if ceiling is not None:
            budget = min(budget, ceiling)
        return budget

    def module_timeout_for(self, module_name: str) -> int:
        normalized = str(module_name or "").strip().lower()
        return max(1, int(self.module_timeout_overrides.get(normalized, self.module_timeout)))

    def apply_module_throttle(self, module_name: str, limits: ScanLimits) -> dict[str, Any]:
        normalized = str(module_name or "").strip().lower()
        if normalized in self.PAYLOAD_JITTER_MODULES:
            limits.delay_seconds = self.payload_delay_seconds
            limits.jitter_min_seconds = self.payload_jitter_min_seconds
            limits.jitter_max_seconds = self.payload_jitter_max_seconds
            limits.throttle_batch_size = self.payload_throttle_batch_size
            mode = "payload"
        elif normalized in self.ROUTE_JITTER_MODULES:
            limits.delay_seconds = self.route_delay_seconds
            limits.jitter_min_seconds = self.route_jitter_min_seconds
            limits.jitter_max_seconds = self.route_jitter_max_seconds
            limits.throttle_batch_size = self.route_throttle_batch_size
            mode = "rutas"
        else:
            limits.delay_seconds = self.delay_seconds
            limits.jitter_min_seconds = self.jitter_min_seconds
            limits.jitter_max_seconds = self.jitter_max_seconds
            limits.throttle_batch_size = self.throttle_batch_size
            mode = "general"
        override = self.module_throttle_overrides.get(normalized, {})
        if isinstance(override, dict):
            limits.delay_seconds = float(override.get("delay_seconds", limits.delay_seconds) or 0.0)
            limits.jitter_min_seconds = float(override.get("jitter_min_seconds", limits.jitter_min_seconds) or 0.0)
            limits.jitter_max_seconds = float(override.get("jitter_max_seconds", limits.jitter_max_seconds) or 0.0)
            limits.throttle_batch_size = int(override.get("throttle_batch_size", limits.throttle_batch_size) or 1)
            if limits.jitter_max_seconds < limits.jitter_min_seconds:
                limits.jitter_max_seconds = limits.jitter_min_seconds
            mode = f"{mode}/ajuste-{normalized}"
        return {
            "mode": mode,
            "batch_size": max(1, int(limits.throttle_batch_size or 1)),
            "delay": round(float(limits.delay_seconds or 0.0), 3),
            "jitter_min": round(float(limits.jitter_min_seconds or 0.0), 3),
            "jitter_max": round(float(limits.jitter_max_seconds or 0.0), 3),
        }

    def external_profile_enabled(self, tool: str, profile: str) -> bool:
        selected = self.nmap_profiles if tool == "nmap" else self.nuclei_profiles
        return not selected or profile.lower() in selected

    def external_profile_timeout(self, tool: str, profile: str, fallback: int) -> int:
        if tool == "nuclei" and self.nuclei_timeout_override:
            return max(0, int(self.nuclei_timeout))
        timeouts = self.nmap_profile_timeouts if tool == "nmap" else self.nuclei_profile_timeouts
        minimum = 1 if tool == "nmap" else 0
        try:
            return max(minimum, int(timeouts.get(profile.lower(), fallback)))
        except (TypeError, ValueError):
            return max(minimum, int(fallback or 0))

    def ensure_audit_id(self) -> str:
        if not self.technical_detail.enabled:
            return ""
        context_path = self.technical_detail.output_dir / ".state" / "audit_context.json"
        legacy_context_path = self.technical_detail.output_dir / "audit_context.json"
        explicit_candidate = (
            self.audit_id_argument
            or self.technical_detail.audit_id
            or os.environ.get("SCAN_TITAN_AUDIT_ID", "")
        )
        saved_candidate = ""
        readable_context_path = context_path if context_path.exists() else legacy_context_path
        if readable_context_path.exists():
            try:
                saved = json.loads(readable_context_path.read_text(encoding="utf-8"))
                saved_candidate = str(saved.get("audit_id") or "") if isinstance(saved, dict) else ""
            except Exception:
                saved_candidate = ""
        candidate = str(explicit_candidate or "").strip()
        self.audit_id_automatic = not bool(candidate)
        if not candidate:
            normalized_saved = re.sub(r"[^A-Za-z0-9]+", "", saved_candidate).upper()[:64]
            if re.fullmatch(r"ST0[A-Z0-9]{1,61}", normalized_saved):
                candidate = normalized_saved
            else:
                candidate = f"ST0{datetime.now().strftime('%y%m%d%H%M')}{uuid.uuid4().hex[:4].upper()}"
        normalized = re.sub(r"[^A-Za-z0-9]+", "", candidate).upper()[:64]
        if not normalized.startswith("ST0"):
            normalized = f"ST0{normalized}"[:64]
        if len(normalized) < 4:
            normalized = f"ST0{datetime.now().strftime('%y%m%d%H%M')}{uuid.uuid4().hex[:4].upper()}"
        self.technical_detail.audit_id = normalized
        context_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = context_path.with_suffix(".tmp")
        temporary.write_text(
            json.dumps(
                {
                    "schema": "scan_titan_audit_context_v2",
                    "audit_id": normalized,
                    "automatic": self.audit_id_automatic,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        temporary.replace(context_path)
        legacy_context_path.unlink(missing_ok=True)
        return normalized


class TargetLoader:
    def __init__(self, config: RuntimeConfig) -> None:
        self.config = config

    def load(self) -> list[Target]:
        raw = [self.config.target] if self.config.target else []
        if not raw:
            raw.extend(self._read_target_file(self.config.targets_file))
            raw.extend(self._read_targets_dir(self.config.targets_dir))
        targets: list[Target] = []
        seen: set[str] = set()
        for item in raw:
            normalized = self._normalize(str(item))
            if not normalized:
                continue
            key = normalized.url.lower()
            if key in seen:
                continue
            seen.add(key)
            targets.append(normalized)
        return targets

    def _read_target_file(self, path: Path) -> list[str]:
        if not path.exists():
            return []
        try:
            return [
                line.strip()
                for line in path.read_text(encoding="utf-8", errors="ignore").splitlines()
                if line.strip() and not line.strip().startswith("#")
            ]
        except Exception as exc:
            Console.warn(f"Could not read {path}: {exc}")
            return []

    def _read_targets_dir(self, path: Path) -> list[str]:
        if not path.exists():
            return []
        out: list[str] = []
        for file_path in sorted(path.rglob("*")):
            if file_path.is_file() and file_path.suffix.lower() in {".txt", ".lst", ".list", ".csv"}:
                out.extend(self._read_target_file(file_path))
        return out

    def _normalize(self, raw: str) -> Target | None:
        raw = raw.strip()
        if not raw:
            return None
        if not raw.startswith(("http://", "https://")):
            host_candidate = raw.split("/", 1)[0].split(":", 1)[0].strip("[]")
            scheme = "http://" if self._is_ip(host_candidate) else "https://"
            raw = scheme + raw
        try:
            parsed = urllib.parse.urlparse(raw)
            host = parsed.hostname or ""
            if not host:
                raise ValueError("missing host")
            clean_url = parsed._replace(fragment="").geturl()
            is_ip = self._is_ip(host)
            ip = host if is_ip else socket.gethostbyname(host)
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            return Target(raw=raw, url=clean_url, host=host, ip=ip, scheme=parsed.scheme, port=port, is_ip=is_ip)
        except Exception as exc:
            Console.error(f"Invalid target {raw}: {exc}")
            return None

    def _is_ip(self, value: str) -> bool:
        try:
            ipaddress.ip_address(value)
            return True
        except ValueError:
            return False


class WordlistLoader:
    FILES = {
        "403bypass": "403bypass.txt",
        "command_injection": "command_injection.txt",
        "lfi": "lfi.txt",
        "passwords": "passwords.txt",
        "rutas": "rutas.txt",
        "sqli": "sqli.txt",
        "ssrf": "ssrf.txt",
        "ssti": "ssti.txt",
        "subdomains": "subdomains.txt",
        "users": "users.txt",
        "xss": "xss.txt",
    }
    IGNORED_STEMS = {"xss_payloads"}  # Legacy duplicate; xss.txt is canonical.
    ALIASES = {
        "directories": "rutas",
        "directory": "rutas",
        "paths": "rutas",
        "cmdi": "command_injection",
        "command": "command_injection",
    }
    LFI_TOKEN_MAP = {
        "{TRAV}": "../",
        "{BTRAV}": "..\\",
        "{ENC_TRAV}": "..%2f",
        "{ENC_BTRAV}": "..%5c",
        "{DENC_TRAV}": "%252e%252e%252f",
        "{LNX_A}": "/etc/passwd",
        "{LNX_B}": "/etc/shadow",
        "{LNX_C}": "/etc/hosts",
        "{LNX_D}": "/etc/issue",
        "{LNX_E}": "/etc/resolv.conf",
        "{REL_A}": "etc/passwd",
        "{REL_B}": "etc/shadow",
        "{REL_C}": "etc/hosts",
        "{REL_D}": "etc/issue",
        "{REL_E}": "etc/resolv.conf",
        "{REL_PROC_A}": "proc/self/environ",
        "{REL_PROC_B}": "proc/self/cmdline",
        "{REL_PROC_C}": "proc/version",
        "{REL_WIN_A}": "windows/win.ini",
        "{REL_WIN_B}": "boot.ini",
        "{REL_WIN_C}": "windows/system32/drivers/etc/hosts",
        "{PROC_A}": "/proc/self/environ",
        "{PROC_B}": "/proc/self/cmdline",
        "{PROC_C}": "/proc/version",
        "{PHP_A}": "php://filter/convert.base64-encode/resource=",
        "{PHP_B}": "php://input",
        "{PHP_C}": "expect://id",
        "{APP_ENV}": ".env",
        "{APP_WEB}": "web.config",
        "{APP_WP}": "wp-config.php",
        "{APP_CFG}": "config.php",
        "{APP_PROPS}": "application.properties",
        "{APP_YML}": "application.yml",
        "{APP_JSON}": "appsettings.json",
        "{APP_XML}": "WEB-INF/web.xml",
        "{WIN_A}": "C:\\Windows\\win.ini",
        "{WIN_B}": "C:\\boot.ini",
        "{WIN_C}": "C:\\Windows\\System32\\drivers\\etc\\hosts",
    }

    def __init__(self, root: Path, max_entries: int) -> None:
        self.root = root
        self.max_entries = max_entries

    def load(self, *, verbose: bool = False) -> dict[str, list[str]]:
        data: dict[str, list[str]] = {}
        for key, filename in self.FILES.items():
            data[key] = self._load_file(self.root / filename, key)
            if verbose:
                Console.step(f"wordlist {key:<18}: {len(data[key])} entradas reales cargadas")
        for path in sorted(self.root.glob("*.txt")):
            key = path.stem.strip().lower().replace("-", "_")
            if key not in data and key not in self.IGNORED_STEMS:
                data[key] = self._load_file(path, key)
                if verbose:
                    Console.step(f"wordlist {key:<18}: {len(data[key])} entradas reales cargadas")
        for alias, canonical in self.ALIASES.items():
            if canonical in data and alias not in data:
                data[alias] = data[canonical]
        return data

    def _load_file(self, path: Path, key: str = "") -> list[str]:
        if not path.exists():
            return []
        values: list[str] = []
        seen: set[str] = set()
        try:
            with path.open("r", encoding="utf-8", errors="ignore") as handle:
                for line in handle:
                    clean = re.sub(r"[\x00-\x1f\x7f]", "", line).strip()
                    if not clean or clean.startswith("#"):
                        continue
                    value = self._decode_wordlist_entry(key, clean).strip()
                    dedupe_key = value.casefold()
                    if not value or dedupe_key in seen:
                        continue
                    seen.add(dedupe_key)
                    values.append(value)
                    if self.max_entries > 0 and len(values) >= self.max_entries:
                        break
        except Exception as exc:
            Console.warn(f"Wordlist omitida {path}: {exc}")
        return values

    def _decode_wordlist_entry(self, key: str, value: str) -> str:
        if key != "lfi":
            return value
        decoded = value
        for token, replacement in self.LFI_TOKEN_MAP.items():
            decoded = decoded.replace(token, replacement)
        depth_match = re.search(r"\{DEPTH:(\d+)\}", decoded)
        if depth_match:
            depth = max(1, min(int(depth_match.group(1)), 12))
            decoded = decoded.replace(depth_match.group(0), "../" * depth)
        bdepth_match = re.search(r"\{BDEPTH:(\d+)\}", decoded)
        if bdepth_match:
            depth = max(1, min(int(bdepth_match.group(1)), 12))
            decoded = decoded.replace(bdepth_match.group(0), "..\\" * depth)
        return decoded



def decode_tool_bytes(payload: bytes) -> str:
    """Decode tool output without mojibake: UTF-8 first, then Windows-1252.

    ZAP on Windows may answer in the platform code page without declaring a
    charset; decoding that as UTF-8 with errors="replace" stored titles such as
    "Exploraci�n de Directorios" and broke deduplication.
    """
    for encoding in ("utf-8", "cp1252"):
        try:
            return payload.decode(encoding)
        except UnicodeDecodeError:
            continue
    return payload.decode("utf-8", errors="replace")


class StateStore:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.data = self._load()

    def _load(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"schema": 3, "findings": {}}
        try:
            with self.path.open("r", encoding="utf-8") as handle:
                data = json.load(handle)
            if isinstance(data, dict) and isinstance(data.get("findings"), dict):
                data["schema"] = 3
                for record in data["findings"].values():
                    if not isinstance(record, dict):
                        continue
                    if record.get("owasp") or record.get("cwe") or normalize_severity(record.get("severity", "Info")) != "Info":
                        record["owasp"] = normalize_owasp_2025(
                            record.get("owasp", ""),
                            cwe=record.get("cwe", ""),
                            category=record.get("category", ""),
                            title=record.get("title", ""),
                            evidence=record.get("last_evidence", ""),
                        )
                data["findings"] = self._migrate_records(data["findings"])
                return data
        except Exception as exc:
            Console.warn(f"State ignored: {exc}")
        return {"schema": 3, "findings": {}}

    def _migrate_records(self, records: dict[str, Any]) -> dict[str, Any]:
        migrated: dict[str, dict[str, Any]] = {}
        for raw_record in records.values():
            if not isinstance(raw_record, dict):
                continue
            record = dict(raw_record)
            asset = str(record.get("asset") or record.get("target") or "").strip()
            record["asset"] = asset
            # Recompute identity with the current, language-independent families
            # so ES/EN variants of one vulnerability collapse into one record.
            view = {**record, "url": record.get("url") or record.get("last_url", "")}
            legacy_id = str(record.get("canonical_id") or "")
            record["canonical_id"] = canonical_vulnerability_id(view)
            record["rule_id"] = canonical_vulnerability_family(view)
            if legacy_id and legacy_id != record["canonical_id"]:
                record["legacy_ids"] = list(dict.fromkeys([*(record.get("legacy_ids") or []), legacy_id]))
            sources = record.get("correlated_sources") or [record.get("source")]
            if isinstance(sources, str):
                sources = [item.strip() for item in sources.split(",")]
            guidance = finding_guidance(str(record.get("rule_id") or ""))
            if guidance:
                record["cwe"] = guidance.get("cwe", record.get("cwe", ""))
                record["impact"] = guidance.get("impact", record.get("impact", ""))
                record["remediation"] = record["recommendation"] = guidance.get("remediation", record.get("remediation", ""))
                record["owasp"] = normalize_owasp_2025("", cwe=record["cwe"], category=record.get("category", ""),
                                                       title=record.get("title", ""))
            command = str(record.get("manual_command") or "")
            catalog = verification_catalog()
            passive_family = any(record.get("rule_id") in catalog.get(key, {})
                                 for key in ("header_checks", "cookie_checks", "nmap_checks"))
            if (re.search(r'--script "(?:%s)"' % "|".join(map(re.escape, NMAP_PSEUDO_SOURCES)), command)
                    or '-id "ldap-anonymous-login-detect"' in command
                    or (passive_family and not command.startswith(("$r = curl.exe", "nmap ")))):
                # Commands saved before the fix passed a Scan Titan label to --script and Nmap aborted.
                record["manual_command"] = build_manual_command(SimpleNamespace(
                    url=record.get("last_url", ""), target=record.get("target", ""), endpoint=record.get("endpoint", ""),
                    method="", param="", payload="", title=record.get("title", ""), category=record.get("category", ""),
                    source=record.get("source", ""), evidence=record.get("last_evidence", "")))
            record["correlated_sources"] = list(dict.fromkeys(str(item) for item in sources if str(item).strip()))
            fingerprint = vulnerability_occurrence_key(record, asset)
            record["fingerprint"] = fingerprint
            current = migrated.get(fingerprint)
            if current is None:
                migrated[fingerprint] = record
                continue
            if str(record.get("last_seen") or "") > str(current.get("last_seen") or ""):
                # The newest observation decides state, wording and proof.
                for key in ("state", "previous_state", "state_changed_at", "title", "last_url", "last_evidence",
                            "validation", "confidence", "evidence_strength", "false_positive_risk", "source",
                            "manual_command", "category"):
                    if key in record:
                        current[key] = record[key]
            current["legacy_ids"] = list(dict.fromkeys([*(current.get("legacy_ids") or []),
                                                         *(record.get("legacy_ids") or [])]))
            current["first_seen"] = min(
                value for value in [str(current.get("first_seen") or ""), str(record.get("first_seen") or "")] if value
            ) if current.get("first_seen") or record.get("first_seen") else ""
            current["last_seen"] = max(
                value for value in [str(current.get("last_seen") or ""), str(record.get("last_seen") or "")] if value
            ) if current.get("last_seen") or record.get("last_seen") else ""
            current["occurrences"] = max(int(current.get("occurrences") or 1), int(record.get("occurrences") or 1))
            current["correlated_sources"] = list(
                dict.fromkeys([*(current.get("correlated_sources") or []), *(record.get("correlated_sources") or [])])
            )
            if SEVERITY_ORDER.get(normalize_severity(record.get("severity", "Info")), 99) < SEVERITY_ORDER.get(
                normalize_severity(current.get("severity", "Info")), 99
            ):
                current["severity"] = normalize_severity(record.get("severity", "Info"))
            if len(str(record.get("last_evidence") or "")) > len(str(current.get("last_evidence") or "")):
                current["last_evidence"] = record.get("last_evidence")
        return migrated

    @staticmethod
    def _record_sources(record: dict[str, Any]) -> set[str]:
        values = record.get("correlated_sources") or [record.get("source")]
        if isinstance(values, str):
            values = values.split(",")
        return {str(item).split(":", 1)[0].strip().lower() for item in values if str(item or "").strip()}

    def enrich(self, findings: list[Finding], scanned_target: str, timestamp: str,
               *, complete: bool = True, completed_sources: set[str] | None = None) -> list[Finding]:
        """Merge findings into the state.

        A previous ACTIVE finding that is absent now becomes NOT_SEEN when the
        whole scan completed or, for partial scans, when every module/tool that
        produced it ran to completion in this scan (it had the chance to see it
        again). Before, any timeout anywhere kept stale findings ACTIVE forever.
        """
        completed_sources = {item.lower() for item in (completed_sources or set())}
        for finding in findings:
            finding.refresh_identity(finding.asset or scanned_target)
        unique = {finding.fingerprint: finding for finding in findings}
        records = self.data.setdefault("findings", {})
        for fingerprint, finding in unique.items():
            record = records.get(fingerprint, {})
            previous_state = str(record.get("state") or "").upper()
            is_regression = previous_state == "NOT_SEEN"
            first_seen = record.get("first_seen") or timestamp
            occurrences = int(record.get("occurrences") or 0) + 1
            finding.first_seen = first_seen
            finding.last_seen = timestamp
            finding.occurrences = occurrences
            finding.state = "ACTIVE"
            finding.evidence_artifact = finding.evidence_artifact or record.get("evidence_artifact", "")
            finding.console_artifact = finding.console_artifact or record.get("console_artifact", "")
            finding.browser_artifact = finding.browser_artifact or record.get("browser_artifact", "")
            records[fingerprint] = {
                "target": finding.target,
                "asset": finding.asset or scanned_target,
                "canonical_id": finding.canonical_id,
                "rule_id": canonical_vulnerability_family(finding),
                "correlated_sources": finding.correlated_sources,
                "category": finding.category,
                "severity": finding.severity,
                "title": finding.title,
                "fingerprint": fingerprint,
                "first_seen": first_seen,
                "last_seen": timestamp,
                "occurrences": occurrences,
                "state": "ACTIVE",
                "previous_state": previous_state or "NEW",
                "state_changed_at": timestamp if previous_state != "ACTIVE" else record.get("state_changed_at", ""),
                "reappeared_at": timestamp if is_regression else record.get("reappeared_at", ""),
                "regression_count": int(record.get("regression_count") or 0) + (1 if is_regression else 0),
                "last_url": finding.url,
                "last_evidence": clean_text(finding.evidence, 1000),
                "confidence": finding.confidence,
                "evidence_strength": finding.evidence_strength,
                "false_positive_risk": finding.false_positive_risk,
                "cwe": finding.cwe,
                "owasp": finding.owasp,
                "cvss": finding.cvss,
                "impact": finding.impact,
                "remediation": finding.remediation,
                "recommendation": finding.recommendation,
                "manual_command": finding.manual_command,
                "validation": finding.validation,
                "param": finding.param,
                "method": finding.method,
                "endpoint": finding.endpoint,
                "source": finding.source,
                "evidence_artifact": finding.evidence_artifact or record.get("evidence_artifact", ""),
                "console_artifact": finding.console_artifact or record.get("console_artifact", ""),
                "browser_artifact": finding.browser_artifact or record.get("browser_artifact", ""),
                "updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            }
        for fingerprint, record in records.items():
            if record.get("target") != scanned_target or fingerprint in unique or record.get("state") != "ACTIVE":
                continue
            sources = self._record_sources(record)
            if complete or (sources and sources <= completed_sources):
                record["previous_state"] = "ACTIVE"
                record["state"] = "NOT_SEEN"
                record["state_changed_at"] = timestamp
                if not complete:
                    record["retired_by"] = "completed_sources"
        return sorted(
            unique.values(),
            key=lambda item: (SEVERITY_ORDER.get(item.severity, 99), item.category, item.title),
        )

    def active_records(self) -> list[dict[str, Any]]:
        return sorted(
            [r for r in self.data.get("findings", {}).values() if r.get("state") == "ACTIVE"
             and not finding_quality_exclusion(r) and not is_discarded(r)],
            key=lambda r: (
                SEVERITY_ORDER.get(normalize_severity(r.get("severity", "Info")), 99),
                str(r.get("target", "")),
                str(r.get("title", "")),
            ),
        )

    def sync_artifacts(self, findings: list[Finding]) -> None:
        records = self.data.setdefault("findings", {})
        for finding in findings:
            record = records.get(finding.fingerprint)
            if not isinstance(record, dict):
                continue
            if finding.evidence_artifact:
                record["evidence_artifact"] = finding.evidence_artifact
            if finding.console_artifact:
                record["console_artifact"] = finding.console_artifact
            record["confidence"] = finding.confidence
            record["evidence_strength"] = finding.evidence_strength
            record["false_positive_risk"] = finding.false_positive_risk
            record["cwe"] = finding.cwe
            record["owasp"] = finding.owasp
            record["cvss"] = finding.cvss
            record["impact"] = finding.impact
            record["remediation"] = finding.remediation
            record["recommendation"] = finding.recommendation
            record["manual_command"] = finding.manual_command
            record["asset"] = finding.asset
            record["canonical_id"] = finding.canonical_id
            record["correlated_sources"] = finding.correlated_sources
            if finding.browser_artifact:
                record["browser_artifact"] = finding.browser_artifact

    def save(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        with tmp.open("w", encoding="utf-8") as handle:
            json.dump(self.data, handle, indent=2, ensure_ascii=False)
        tmp.replace(self.path)


class ReportWriter:
    def __init__(self, report_dir: Path, history_dir: Path) -> None:
        self.report_dir = report_dir
        self.history_dir = history_dir
        self.report_dir.mkdir(parents=True, exist_ok=True)
        self.history_dir.mkdir(parents=True, exist_ok=True)

    def write_target_report(self, target: Target, findings: list[Finding], timestamp: str,
                            coverage: dict[str, Any] | None = None) -> Path:
        path = self.report_dir / f"{self._slug(target.display)}_{timestamp.split()[0]}.txt"
        counts = Counter(finding.severity for finding in findings)
        with path.open("w", encoding="utf-8") as handle:
            handle.write(f"{HEADER_SEPARATOR}\n")
            handle.write(f"  {SCAN_VERSION} - AUDITORIA INTEGRAL DE SEGURIDAD\n")
            handle.write(f"  Objetivo: {target.display}\n")
            handle.write(f"  Fecha:    {timestamp}\n")
            handle.write(f"  Total:    {len(findings)} hallazgos\n")
            if coverage:
                handle.write(f"  Ejecucion: {coverage.get('execution_state', 'unknown')}\n")
                handle.write(f"  Cobertura: {coverage.get('evidence_file', '')}\n")
            handle.write(f"{HEADER_SEPARATOR}\n\n")
            handle.write("RESUMEN:\n")
            for severity in ("Critical", "High", "Medium", "Low", "Info"):
                handle.write(f"  {severity_label_es(severity):<10}: {counts.get(severity, 0)}\n")
            handle.write(f"\n{REPORT_SEPARATOR}\n\n")
            for index, finding in enumerate(findings, start=1):
                handle.write(
                    f"[{index:03d}] [{severity_label_es(finding.severity).upper():<8}] "
                    f"{translate_visible_text(finding.title)}\n"
                )
                for line in finding.report_lines():
                    handle.write(f"{line}\n")
                handle.write(f"{REPORT_SEPARATOR}\n")
        self.write_target_json_report(target, findings, timestamp, coverage)
        return path

    def write_target_json_report(self, target: Target, findings: list[Finding], timestamp: str,
                                coverage: dict[str, Any] | None = None) -> Path:
        path = self.report_dir / f"{self._slug(target.display)}_{timestamp.split()[0]}.json"
        counts = Counter(finding.severity for finding in findings)
        payload = {
            "schema": "scan_titan_target_report_v1",
            "scanner": SCAN_VERSION,
            "target": target.display,
            "url": target.url,
            "ip": target.ip,
            "date": timestamp,
            "summary": {severity: counts.get(severity, 0) for severity in ("Critical", "High", "Medium", "Low", "Info")},
            "total_findings": len(findings),
            "coverage": coverage or {},
            "findings": [self._finding_to_dict(index, finding) for index, finding in enumerate(findings, start=1)],
        }
        with path.open("w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, ensure_ascii=False)
        return path

    def _finding_to_dict(self, index: int, finding: Finding) -> dict[str, Any]:
        return {
            "index": index,
            "severity": finding.severity,
            "title": finding.title,
            "category": finding.category,
            "target": finding.target,
            "asset": finding.asset,
            "canonical_id": finding.canonical_id,
            "correlated_sources": finding.correlated_sources,
            "url": finding.url,
            "endpoint": finding.endpoint,
            "param": finding.param,
            "method": finding.method,
            "payload": finding.payload,
            "http": finding.status,
            "size": finding.size,
            "time": finding.elapsed,
            "evidence": finding.evidence,
            "source": finding.source,
            "confidence": finding.confidence,
            "evidence_strength": finding.evidence_strength,
            "false_positive_risk": finding.false_positive_risk,
            "cwe": finding.cwe,
            "owasp": finding.owasp,
            "cvss": finding.cvss,
            "impact": finding.impact,
            "remediation": finding.remediation or finding.recommendation,
            "manual_command": finding.manual_command,
            "first_seen": finding.first_seen,
            "last_seen": finding.last_seen,
            "occurrences": finding.occurrences,
            "state": finding.state,
            "fingerprint": finding.fingerprint,
            "evidence_artifact": finding.evidence_artifact,
            "console_artifact": finding.console_artifact,
            "browser_artifact": finding.browser_artifact,
            "details": finding.details,
            "validation": finding.validation,
        }

    def write_history(self, results: list[dict[str, Any]], timestamp: str) -> Path:
        path = self.history_dir / f"SCAN_TITAN_HISTORY_{timestamp.split()[0]}.txt"
        total = sum(len(item["findings"]) for item in results)
        counts: Counter[str] = Counter()
        for item in results:
            counts.update(f.severity for f in item["findings"])
        mode = "a" if path.exists() else "w"
        with path.open(mode, encoding="utf-8") as handle:
            handle.write("\n" + "#" * 72 + "\n")
            handle.write("  REPORTE HISTORICO DE AUDITORIA SCAN TITAN\n")
            handle.write(f"  Fecha de Sesion : {timestamp}\n")
            handle.write(f"  Objetivos       : {len(results)}\n")
            handle.write(f"  Total Hallazgos : {total}\n")
            handle.write("#" * 72 + "\n\n")
            for severity in ("Critical", "High", "Medium", "Low", "Info"):
                handle.write(f"  {severity_label_es(severity):<10}: {counts.get(severity, 0)}\n")
            handle.write("\n")
        return path

    def write_formal_report(self, results: list[dict[str, Any]], timestamp: str) -> Path:
        date_slug = timestamp.split()[0]
        output = self.report_dir / f"Formal_Audit_Report_{date_slug}.html"
        latest = self.report_dir / "Formal_Audit_Report_Latest.html"
        findings = self._flatten_findings(results)
        counts = Counter(finding.severity for finding in findings)
        targets = [item["target"] for item in results if item.get("target")]
        critical_high = counts.get("Critical", 0) + counts.get("High", 0)
        executive_note = (
            "La ejecución identificó hallazgos críticos o altos que requieren priorización inmediata."
            if critical_high
            else "La ejecución no identificó hallazgos críticos o altos en los resultados reportables."
        )
        page = [
            "<!doctype html><html lang='es'><head><meta charset='utf-8'>",
            "<meta name='viewport' content='width=device-width,initial-scale=1'>",
            f"<title>Scan Titan - Informe Formal {html.escape(date_slug)}</title>",
            self._formal_report_style(),
            "</head><body>",
            "<section class='cover'>",
            "<div class='brand'>SCAN TITAN</div>",
            "<h1>Informe Formal de Vulnerabilidades</h1>",
            "<p class='subtitle'>Reporte ejecutivo y técnico generado de forma zero-touch</p>",
            "<dl class='cover-meta'>",
            f"<div><dt>Fecha de ejecución</dt><dd>{html.escape(timestamp)}</dd></div>",
            f"<div><dt>Scanner</dt><dd>{html.escape(SCAN_VERSION)}</dd></div>",
            f"<div><dt>Objetivos evaluados</dt><dd>{len(targets)}</dd></div>",
            f"<div><dt>Hallazgos reportables</dt><dd>{len(findings)}</dd></div>",
            "</dl>",
            "</section>",
            "<main class='report'>",
            "<section class='panel'>",
            "<h2>Resumen Ejecutivo</h2>",
            f"<p>{html.escape(executive_note)}</p>",
            "<div class='kpis'>",
        ]
        for severity in ("Critical", "High", "Medium", "Low", "Info"):
            page.append(
                f"<article class='kpi sev-{severity.lower()}'>"
                f"<span>{html.escape(severity_label_es(severity))}</span><strong>{counts.get(severity, 0)}</strong>"
                "</article>"
            )
        page.extend(
            [
                "</div>",
                "</section>",
                "<section class='panel'>",
                "<h2>Alcance Evaluado</h2>",
                "<table><thead><tr><th>Objetivo</th><th>IP</th><th>URL Base</th><th>Duracion</th><th>Hallazgos</th></tr></thead><tbody>",
            ]
        )
        for item in results:
            target: Target = item["target"]
            target_findings = item.get("findings", [])
            page.append(
                "<tr>"
                f"<td>{html.escape(target.display)}</td>"
                f"<td>{html.escape(target.ip)}</td>"
                f"<td>{html.escape(target.url)}</td>"
                f"<td>{float(item.get('duration', 0.0)):.1f}s</td>"
                f"<td>{len(target_findings)}</td>"
                "</tr>"
            )
        page.extend(["</tbody></table>", "</section>"])
        page.append("<section class='panel page-break'><h2>Detalle de Hallazgos</h2>")
        if not findings:
            page.append("<p>No se encontraron vulnerabilidades reportables en esta ejecución.</p>")
        for index, finding in enumerate(findings, start=1):
            page.append(self._formal_finding_card(index, finding))
        page.extend(
            [
                "</section>",
                "<section class='panel'>",
                "<h2>Archivos Generados</h2>",
                "<ul>",
                "<li>Dashboard de vulnerabilidades: <code>Daily_vulns_report.html</code></li>",
                "<li>Matriz de reconocimiento: <code>Recon_Matrix.xlsx</code></li>",
                "<li>Dashboard de reconocimiento: <code>Recon_Dashboard.html</code></li>",
                "<li>Rutas HTTP 200/403: integradas en <code>Recon_Matrix.xlsx</code></li>",
                "<li>Estado de deduplicación: <code>scan_titan_state.json</code></li>",
                "</ul>",
                "</section>",
                "</main></body></html>",
            ]
        )
        html_text = "\n".join(page)
        output.write_text(html_text, encoding="utf-8")
        latest.write_text(html_text, encoding="utf-8")
        return output

    def _flatten_findings(self, results: list[dict[str, Any]]) -> list[Finding]:
        findings: list[Finding] = []
        for item in results:
            for finding in item.get("findings", []) or []:
                if isinstance(finding, Finding):
                    findings.append(finding)
        return sorted(
            findings,
            key=lambda item: (
                SEVERITY_ORDER.get(item.severity, 99),
                str(item.target),
                str(item.title),
                str(item.url),
            ),
        )

    def _formal_finding_card(self, index: int, finding: Finding) -> str:
        evidence_href = self._artifact_href(finding.evidence_artifact)
        browser_href = self._artifact_href(finding.browser_artifact)
        rows = [
            ("ID", finding.canonical_id or finding.fingerprint[:16]),
            ("Severidad", finding.severity),
            ("CWE", finding.cwe),
            ("OWASP", finding.owasp),
            ("CVSS", finding.cvss),
            ("Confianza", finding.confidence),
            ("Fuerza de Evidencia", finding.evidence_strength),
            ("Riesgo de Falso Positivo", finding.false_positive_risk),
            ("First Seen", finding.first_seen),
            ("Last Seen", finding.last_seen),
            ("Ocurrencias", str(finding.occurrences)),
            ("Fuente", ", ".join(finding.correlated_sources or [finding.source])),
            ("URL", finding.url),
            ("Endpoint", finding.endpoint),
            ("Parámetro", finding.param),
            ("Método", finding.method),
            ("HTTP", finding.status),
            ("Tamaño", finding.size),
            ("Tiempo", finding.elapsed),
        ]
        meta = "".join(
            f"<div><dt>{html.escape(label)}</dt><dd>{html.escape(clean_text(value, 900))}</dd></div>"
            for label, value in rows
            if value not in ("", None)
        )
        artifacts = []
        if evidence_href:
            artifacts.append(f"<a href='{html.escape(evidence_href)}'>Tarjeta PNG de evidencia</a>")
        if browser_href:
            artifacts.append(f"<a href='{html.escape(browser_href)}'>Captura browser del hallazgo</a>")
        artifact_html = (
            "<div class='artifact-links'>" + " ".join(artifacts) + "</div>"
            if artifacts
            else ""
        )
        browser_preview = (
            f"<figure><img src='{html.escape(browser_href)}' alt='Browser evidence'><figcaption>Evidencia browser</figcaption></figure>"
            if browser_href
            else ""
        )
        return (
            f"<article class='finding sev-border-{finding.severity.lower()}'>"
            f"<h3>[{index:03d}] [{html.escape(finding.severity.upper())}] {html.escape(finding.title)}</h3>"
            f"<dl class='finding-grid'>{meta}</dl>"
            f"{self._formal_block('Payload', finding.payload)}"
            f"{self._formal_block('Evidencia Técnica', finding.evidence)}"
            f"{self._formal_block('Impacto', finding.impact)}"
            f"{self._formal_block('Remediación', finding.remediation or finding.recommendation)}"
            f"{self._formal_block('Comando de Validación Manual', finding.manual_command)}"
            f"{artifact_html}{browser_preview}"
            "</article>"
        )

    def _formal_block(self, title: str, value: str) -> str:
        if value in ("", None):
            return ""
        return (
            "<section class='finding-block'>"
            f"<h4>{html.escape(title)}</h4>"
            f"<pre>{html.escape(clean_text(value, 5000))}</pre>"
            "</section>"
        )

    def _artifact_href(self, value: str) -> str:
        if not value:
            return ""
        path = Path(str(value))
        try:
            if path.exists():
                return path.resolve().relative_to(self.report_dir.resolve()).as_posix()
        except Exception:
            pass
        try:
            if path.exists():
                return path.resolve().as_uri()
        except Exception:
            pass
        return ""

    def _formal_report_style(self) -> str:
        return """<style>
:root{--bg:#f5f7fb;--ink:#111827;--muted:#5b6678;--panel:#ffffff;--line:#d9e1ec;--navy:#0b1727;--blue:#1d4ed8;--critical:#991b1b;--high:#dc2626;--medium:#b45309;--low:#0369a1;--info:#475569}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.55 Segoe UI,Arial,sans-serif}code,pre{font-family:Consolas,monospace}.cover{min-height:100vh;background:linear-gradient(135deg,#06111f,#172554);color:white;padding:72px;display:flex;flex-direction:column;justify-content:center}.brand{font-size:15px;letter-spacing:.26em;font-weight:800;color:#67e8f9}.cover h1{font-size:58px;line-height:1.05;margin:18px 0 10px;max-width:880px}.subtitle{font-size:20px;color:#cbd5e1;margin:0 0 44px}.cover-meta{display:grid;grid-template-columns:repeat(4,minmax(160px,1fr));gap:14px;max-width:1050px}.cover-meta div,.kpi,.panel,.finding{border:1px solid var(--line);border-radius:10px;background:var(--panel)}.cover-meta div{background:rgba(255,255,255,.08);border-color:rgba(255,255,255,.2);padding:18px}.cover-meta dt,.finding-grid dt{font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:#94a3b8;font-weight:700}.cover-meta dd,.finding-grid dd{margin:5px 0 0;font-weight:700;overflow-wrap:anywhere}.report{max-width:1280px;margin:0 auto;padding:34px 28px}.panel{padding:24px;margin-bottom:22px;box-shadow:0 8px 24px rgba(15,23,42,.07)}h2{font-size:22px;margin:0 0 14px;color:var(--navy)}.kpis{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:12px}.kpi{padding:16px}.kpi span{display:block;color:var(--muted);font-size:11px;text-transform:uppercase;font-weight:800}.kpi strong{display:block;font-size:32px;margin-top:4px}.sev-critical strong{color:var(--critical)}.sev-high strong{color:var(--high)}.sev-medium strong{color:var(--medium)}.sev-low strong{color:var(--low)}.sev-info strong{color:var(--info)}table{border-collapse:collapse;width:100%;font-size:13px}th,td{border:1px solid var(--line);padding:9px 10px;text-align:left;vertical-align:top}th{background:var(--navy);color:white}.finding{padding:22px;margin:18px 0;border-left-width:7px}.sev-border-critical{border-left-color:var(--critical)}.sev-border-high{border-left-color:var(--high)}.sev-border-medium{border-left-color:var(--medium)}.sev-border-low{border-left-color:var(--low)}.sev-border-info{border-left-color:var(--info)}.finding h3{margin:0 0 16px;font-size:19px}.finding-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;margin:0 0 16px}.finding-grid div{background:#f8fafc;border:1px solid var(--line);border-radius:8px;padding:10px}.finding-block{margin:13px 0}.finding-block h4{margin:0 0 6px;color:var(--blue);font-size:12px;text-transform:uppercase;letter-spacing:.08em}.finding-block pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#0f172a;color:#e2e8f0;border-radius:8px;padding:13px;margin:0;max-height:360px;overflow:auto}.artifact-links{display:flex;flex-wrap:wrap;gap:10px;margin-top:14px}.artifact-links a{display:inline-block;background:var(--blue);color:white;text-decoration:none;padding:9px 12px;border-radius:7px;font-weight:700}figure{margin:16px 0 0;border:1px solid var(--line);border-radius:8px;overflow:hidden;background:#fff}figure img{display:block;width:100%;height:auto;max-height:720px;object-fit:contain}figcaption{padding:8px 10px;color:var(--muted);font-size:12px}.page-break{break-before:page}@media print{body{background:white}.cover{min-height:100vh;-webkit-print-color-adjust:exact;print-color-adjust:exact}.panel,.finding{box-shadow:none;break-inside:avoid}.artifact-links{display:none}.report{padding:20px}.finding-block pre{max-height:none}.cover h1{font-size:48px}}
</style>"""

    def _slug(self, value: str) -> str:
        return re.sub(r"[^A-Za-z0-9._-]+", "_", value) or "target"


class ExternalTools:
    MAX_EXTERNAL_OUTPUT_BYTES = 8 * 1024 * 1024
    MAX_FFUF_RECON_HITS = 10000
    # Zero-touch TCP surface: every well-known port plus the high ports where
    # databases, message brokers, container/orchestration APIs, Java app
    # servers and remote administration commonly listen. --full uses 1-65535.
    NMAP_TCP_PORTS = (
        "1-1024,1080,1099,1433,1434,1521,1583,1723,1883,2000,2049,2121,2181,2222,2375,2376,"
        "2379,2380,2483,2484,3000,3001,3128,3268,3269,3306,3389,3690,4000,4243,4369,4443,"
        "4444,4505,4506,4567,4848,4899,5000,5001,5005,5009,5432,5555,5601,5672,5800,5900,"
        "5901,5984,5985,5986,6000,6001,6379,6443,6666,6667,7000,7001,7002,7070,7071,7199,"
        "7443,7474,7547,7777,8000,8001,8008,8009,8010,8080,8081,8082,8083,8086,8088,8089,"
        "8090,8091,8161,8180,8181,8200,8222,8291,8333,8443,8444,8500,8530,8531,8761,8834,"
        "8880,8888,8983,9000,9001,9042,9043,9060,9080,9090,9091,9092,9100,9160,9200,9300,"
        "9418,9443,9999,10000,10250,10255,10443,11211,15672,16992,16993,27017,27018,28017,"
        "47001,50000,50070,50075,61616"
    )

    def __init__(self, config: RuntimeConfig) -> None:
        self.config = config
        self.external_reports_dir = Path(
            getattr(config, "external_reports_dir", REPORTS_DIR / "external reports")
        )
        self._whatweb_official_cache: dict[str, bool] = {}
        self._zap_lock = asyncio.Lock()
        self._httpx_official_cache: dict[str, bool] = {}
        self._recon_resolver_cache: dict[str, list[str]] = {}
        self._system_dns_servers: list[str] | None = None

    def _external_report_path(self, tool: str, filename: str) -> Path:
        """Return the centralized raw-output path for an external engine."""
        safe_name = Path(str(filename)).name
        if not safe_name:
            raise ValueError(f"Nombre de reporte externo invalido para {tool}")
        self.external_reports_dir.mkdir(parents=True, exist_ok=True)
        return self.external_reports_dir / safe_name

    # P1: catalogo canonico de herramientas integradas. Cada entrada declara el
    # binario por defecto, el flag de politica que la habilita y como se detecta,
    # para que NINGUNA herramienta quede fuera del inventario ni se omita en
    # silencio. 'kind' = subprocess (binario externo) o python (dependencia).
    INTEGRATED_TOOLS: tuple[dict[str, Any], ...] = (
        {"tool": "nmap", "binary": "nmap", "enable_attr": "enable_nmap", "kind": "subprocess",
         "role": "Escaneo de puertos/servicios y scripts NSE."},
        {"tool": "nuclei", "binary": "nuclei", "enable_attr": "enable_nuclei", "kind": "subprocess",
         "role": "Plantillas de CVE/exposiciones."},
        {"tool": "ffuf", "binary": "ffuf", "enable_attr": "enable_ffuf", "kind": "subprocess",
         "role": "Fuzzing de rutas/contenido."},
        {"tool": "whatweb", "binary": "whatweb", "enable_attr": "enable_whatweb", "kind": "subprocess",
         "role": "Fingerprint de tecnologias."},
        {"tool": "subfinder", "binary": "subfinder", "enable_attr": "enable_subfinder", "kind": "subprocess",
         "role": "Enumeracion pasiva de subdominios."},
        {"tool": "wafw00f", "binary": "wafw00f", "enable_attr": "enable_wafw00f", "kind": "subprocess",
         "role": "Deteccion de WAF/CDN."},
        {"tool": "katana", "binary": "katana", "enable_attr": "enable_katana", "kind": "subprocess",
         "role": "Crawler con analisis de JS (SPA)."},
        {"tool": "httpx", "binary": "httpx", "enable_attr": "enable_httpx", "kind": "subprocess",
         "role": "Sondeo HTTP y metadatos."},
        {"tool": "zap", "binary": "zap.bat", "enable_attr": "enable_zap", "kind": "subprocess",
         "role": "DAST pasivo/activo OWASP ZAP."},
        {"tool": "playwright", "binary": "", "enable_attr": "enable_browser", "kind": "python",
         "module": "playwright", "role": "Auditoria de navegador (DOM/XSS cliente)."},
        {"tool": "impacket", "binary": "", "enable_attr": None, "kind": "python",
         "module": "impacket", "role": "Soporte de protocolos SMB/MSRPC en modulos de red."},
    )

    # P1: codigos de estado explicitos pedidos en el mandato.
    STATUS_EXECUTED = "executed"
    STATUS_MISSING = "skipped-missing-binary"
    STATUS_FAILED = "failed-with-error"
    STATUS_DISABLED = "disabled-by-policy"
    STATUS_AVAILABLE = "available-not-run"

    def _tool_binary_source(self, spec: dict[str, Any]) -> str:
        """Ruta/binario detectado, o '' si falta. Cubre subprocess y dependencias python."""
        if spec["kind"] == "python":
            try:
                import importlib.util
                found = importlib.util.find_spec(spec["module"])
            except Exception:
                found = None
            return spec["module"] if found is not None else ""
        name = spec["tool"]
        if name == "zap":
            # Same resolution the scan uses: PATH plus the Windows install paths.
            # Looking only at PATH reported an installed ZAP as missing.
            return self._resolve_zap_binary() or ""
        if name in {"katana", "httpx"}:
            return self._resolve_binary(name, spec["binary"]) or ""
        return self._resolve_binary(name, spec["binary"]) or shutil.which(spec["binary"]) or ""

    def build_tool_inventory(self) -> list[dict[str, Any]]:
        """P1: inventario con estado explicito de CADA herramienta integrada.

        Antes de escanear no sabemos si una herramienta disponible llegara a
        ejecutarse con exito, asi que el estado inicial es uno de:
        disabled-by-policy, skipped-missing-binary o available-not-run.
        finalize_tool_inventory() lo reconcilia luego con la observabilidad real.
        """
        inventory: list[dict[str, Any]] = []
        policy = self.config.policy
        for spec in self.INTEGRATED_TOOLS:
            enable_attr = spec.get("enable_attr")
            enabled = True if enable_attr is None else bool(getattr(policy, enable_attr, False))
            if self.config.skip_external and spec["kind"] == "subprocess":
                enabled = False
            source = self._tool_binary_source(spec)
            available = bool(source)
            if not enabled:
                status = self.STATUS_DISABLED
            elif not available:
                status = self.STATUS_MISSING
            else:
                status = self.STATUS_AVAILABLE
            inventory.append({
                "tool": spec["tool"],
                "role": spec["role"],
                "kind": spec["kind"],
                "enabled": enabled,
                "available": available,
                "source": source,
                "integrated": True,
                "status": status,
                "runs": 0,
                "useful_runs": 0,
                "failed_runs": 0,
                "last_detail": "",
            })
        # Recursos auxiliares (no son herramientas invocables, pero su ausencia
        # degrada resultados): se listan aparte para no falsear los estados.
        for name, path, note in (
            ("nuclei_templates", Path.home() / "nuclei-templates",
             "Directorio local de plantillas Nuclei."),
            ("zap_install_windows", Path(r"C:\Program Files\ZAP\Zed Attack Proxy\zap.bat"),
             "Ruta Windows de OWASP ZAP usada cuando zap.bat no esta en PATH."),
        ):
            inventory.append({
                "tool": name, "role": note, "kind": "resource",
                "enabled": True, "available": path.exists(), "source": str(path),
                "integrated": True,
                "status": self.STATUS_AVAILABLE if path.exists() else self.STATUS_MISSING,
                "runs": 0, "useful_runs": 0, "failed_runs": 0, "last_detail": "",
            })
        return inventory

    def _reconcile_inventory_with_observability(
        self, inventory: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        """P1: cruza el inventario con external_tools_observability.jsonl.

        Convierte 'available-not-run' en 'executed' o 'failed-with-error' segun lo
        que realmente ocurrio, sin tocar las herramientas ausentes/deshabilitadas.
        """
        jsonl = REPORTS_DIR / "external_tools_observability.jsonl"
        events: list[dict[str, Any]] = []
        if jsonl.is_file():
            for line in jsonl.read_text(encoding="utf-8", errors="ignore").splitlines():
                try:
                    events.append(json.loads(line))
                except ValueError:
                    continue
        by_tool: dict[str, list[dict[str, Any]]] = {}
        for ev in events:
            key = str(ev.get("tool", "")).lower()
            by_tool.setdefault(key, []).append(ev)
        for item in inventory:
            matched: list[dict[str, Any]] = []
            name = item["tool"].lower()
            for key, evs in by_tool.items():
                if key == name or name in key or key in name:
                    matched.extend(evs)
            if not matched:
                continue
            runs = len(matched)
            useful = sum(1 for e in matched if int(e.get("parsed_findings") or 0) > 0)
            ok_runs = sum(1 for e in matched
                          if e.get("returncode") in {0, None} and not e.get("timed_out"))
            failed = sum(1 for e in matched
                         if e.get("returncode") not in {0, None} or e.get("timed_out"))
            item["runs"] = runs
            item["useful_runs"] = useful
            item["failed_runs"] = failed
            if ok_runs:
                item["status"] = self.STATUS_EXECUTED
                item["last_detail"] = (
                    f"{runs} ejecucion(es), {useful} con hallazgos"
                    if useful else f"{runs} ejecucion(es), sin hallazgos utiles"
                )
            elif failed:
                item["status"] = self.STATUS_FAILED
                last = matched[-1]
                item["last_detail"] = clean_text(
                    last.get("empty_reason") or last.get("stderr_summary")
                    or f"rc={last.get('returncode')} timeout={last.get('timed_out')}", 220
                )
        return inventory

    def write_tool_inventory(self, inventory: list[dict[str, Any]] | None = None) -> None:
        if inventory is None:
            inventory = self.build_tool_inventory()
        self._render_tool_inventory(inventory)

    def finalize_tool_inventory(self) -> list[dict[str, Any]]:
        """P1: reescribe el inventario tras el escaneo con el estado real y lo resume en consola."""
        inventory = self._reconcile_inventory_with_observability(self.build_tool_inventory())
        self._render_tool_inventory(inventory)
        buckets = {
            self.STATUS_EXECUTED: [], self.STATUS_FAILED: [], self.STATUS_MISSING: [],
            self.STATUS_DISABLED: [], self.STATUS_AVAILABLE: [],
        }
        for item in inventory:
            if item["kind"] == "resource":
                continue
            buckets.setdefault(item["status"], []).append(item["tool"])
        Console.ok(
            "Inventario de herramientas (P1): "
            f"ejecutadas={len(buckets[self.STATUS_EXECUTED])} "
            f"fallidas={len(buckets[self.STATUS_FAILED])} "
            f"ausentes={len(buckets[self.STATUS_MISSING])} "
            f"deshabilitadas={len(buckets[self.STATUS_DISABLED])}"
        )
        if buckets[self.STATUS_FAILED]:
            Console.warn(f"Herramientas con error: {', '.join(buckets[self.STATUS_FAILED])}")
        if buckets[self.STATUS_MISSING]:
            Console.warn(f"Herramientas ausentes (binario no encontrado): {', '.join(buckets[self.STATUS_MISSING])}")
        return inventory

    def _render_tool_inventory(self, inventory: list[dict[str, Any]]) -> None:
        status_css = {
            self.STATUS_EXECUTED: "ok", self.STATUS_AVAILABLE: "ok",
            self.STATUS_FAILED: "no", self.STATUS_MISSING: "no",
            self.STATUS_DISABLED: "muted",
        }
        try:
            REPORTS_DIR.mkdir(parents=True, exist_ok=True)
            out = REPORTS_DIR / "tool_inventory.json"
            out.write_text(json.dumps(inventory, indent=2, ensure_ascii=False), encoding="utf-8")
            page = [
                "<!doctype html><meta charset='utf-8'><title>Scan Titan - Inventario de Herramientas</title>",
                "<style>body{font-family:Segoe UI,Arial;background:#0f172a;color:#e5e7eb;padding:24px}"
                "table{border-collapse:collapse;width:100%;font-size:13px}th,td{border:1px solid #334155;padding:8px}"
                "th{background:#111827}.ok{color:#22c55e}.no{color:#f87171}.muted{color:#94a3b8}code{color:#93c5fd}</style>",
                "<h1>Scan Titan - Inventario de Herramientas</h1>",
                "<p>Estados: executed, failed-with-error, skipped-missing-binary, disabled-by-policy, available-not-run.</p>",
                "<table><thead><tr><th>Herramienta</th><th>Rol</th><th>Tipo</th><th>Habilitada</th>"
                "<th>Estado</th><th>Ejec.</th><th>Utiles</th><th>Fallos</th><th>Fuente</th><th>Detalle</th></tr></thead><tbody>",
            ]
            for item in inventory:
                css = status_css.get(item["status"], "muted")
                page.append(
                    "<tr>"
                    f"<td>{html.escape(str(item['tool']))}</td>"
                    f"<td>{html.escape(str(item.get('role','')))}</td>"
                    f"<td>{html.escape(str(item.get('kind','')))}</td>"
                    f"<td>{'si' if item.get('enabled') else 'no'}</td>"
                    f"<td class='{css}'>{html.escape(str(item['status']))}</td>"
                    f"<td>{item.get('runs',0)}</td>"
                    f"<td>{item.get('useful_runs',0)}</td>"
                    f"<td>{item.get('failed_runs',0)}</td>"
                    f"<td><code>{html.escape(str(item['source']))}</code></td>"
                    f"<td>{html.escape(str(item.get('last_detail','')))}</td>"
                    "</tr>"
                )
            page.append("</tbody></table>")
            (REPORTS_DIR / "Tool_Inventory.html").write_text("\n".join(page), encoding="utf-8")
        except Exception as exc:
            Console.warn(f"No se pudo escribir el inventario de herramientas: {exc}")

    async def run(self, ctx: ScanContext) -> list[Finding]:
        if self.config.skip_external:
            Console.warn("Herramientas externas omitidas por configuracion")
            return []
        if ctx.recon.get('http_availability', {}).get('state') == 'unreachable':
            ctx.recon.setdefault('policy_deferred_tests', []).append('web_tools_no_http_response')
            if not self.config.policy.enable_nmap:
                return []
            service_findings = await self.run_nmap(ctx)
            # Non-web hosts still expose network services: run only the
            # host:port Nuclei profile against what Nmap found open.
            if (ctx.recon.get('open_ports') and getattr(self.config.policy, 'enable_nuclei', False)
                    and not self.config.runtime_control.finish_requested):
                try:
                    service_findings.extend(await self.run_nuclei(ctx, network_only=True))
                except Exception as exc:
                    Console.warn(f"Orquestacion Nuclei (servicios) fallida: {exc}")
            return service_findings
        if not ctx.recon.get('_external_recon_ran'):
            await self.run_recon_extensions(ctx)
        findings: list[Finding] = []
        if self.config.policy.enable_whatweb:
            try:
                await self.config.runtime_control.wait_if_paused()
                if self.config.runtime_control.finish_requested:
                    Console.warn("WhatWeb omitido por finalizacion ordenada")
                    return findings
                findings.extend(await self.run_whatweb(ctx))
            except Exception as exc:
                Console.warn(f"Orquestacion WhatWeb fallida: {exc}")
        else:
            Console.warn("WhatWeb deshabilitado por politica")
        await asyncio.sleep(1.0)
        if self.config.policy.enable_wafw00f:
            try:
                await self.config.runtime_control.wait_if_paused()
                if self.config.runtime_control.finish_requested:
                    Console.warn("wafw00f omitido por finalizacion ordenada")
                    return findings
                findings.extend(await self.run_wafw00f(ctx))
            except Exception as exc:
                Console.warn(f"Orquestacion wafw00f fallida: {exc}")
        else:
            Console.warn("wafw00f deshabilitado por politica")
        await asyncio.sleep(1.0)
        if self.config.policy.enable_subfinder:
            try:
                await self.config.runtime_control.wait_if_paused()
                if self.config.runtime_control.finish_requested:
                    Console.warn("Subfinder omitido por finalizacion ordenada")
                    return findings
                findings.extend(await self.run_subfinder(ctx))
            except Exception as exc:
                Console.warn(f"Orquestacion Subfinder fallida: {exc}")
        else:
            Console.warn("Subfinder deshabilitado por politica")
        await asyncio.sleep(1.0)
        if self.config.policy.enable_nmap:
            try:
                await self.config.runtime_control.wait_if_paused()
                if self.config.runtime_control.finish_requested:
                    Console.warn("Nmap omitido por finalizacion ordenada")
                    return findings
                nmap_findings = await self.run_nmap(ctx)
                findings.extend(nmap_findings)
            except Exception as exc:
                Console.warn(f"Orquestacion Nmap fallida: {exc}")
        else:
            Console.warn("Nmap deshabilitado por politica")
        await asyncio.sleep(2.0)
        # FFUF precedes Nuclei so confirmed route-discovery results can expand
        # Nuclei coverage during the same zero-touch execution.
        if self.config.policy.enable_ffuf:
            try:
                await self.config.runtime_control.wait_if_paused()
                if self.config.runtime_control.finish_requested:
                    Console.warn("FFUF omitido por finalizacion ordenada")
                    return findings
                ffuf_findings = await self.run_ffuf(ctx)
                findings.extend(ffuf_findings)
            except Exception as exc:
                Console.warn(f"Orquestacion FFUF fallida: {exc}")
        else:
            Console.warn("FFUF deshabilitado por politica")
        await asyncio.sleep(1.0)
        if self.config.policy.enable_nuclei:
            try:
                await self.config.runtime_control.wait_if_paused()
                if self.config.runtime_control.finish_requested:
                    Console.warn("Nuclei omitido por finalizacion ordenada")
                    return findings
                findings.extend(await self.run_nuclei(ctx))
            except Exception as exc:
                Console.warn(f"Orquestacion Nuclei fallida: {exc}")
        else:
            Console.warn("Nuclei deshabilitado por politica")
        await asyncio.sleep(1.0)
        if self.config.policy.enable_zap:
            try:
                await self.config.runtime_control.wait_if_paused()
                if self.config.runtime_control.finish_requested:
                    Console.warn("ZAP omitido por finalizacion ordenada")
                    return findings
                async with self._zap_lock:
                    findings.extend(await self.run_zap(ctx))
            except Exception as exc:
                Console.warn(f"Orquestacion ZAP fallida: {exc}")
            # ZAP's spiders usually find parameterized URLs the first Nuclei pass
            # never saw; fuzz only those new inputs with the DAST templates.
            if (self.config.policy.enable_nuclei and not self.config.runtime_control.finish_requested
                    and self.config.external_profile_enabled("nuclei", "dast_scan")):
                try:
                    findings.extend(await self.run_nuclei(ctx, dast_only=True))
                except Exception as exc:
                    Console.warn(f"Nuclei DAST posterior a ZAP fallido: {exc}")
        else:
            Console.warn("ZAP deshabilitado por politica")
        return findings

    async def run_recon_extensions(self, ctx: ScanContext) -> None:
        """Feed same-origin recon into downstream modules without emitting findings."""
        if self.config.skip_external or ctx.recon.get('_external_recon_ran'):
            return
        ctx.recon['_external_recon_ran'] = True
        queue = ExternalCommandQueue(self._run_command, max_pending=2)
        try:
            for name in ('katana', 'httpx'):
                if not getattr(self.config.policy, f'enable_{name}', False):
                    continue
                await self.config.runtime_control.wait_if_paused()
                if self.config.runtime_control.finish_requested:
                    return
                try:
                    await self._run_recon_tool(name, ctx, queue)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    Console.warn(f'{name}: fallo de integracion: {clean_text(exc, 180)}')
                    ctx.recon.setdefault('external_coverage', []).append({
                        'tool': name, 'state': 'partial', 'reason': clean_text(exc, 180),
                    })
        finally:
            await queue.close()

    async def _run_recon_tool(
        self, name: str, ctx: ScanContext, queue: ExternalCommandQueue,
    ) -> None:
        binary = self._resolve_binary(name, name)
        if not binary:
            Console.warn(f'{name} no encontrado en PATH')
            ctx.recon.setdefault('policy_deferred_tests', []).append(f'{name}:not_installed')
            return
        if name == 'httpx':
            supported = self._httpx_official_cache.get(binary)
            if supported is None:
                help_out, help_err, expired, rc, _ = await queue.run([binary, '-h'], 8)
                supported = not expired and rc == 0 and is_projectdiscovery_httpx_help(help_out + help_err)
                self._httpx_official_cache[binary] = supported
            if not supported:
                Console.warn('httpx de ProjectDiscovery no detectado; se omite el ejecutable de otro paquete')
                ctx.recon.setdefault('policy_deferred_tests', []).append('httpx:wrong_binary')
                return
        slug = self._slug(ctx.target.display)
        stamp = datetime.now().strftime('%Y%m%d_%H%M%S') + '_' + uuid.uuid4().hex[:6]
        export = self._external_report_path(name, f'{name}_out_{slug}_{stamp}.jsonl')
        timeout = self.config.katana_timeout if name == 'katana' else self.config.httpx_timeout
        resolvers = await self._recon_resolvers(ctx)
        if name == 'katana':
            # F-01: activar modo SPA cuando recon detecta un framework de página
            # única, para que Katana analice el JS con navegador headless opcional.
            spa_markers = {'react', 'angular', 'vue.js', 'vue', 'next.js', 'svelte'}
            techs = {str(t).lower() for t in ctx.recon.get('technologies', [])}
            spa_mode = bool(spa_markers & techs)
            health = ctx.recon.get('http_availability') or {}
            redirect = str(health.get('location') or '')
            extra_urls = [urllib.parse.urljoin(ctx.target.url, redirect)] if redirect else []
            cmd = katana_command(
                binary, ctx.target.url, str(export), timeout,
                spa_mode=spa_mode, headless=getattr(self.config, 'katana_headless', False),
                extra_urls=extra_urls, resolvers=resolvers,
            )
        else:
            cmd = httpx_command(binary, ctx.target.url, str(export), resolvers=resolvers)
        Console.step(f'{name} iniciado -> {ctx.target.url}')
        Console.step(f'{name} comando: {self._format_command(cmd)}')
        if self.config.telemetry:
            self.config.telemetry.external_start(name, 'reconocimiento', ctx.target.display, cmd)
        stdout, stderr, timed_out, returncode, duration = await queue.run(cmd, timeout)
        result_text = stdout
        if export.is_file():
            with export.open('r', encoding='utf-8', errors='replace') as handle:
                result_text = handle.read(2 * 1024 * 1024)
        parsed_count = 0
        if name == 'katana':
            endpoints = parse_katana(result_text, ctx.target.url)
            previous = ctx.recon.setdefault('endpoints', [])
            seen = {item.get('url') for item in previous if isinstance(item, dict)}
            previous.extend(item for item in endpoints if item['url'] not in seen)
            parsed_count = len(endpoints)
        else:
            records = parse_projectdiscovery_httpx(result_text, ctx.target.url)
            ctx.recon['httpx_metadata'] = records
            technologies = ctx.recon.setdefault('technologies', [])
            for item in records:
                for label in item['technologies'] + ([item['webserver']] if item['webserver'] else []):
                    if label not in technologies:
                        technologies.append(label)
            parsed_count = len(records)
        failed = timed_out or returncode != 0
        reason = self._empty_reason(returncode, timed_out, stderr, stdout, export, parsed_count)
        ctx.recon.setdefault('external_coverage', []).append({
            'tool': name, 'state': 'partial' if failed else 'completed',
            'reason': reason if failed else '', 'parsed': parsed_count,
        })
        self._log_external(
            name, 'reconocimiento', cmd, returncode, timed_out, stderr, stdout,
            export_path=export, duration=duration, parsed_count=parsed_count,
            empty_reason=reason, target=ctx.target.display,
        )
        Console.ok(f'{name} finalizado: rc={returncode} duracion={duration:.1f}s rutas/hosts={parsed_count}')

    async def _recon_resolvers(self, ctx: ScanContext) -> list[str]:
        """DNS del sistema que resuelven el objetivo, para Katana y httpx.

        Ambas herramientas usan DNS públicos propios; en redes que bloquean el
        DNS externo devolvían 0 rutas ("no address found for host") aunque el
        objetivo sí resuelve con el DNS corporativo, y Nuclei se quedaba sin
        semillas. Se usan solo los servidores del sistema que respondan con un
        registro A para el host; si ninguno lo hace, se deja el comportamiento
        por defecto de la herramienta.
        """
        host = urllib.parse.urlsplit(ctx.target.url).hostname or ''
        if host in self._recon_resolver_cache:
            return self._recon_resolver_cache[host]
        if self._system_dns_servers is None:
            self._system_dns_servers = await asyncio.to_thread(system_dns_servers)
        resolvers = await asyncio.to_thread(working_resolvers, host, self._system_dns_servers)
        self._recon_resolver_cache[host] = resolvers
        if resolvers:
            ctx.recon['recon_resolvers'] = list(resolvers)
        return resolvers

    def _resolve_binary(self, tool: str, default: str) -> str | None:
        tools_cfg = self.config.config_data.get("tools", {}) if isinstance(self.config.config_data.get("tools"), dict) else {}
        tool_cfg = tools_cfg.get(tool, {}) if isinstance(tools_cfg.get(tool), dict) else {}
        configured = str(tool_cfg.get("binary") or default)
        if tool == "whatweb":
            for candidate in (
                BASE_DIR / "tools" / "bin" / "whatweb.cmd",
                BASE_DIR / "tools" / "bin" / "whatweb",
                BASE_DIR / "tools" / "whatweb" / "whatweb",
            ):
                if candidate.exists():
                    return str(candidate)
        if tool in {"katana", "httpx"}:
            if configured != default:
                custom = shutil.which(configured)
                if custom:
                    return custom
                custom_path = Path(configured)
                if not custom_path.is_absolute():
                    custom_path = BASE_DIR / custom_path
                if custom_path.is_file():
                    return str(custom_path)
            suffix = ".exe" if os.name == "nt" else ""
            for candidate in (
                BASE_DIR / "tools" / "bin" / f"{tool}{suffix}",
                Path.home() / "go" / "bin" / f"{tool}{suffix}",
            ):
                if candidate.is_file():
                    return str(candidate)
        resolved = shutil.which(configured)
        if resolved:
            return resolved
        path = Path(configured)
        if not path.is_absolute():
            path = BASE_DIR / path
        if path.exists():
            return str(path)
        return shutil.which(default)

    async def run_whatweb(self, ctx: ScanContext) -> list[Finding]:
        binary = self._resolve_binary("whatweb", "whatweb")
        if not binary:
            Console.warn("WhatWeb no encontrado en PATH")
            return []
        slug = self._slug(ctx.target.display)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        export_path = REPORTS_DIR / f"whatweb_out_{slug}_{stamp}.json"
        official_mode = await self._whatweb_supports_official_flags(binary)
        cmd = self._whatweb_command(binary, ctx, export_path, official_mode=official_mode)
        Console.step(f"WhatWeb iniciado -> {ctx.target.url}")
        Console.step(f"WhatWeb comando: {self._format_command(cmd)}")
        if self.config.telemetry:
            self.config.telemetry.external_start("whatweb", "technology_fingerprint", ctx.target.display, cmd)
        stdout, stderr, timed_out, returncode, duration = await self._run_command(cmd, self.config.whatweb_timeout)
        findings = self._parse_whatweb(ctx, stdout, export_path if official_mode else None)
        if not findings:
            findings = await self._whatweb_fallback(ctx, stderr)
        self._log_external(
            "whatweb",
            "technology_fingerprint",
            cmd,
            returncode,
            timed_out,
            stderr,
            stdout,
            export_path if official_mode else None,
            duration=duration,
            parsed_count=len(findings),
            empty_reason=self._empty_reason(
                returncode,
                timed_out,
                stderr,
                stdout,
                export_path if official_mode else None,
                len(findings),
            ),
            target=ctx.target.display,
        )
        Console.ok(f"WhatWeb finalizado: rc={returncode} duracion={duration:.1f}s parseados={len(findings)}")
        return findings

    async def run_wafw00f(self, ctx: ScanContext) -> list[Finding]:
        if not ctx.target.url.startswith(("http://", "https://")):
            return []
        binary = self._resolve_binary("wafw00f", "wafw00f")
        if not binary:
            Console.warn("wafw00f no encontrado en PATH")
            return []
        slug = self._slug(ctx.target.display)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        export_path = self._external_report_path("wafw00f", f"wafw00f_out_{slug}_{stamp}.json")
        cmd = [binary, "-a", "-f", "json", ctx.target.url]
        Console.step(f"wafw00f iniciado -> {ctx.target.url}")
        Console.step(f"wafw00f comando: {self._format_command(cmd)}")
        if self.config.telemetry:
            self.config.telemetry.external_start("wafw00f", "waf_fingerprint", ctx.target.display, cmd)
        stdout, stderr, timed_out, returncode, duration = await self._run_command(cmd, self.config.wafw00f_timeout)
        if stdout.strip():
            try:
                export_path.write_text(stdout, encoding="utf-8")
            except OSError:
                pass
        parsed = self._parse_wafw00f(ctx, stdout, stderr)
        findings = []
        if parsed.get("detected"):
            findings.append(
                Finding(
                    target=ctx.target.display,
                    category="External/WAFW00F",
                    severity="Info",
                    title="WAF o proteccion perimetral identificada por wafw00f",
                    url=ctx.target.url,
                    evidence=parsed.get("evidence", ""),
                    source="wafw00f",
                    confidence=parsed.get("confidence", "medium"),
                )
            )
        self._log_external(
            "wafw00f",
            "waf_fingerprint",
            cmd,
            returncode,
            timed_out,
            stderr,
            stdout,
            export_path if export_path.exists() else None,
            duration=duration,
            parsed_count=len(findings),
            empty_reason=self._empty_reason(returncode, timed_out, stderr, stdout, export_path if export_path.exists() else None, len(findings)),
            target=ctx.target.display,
        )
        Console.ok(f"wafw00f finalizado: rc={returncode} duracion={duration:.1f}s waf={parsed.get('label') or 'no identificado'}")
        return findings

    def _parse_wafw00f(self, ctx: ScanContext, stdout: str, stderr: str) -> dict[str, Any]:
        text = clean_text(stdout or stderr, 5000)
        lowered = text.lower()
        records: list[dict[str, Any]] = []
        try:
            parsed = json.loads(stdout) if stdout.strip() else None
            if isinstance(parsed, list):
                records = [item for item in parsed if isinstance(item, dict)]
            elif isinstance(parsed, dict):
                for key in ("results", "data", "items"):
                    if isinstance(parsed.get(key), list):
                        records = [item for item in parsed[key] if isinstance(item, dict)]
                        break
                if not records:
                    records = [parsed]
        except json.JSONDecodeError:
            records = []

        labels: list[str] = []
        vendors: list[str] = []
        evidences: list[str] = []
        detected = False
        for record in records:
            record_detected = record.get("detected")
            firewall = clean_text(
                record.get("firewall")
                or record.get("waf")
                or record.get("name")
                or record.get("product")
                or record.get("technology"),
                160,
            )
            manufacturer = clean_text(
                record.get("manufacturer")
                or record.get("vendor")
                or record.get("company"),
                120,
            )
            if firewall and firewall.lower() not in {"none", "no waf", "unknown"}:
                detected = detected or record_detected is not False
                label = f"{firewall} ({manufacturer})" if manufacturer else firewall
                labels.append(label)
                if manufacturer:
                    vendors.append(manufacturer)
            elif record_detected is True:
                detected = True
            for key in ("reason", "reasoning", "evidence", "confidence"):
                value = clean_text(record.get(key), 220)
                if value:
                    evidences.append(value)

        if not labels:
            regexes = [
                r"behind\s+(.+?)\s+(?:waf|firewall)",
                r"is\s+behind\s+(.+)",
                r"identified\s+as\s+(.+)",
            ]
            for pattern in regexes:
                match = re.search(pattern, text, re.I)
                if match:
                    candidate = clean_text(match.group(1), 140).strip(" .:-")
                    if candidate and "no waf" not in candidate.lower():
                        labels.append(candidate)
                        detected = True
                        break

        no_waf = "no waf" in lowered or "seems to be behind no waf" in lowered
        label = " | ".join(dict.fromkeys(labels))
        vendor = " | ".join(dict.fromkeys(vendors))
        if detected and label:
            status = "Detectado"
            evidence = clean_text(
                " | ".join(
                    dict.fromkeys(
                        [
                            f"wafw00f detecto {label}",
                            f"Fabricante: {vendor}" if vendor else "",
                            *evidences,
                            text,
                        ]
                    )
                ),
                1800,
            )
            confidence = "high"
        elif no_waf:
            status = "No identificado"
            evidence = "wafw00f no identifico WAF o proteccion perimetral especifica."
            confidence = "medium"
        else:
            status = "Sin resultado util"
            evidence = clean_text(text or "wafw00f no devolvio evidencia util.", 1200)
            confidence = "low"

        ctx.recon["wafw00f_status"] = status
        ctx.recon["wafw00f_vendor"] = vendor or label
        ctx.recon["wafw00f_evidence"] = evidence
        if detected and label:
            ctx.recon["waf_cdn"] = sorted(set(ctx.recon.get("waf_cdn", []) + [label]))
        return {
            "detected": bool(detected and label),
            "label": label,
            "vendor": vendor,
            "status": status,
            "evidence": evidence,
            "confidence": confidence,
        }

    async def run_subfinder(self, ctx: ScanContext) -> list[Finding]:
        if ctx.target.is_ip:
            return []
        binary = self._resolve_binary("subfinder", "subfinder")
        if not binary:
            Console.warn("Subfinder no encontrado en PATH")
            return []
        scan_domain = self._registrable_domain(ctx.target.host)
        max_minutes = max(1, int((self.config.subfinder_timeout + 59) / 60))
        cmd = [binary, "-d", scan_domain, "-silent", "-nc", "-max-time", str(max_minutes)]
        Console.step(f"Subfinder iniciado -> {scan_domain} (objetivo original: {ctx.target.host})")
        Console.step(f"Subfinder comando: {self._format_command(cmd)}")
        if self.config.telemetry:
            self.config.telemetry.external_start("subfinder", "passive_subdomains", ctx.target.display, cmd)
        stdout, stderr, timed_out, returncode, duration = await self._run_command(cmd, self.config.subfinder_timeout)
        findings = self._parse_subfinder(ctx, stdout)
        self._log_external(
            "subfinder",
            "passive_subdomains",
            cmd,
            returncode,
            timed_out,
            stderr,
            stdout,
            duration=duration,
            parsed_count=len(findings),
            empty_reason=self._empty_reason(returncode, timed_out, stderr, stdout, None, len(findings)),
            target=scan_domain,
        )
        Console.ok(f"Subfinder finalizado: rc={returncode} duracion={duration:.1f}s parseados={len(findings)}")
        return findings

    async def run_ffuf(self, ctx: ScanContext) -> list[Finding]:
        binary = self._resolve_binary("ffuf", "ffuf")
        if not binary:
            Console.warn("ffuf no encontrado en PATH")
            return []
        # P2/seguridad: medir el soft-404 ANTES de construir la wordlist. En un
        # origen catch-all (SPA que responde 2xx a toda ruta) el fuzzing solo
        # produce ruido y, con decenas de miles de peticiones, puede tumbar el
        # objetivo. Se omite ffuf por completo (otros modulos cubren las rutas
        # curadas), evitando el cuello de botella y el riesgo de DoS.
        soft404_signature = await self._ffuf_soft404_signature(ctx)
        if self._ffuf_signature_is_catch_all(soft404_signature):
            Console.ok(
                "FFUF omitido: origen catch-all (rutas inexistentes devuelven 2xx "
                "identico); el fuzzing solo generaria ruido y carga sobre el objetivo"
            )
            ctx.recon.setdefault("efficiency_notes", []).append("ffuf: omitido por origen catch-all")
            return []
        wordlist = self._write_ffuf_wordlist(ctx)
        if not wordlist.read_text(encoding="utf-8").strip():
            wordlist.unlink(missing_ok=True)
            Console.ok("FFUF: rutas ya cubiertas por el motor compartido")
            return []
        slug = self._slug(ctx.target.display)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        export_path = REPORTS_DIR / f"ffuf_out_{slug}_{stamp}.json"
        # Route discovery must start at the web origin.  Appending FUZZ to a
        # supplied login/deep-link path hides sibling routes and produced very
        # incomplete recon on targets such as /app/login.
        target_url = urllib.parse.urljoin(self._origin_url(ctx.target.url), "FUZZ")
        filter_args = self._ffuf_filter_args(soft404_signature)
        cmd = [
            binary,
            "-k",
            "-w",
            str(wordlist),
            "-u",
            target_url,
            "-mc",
            "200,204,301,302,307,308,401,403,405,500",
            *filter_args,
            "-rate",
            str(max(1, self.config.ffuf_rate)),
            "-t",
            str(max(1, min(self.config.ffuf_threads, 50))),
            "-timeout",
            str(max(3, int(self.config.timeout))),
            "-of",
            "json",
            "-o",
            str(export_path),
            # Without -s FFUF prints its progress (done/total, req/s) on stderr for the live bar;
            # results are still read from the JSON export.
        ]
        Console.step(f"FFUF iniciado para fuzzing de rutas -> {ctx.target.url}")
        Console.step(f"FFUF comando: {self._format_command(cmd)}")
        if self.config.telemetry:
            self.config.telemetry.external_start("ffuf", "route_fuzzing", ctx.target.display, cmd)
        stdout, stderr, timed_out, returncode, duration = await self._run_command(cmd, self.config.ffuf_timeout)
        findings, hit_count = self._parse_ffuf(ctx, export_path, stdout, soft404_signature)
        self._log_external(
            "ffuf",
            "route_fuzzing",
            cmd,
            returncode,
            timed_out,
            stderr,
            stdout,
            export_path,
            duration=duration,
            parsed_count=hit_count,
            empty_reason=self._empty_reason(returncode, timed_out, stderr, stdout, export_path, hit_count),
            target=ctx.target.display,
        )
        try:
            wordlist.unlink(missing_ok=True)
        except Exception:
            pass
        Console.ok(f"FFUF finalizado: rc={returncode} duracion={duration:.1f}s rutas={hit_count} hallazgos={len(findings)}")
        return findings

    async def run_nmap(self, ctx: ScanContext) -> list[Finding]:
        binary = self._resolve_binary("nmap", "nmap")
        if not binary:
            Console.warn("Nmap no encontrado en PATH")
            return []
        nmap_target = ctx.target.host or ctx.target.ip
        slug = self._slug(ctx.target.display)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")

        def xml_path(profile: str) -> Path:
            return self._external_report_path("nmap", f"nmap_out_{slug}_{profile}_{stamp}.xml")

        full_range = bool(self.config.full_power)
        network_ports = "1-65535" if full_range else self._nmap_ports_for(ctx, self.NMAP_TCP_PORTS)
        tls_ports = self._nmap_ports_for(ctx, "443,8443,9443,10443")
        http_ports = self._nmap_ports_for(ctx, "80,443,8080,8443,9000,9090,9091")
        cve_ports = self._nmap_ports_for(ctx, "80,443,445,8080,8443,9000,9090,9091")
        findings: list[Finding] = []
        # vulners already has a dedicated --version-all profile; running it in
        # the base pass duplicated every CVE under a second title.
        vulners_dedicated = self.config.external_profile_enabled("nmap", "vulners_cvss")
        vuln_expr = "(vuln and safe and not vulners)" if vulners_dedicated else "(vuln and safe)"
        base_scripts = " or ".join(["default", vuln_expr, "sslv2", "ssl-enum-ciphers", *EXTRA_SAFE_SCRIPTS])
        rate_args = ["--min-rate", "300", "--max-retries", "2"] if full_range else []
        profiles = [
            (
                "network_vulnerability_scan",
                [
                    binary,
                    "-sV",
                    "-Pn",
                    *rate_args,
                    "-p",
                    network_ports,
                    "--script",
                    base_scripts,
                    "--script-timeout",
                    "120s",
                    "-oX",
                    str(xml_path("network_vulnerability_scan")),
                    nmap_target,
                ],
                xml_path("network_vulnerability_scan"),
            ),
            (
                "ssl_tls_surface",
                [
                    binary,
                    "-sV",
                    "-Pn",
                    "-p",
                    tls_ports,
                    "--script",
                    "ssl-cert,ssl-enum-ciphers,sslv2",
                    "-oX",
                    str(xml_path("ssl_tls_surface")),
                    nmap_target,
                ],
                xml_path("ssl_tls_surface"),
            ),
            (
                "http_slowloris_check",
                [
                    binary,
                    "-sV",
                    "-Pn",
                    "-p",
                    http_ports,
                    "--script",
                    "http-slowloris-check",
                    "-oX",
                    str(xml_path("http_slowloris_check")),
                    nmap_target,
                ],
                xml_path("http_slowloris_check"),
            ),
            (
                "vulners_cvss",
                [
                    binary,
                    "-sV",
                    "--version-all",
                    "-Pn",
                    "-p",
                    cve_ports,
                    "--script",
                    "vulners",
                    "--script-args",
                    "mincvss=5.0",
                    "-oX",
                    str(xml_path("vulners_cvss")),
                    nmap_target,
                ],
                xml_path("vulners_cvss"),
            ),
        ]
        ssh_ports = {22}
        for service in ctx.recon.get('ports_services', []):
            if 'ssh' in str(service).lower():
                match = re.search(r'(\d+)/tcp', str(service))
                if match:
                    ssh_ports.add(int(match.group(1)))
        ssh_output = xml_path('ssh_security')
        profiles.append(('ssh_security', NmapSSHAuditor.command(
            binary, nmap_target, list(ssh_ports), ssh_output,
            getattr(self.config, 'ssh_username', 'scan_titan_probe')), ssh_output))
        smb_output = xml_path('smb_security')
        profiles.append(('smb_security', NmapNetworkAuditor.command(binary, nmap_target, smb_output), smb_output))
        udp_output = xml_path('udp_services')
        profiles.append(('udp_services', [
            binary, '-sU', '-Pn', '--max-retries', '2', '-p', UDP_PORTS, '--script', UDP_SCRIPTS,
            '--script-timeout', '60s', '--host-timeout', '420s', '-oX', str(udp_output), nmap_target,
        ], udp_output))
        profiles = [item for item in profiles if self.config.external_profile_enabled("nmap", item[0])]
        if ctx.recon.get('http_availability', {}).get('state') == 'unreachable':
            profiles = [item for item in profiles if item[0] not in {'ssl_tls_surface', 'http_slowloris_check'}]
        if not profiles:
            Console.warn("Nmap omitido: no hay perfiles habilitados en config.yaml")
            return []
        network_profile_complete = False
        open_services: list[dict[str, Any]] | None = None
        for name, cmd, export_path in profiles:
            await self.config.runtime_control.wait_if_paused()
            if self.config.runtime_control.finish_requested:
                Console.warn(f"Perfil Nmap omitido por finalizacion ordenada: {name}")
                break
            if name in {"ssl_tls_surface", "vulners_cvss"} and open_services is not None:
                # The base pass already knows what is open: aim the dedicated
                # profiles at those services instead of a fixed port list, so
                # TLS on 4443/5001 or versioned SSH/MySQL are not missed.
                ports = self._nmap_profile_ports(name, open_services)
                if not ports:
                    reason = ("sin puertos TLS abiertos en el perfil base" if name == "ssl_tls_surface"
                              else "sin servicios con producto/version en el perfil base")
                    Console.ok(f"Nmap {name} omitido: {reason}")
                    ctx.recon.setdefault('external_coverage', []).append({
                        'tool': 'nmap', 'profile': name, 'state': 'completed', 'reason': reason,
                        'covered_by': 'network_vulnerability_scan'})
                    continue
                cmd = self._nmap_with_ports(cmd, ports)
            if name == "http_slowloris_check" and network_profile_complete and not self.config.full_power:
                Console.ok("Nmap http-slowloris-check cubierto por el perfil vuln/safe base")
                ctx.recon.setdefault('external_coverage', []).append({
                    'tool': 'nmap', 'profile': name, 'state': 'completed',
                    'reason': 'http-slowloris-check pertenece a las categorias vuln,safe',
                    'covered_by': 'network_vulnerability_scan',
                })
                continue
            if name == 'ssh_security':
                for service in ctx.recon.get('ports_services', []):
                    if 'ssh' in str(service).lower():
                        match = re.search(r'(\d+)/tcp', str(service))
                        if match:
                            ssh_ports.add(int(match.group(1)))
                cmd = NmapSSHAuditor.command(binary, nmap_target, list(ssh_ports), export_path,
                                            getattr(self.config, 'ssh_username', 'scan_titan_probe'))
            Console.step(f"Nmap perfil iniciado: {name} -> {nmap_target}")
            Console.step(f"Nmap comando [{name}]: {self._format_command(cmd)}")
            if self.config.telemetry:
                self.config.telemetry.external_start("nmap", name, nmap_target, cmd)
            profile_timeout = self.config.external_profile_timeout("nmap", name, self.config.nmap_timeout)
            if "--stats-every" not in cmd:
                # Nmap reports "About N% done; ETC" every 10 s: shown live, no extra traffic.
                cmd = [cmd[0], "--stats-every", "10s", *cmd[1:]]
            stdout, stderr, timed_out, returncode, duration = await self._run_command(cmd, profile_timeout)
            if timed_out:
                Console.warn(f"Timeout en perfil Nmap: {name}")
            elif returncode not in {0, None}:
                Console.warn(f"Perfil Nmap finalizo con codigo {returncode}: {clean_text(stderr, 220)}")
            xml_text = stdout
            try:
                if export_path.exists() and export_path.stat().st_size > 0:
                    xml_text = export_path.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                Console.warn(f"No se pudo leer la evidencia XML de Nmap: {clean_text(exc, 220)}")
            parsed = self._parse_nmap(ctx, xml_text, name)
            parsed.extend(await self._verify_nmap_http_paths(ctx, xml_text, name))
            if name == "network_vulnerability_scan":
                network_profile_complete = (
                    returncode == 0 and not timed_out and '<nmaprun' in xml_text
                )
                if network_profile_complete:
                    open_services = self._nmap_open_services(xml_text)
            state = 'partial' if timed_out or returncode != 0 or '<nmaprun' not in xml_text else 'completed'
            reason = ''
            if name == 'udp_services' and re.search(
                    r'requires root privileges|dnet: failed to open device|only ethernet devices', stderr, re.I):
                state = 'unavailable'
                reason = 'UDP requiere privilegios de captura (Npcap/administrador); no equivale a seguro.'
                Console.warn(f"Nmap udp_services no disponible: {reason}")
            ctx.recon.setdefault('external_coverage', []).append({
                'tool': 'nmap', 'profile': name, 'returncode': returncode,
                'state': state, 'reason': reason,
                'parsed': len(parsed), 'export': str(export_path), 'timed_out': timed_out,
            })
            Console.ok(f"Nmap perfil finalizado: {name} rc={returncode} duracion={duration:.1f}s parseados={len(parsed)}")
            findings.extend(parsed)
            self._log_external(
                "nmap",
                name,
                cmd,
                returncode,
                timed_out,
                stderr,
                stdout,
                export_path,
                duration=duration,
                parsed_count=len(parsed),
                empty_reason=self._empty_reason(
                    returncode,
                    timed_out,
                    stderr,
                    stdout,
                    export_path,
                    len(parsed),
                ),
                target=nmap_target,
            )
            await asyncio.sleep(2.0)
        return findings

    # Scripts NSE que afirman que una RUTA HTTP es accesible. En un origen
    # "catch-all" (toda ruta responde 200/302 igual) Nmap los da por buenos sin
    # serlo; Scan Titan los ignoraba en silencio. Ahora cada ruta se contrasta
    # con una ruta inexistente y con el contenido esperado antes de reportarla.
    NMAP_HTTP_PATH_CHECKS: dict[str, dict[str, Any]] = {
        "http-vuln-cve2010-0738": {
            "pattern": r"(/[^\s:]*):\s*Authentication was not required",
            "markers": ("jmx", "jboss", "mbean", "objectname"),
            "title": "Consola JBoss {path} accesible sin autenticacion (CVE-2010-0738)",
            "severity": "High",
            "cwe": "CWE-306",
            "owasp": "A07:2025 - Fallos de autenticación",
            "cvss": "7.3 (High)",
            "impact": ("La consola JMX/Web de JBoss permite invocar MBeans sin credenciales: "
                       "lectura de configuracion y, segun la version, despliegue de codigo."),
            "remediation": ("Retirar jmx-console/web-console de produccion o protegerlas con autenticacion "
                            "en todos los metodos HTTP (no solo GET/POST) y restringirlas por red."),
        },
    }

    def _nmap_http_scripts(self, xml_text: str) -> list[tuple[str, str, str, str]]:
        """(script_id, salida, puerto, esquema) de los scripts de NMAP_HTTP_PATH_CHECKS."""
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError:
            return []
        hits: list[tuple[str, str, str, str]] = []
        for port in root.findall(".//port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            service = port.find("service")
            port_id = port.get("portid", "")
            tls = (service is not None and (service.get("tunnel") == "ssl" or service.get("name") == "https")) \
                or port_id in {"443", "8443"}
            for script in port.findall("script"):
                script_id = script.get("id", "")
                if script_id in self.NMAP_HTTP_PATH_CHECKS:
                    hits.append((script_id, script.get("output", ""), port_id, "https" if tls else "http"))
        return hits

    async def _verify_nmap_http_paths(self, ctx: ScanContext, xml_text: str, profile: str) -> list[Finding]:
        """Confirma o descarta con un GET de solo lectura lo que un NSE HTTP dice de una ruta."""
        http = getattr(ctx, "http", None)
        if http is None or not xml_text.strip():
            return []
        host = urllib.parse.urlsplit(ctx.target.url).hostname or ctx.target.display
        findings: list[Finding] = []
        oracle = SoftNotFoundOracle.for_context(ctx)
        for script_id, output, port_id, scheme in self._nmap_http_scripts(xml_text):
            spec = self.NMAP_HTTP_PATH_CHECKS[script_id]
            default_port = "443" if scheme == "https" else "80"
            netloc = host if port_id == default_port else f"{host}:{port_id}"
            for path in dict.fromkeys(re.findall(spec["pattern"], output)):
                url = f"{scheme}://{netloc}{path}"
                try:
                    result = await http.request("GET", url, allow_redirects=False)
                except Exception:  # un error de red no confirma nada
                    result = None
                status = int(getattr(result, "status", 0) or 0) if result is not None else 0
                soft = await oracle.verdict(url, result, path) if result is not None else "sin respuesta"
                body = str(getattr(result, "text", "") or "").lower()
                has_marker = any(marker in body for marker in spec["markers"])
                if status == 200 and not soft and has_marker:
                    title = spec["title"].format(path=path)
                    findings.append(Finding(
                        target=ctx.target.display,
                        category="External/Nmap",
                        severity=spec["severity"],
                        title=f"{title} en {port_id}/tcp",
                        url=url,
                        endpoint=f"{port_id}/tcp",
                        status=str(status),
                        evidence=clean_text(
                            f"Nmap {script_id}: {output.strip()} | Verificacion GET {url} -> HTTP {status}, "
                            f"{getattr(result, 'body_len', 0)} bytes, contenido de consola presente y distinto "
                            f"de una ruta inexistente", 1200),
                        source=f"nmap:{script_id}",
                        confidence="high",
                        evidence_strength="Salida NSE confirmada con GET y control de ruta inexistente",
                        false_positive_risk="Low",
                        cwe=spec["cwe"], owasp=spec["owasp"], cvss=spec["cvss"],
                        impact=spec["impact"], remediation=spec["remediation"],
                        recommendation=spec["remediation"],
                        manual_command=(f"curl.exe -k -s -o NUL -w \"%{{http_code}} %{{size_download}}\" "
                                        f"{powershell_quote(url)}"),
                    ))
                    continue
                reason = soft or (f"HTTP {status}" if status != 200 else "sin contenido de la consola")
                ctx.recon.setdefault("nmap_discarded", []).append({
                    "profile": profile, "script": script_id, "url": url, "status": status, "reason": reason,
                })
                Console.ok(f"Nmap {script_id} descartado en {path}: {reason} (falso positivo de catch-all)")
        return findings

    TLS_SERVICE_NAMES = {"https", "ssl", "imaps", "pop3s", "smtps", "ldaps", "ftps", "https-alt"}
    TLS_COMMON_PORTS = {443, 465, 636, 853, 989, 990, 993, 995, 3269, 4443, 5001, 5986, 6443, 7443, 8443, 9443, 10443}

    @staticmethod
    def _nmap_open_services(xml_text: str) -> list[dict[str, Any]]:
        """Open TCP services of a completed Nmap XML run."""
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError:
            return []
        services = []
        for port in root.findall(".//port"):
            state = port.find("state")
            if state is None or state.get("state") != "open" or port.get("protocol", "tcp") != "tcp":
                continue
            service = port.find("service")
            attrs = dict(service.attrib) if service is not None else {}
            try:
                number = int(port.get("portid", "0"))
            except ValueError:
                continue
            services.append({"port": number, "name": attrs.get("name", ""), "tunnel": attrs.get("tunnel", ""),
                             "product": attrs.get("product", ""), "version": attrs.get("version", "")})
        return services

    def _nmap_profile_ports(self, profile: str, services: list[dict[str, Any]]) -> str:
        if profile == "ssl_tls_surface":
            ports = {item["port"] for item in services
                     if item.get("tunnel") == "ssl" or str(item.get("name", "")).lower() in self.TLS_SERVICE_NAMES
                     or "ssl" in str(item.get("name", "")).lower() or item["port"] in self.TLS_COMMON_PORTS}
        else:
            # vulners correlates CPE/version: only services with an identified product help.
            ports = {item["port"] for item in services if item.get("product")}
        return ",".join(str(port) for port in sorted(ports))

    @staticmethod
    def _nmap_with_ports(cmd: list[str], ports: str) -> list[str]:
        updated = list(cmd)
        if "-p" in updated:
            updated[updated.index("-p") + 1] = ports
        if "--script-timeout" not in updated and "-oX" in updated:
            index = updated.index("-oX")
            updated[index:index] = ["--script-timeout", "180s"]
        return updated

    def _nmap_ports_for(self, ctx: ScanContext, base_ports: str) -> str:
        intervals: list[tuple[int, int]] = []

        def add(raw: Any) -> None:
            text = str(raw or "").strip()
            if not text:
                return
            for token in re.split(r"[,;\s]+", text):
                candidate = token.strip()
                if not candidate:
                    continue
                match = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", candidate)
                if match:
                    start = int(match.group(1))
                    end = int(match.group(2) or start)
                    if 1 <= start <= end <= 65535:
                        intervals.append((start, end))
                    continue
                service_match = re.search(r"\b(\d{1,5})/(?:tcp|udp)\b", candidate, flags=re.IGNORECASE)
                if service_match:
                    port = int(service_match.group(1))
                    if 1 <= port <= 65535:
                        intervals.append((port, port))

        add(base_ports)
        if ctx.target.port:
            add(str(ctx.target.port))
        for bucket in ("open_ports", "ports_services", "services"):
            for item in ctx.recon.get(bucket, []) or []:
                add(item)
        if not intervals:
            return base_ports
        merged: list[list[int]] = []
        for start, end in sorted(set(intervals)):
            if merged and start <= merged[-1][1] + 1:
                merged[-1][1] = max(merged[-1][1], end)
            else:
                merged.append([start, end])
        return ",".join(str(start) if start == end else f"{start}-{end}" for start, end in merged)

    async def run_nuclei(self, ctx: ScanContext, *, network_only: bool = False,
                         dast_only: bool = False) -> list[Finding]:
        binary = self._resolve_binary("nuclei", "nuclei")
        if not binary:
            Console.warn("Nuclei no encontrado en PATH")
            ctx.recon.setdefault('external_coverage', []).append({'tool': 'nuclei', 'state': 'unavailable'})
            return []
        await self._ensure_nuclei_templates_fresh(binary, ctx)
        built = self._nuclei_profiles(binary, ctx)
        # Target lists are temporary inputs; the exact command stays in the observability log.
        target_lists = {Path(cmd[cmd.index("-l") + 1]) for _name, cmd, _out in built if "-l" in cmd}
        profiles = [item for item in built if self.config.external_profile_enabled("nuclei", item[0])]
        try:
            return await self._run_nuclei_profiles(ctx, profiles, network_only=network_only, dast_only=dast_only)
        finally:
            for path in target_lists:
                with contextlib.suppress(OSError):
                    path.unlink()

    async def _run_nuclei_profiles(self, ctx: ScanContext, profiles: list[tuple[str, list[str], Path]], *,
                                   network_only: bool = False, dast_only: bool = False) -> list[Finding]:
        if network_only:
            profiles = [item for item in profiles if item[0] == 'network_services_scan']
        if dast_only:
            # Follow-up pass: only parameterized URLs found after the first run (ZAP spider).
            profiles = [item for item in profiles if item[0] == 'dast_scan']
            if not profiles:
                return []
        profiles.sort(key=lambda item: {
            'vulnerability_scan': 0, 'cve_scan': 1, 'network_services_scan': 2,
            'dast_scan': 3, 'conservative_scan': 4}.get(item[0], 5))
        all_findings: list[Finding] = []
        seen: set[str] = set()
        if not profiles:
            Console.warn("Nuclei omitido: no hay perfiles habilitados en config.yaml")
            return []
        for name, cmd, export_path in profiles:
            await self.config.runtime_control.wait_if_paused()
            if self.config.runtime_control.finish_requested:
                Console.warn(f"Perfil Nuclei omitido por finalizacion ordenada: {name}")
                break
            if export_path.exists():
                export_path.unlink()
            Console.step(f"Nuclei perfil iniciado: {name}")
            Console.step(f"Nuclei comando [{name}]: {self._format_command(cmd)}")
            if self.config.telemetry:
                self.config.telemetry.external_start("nuclei", name, ctx.target.display, cmd)
            profile_timeout = self.config.external_profile_timeout("nuclei", name, self.config.nuclei_timeout)
            stdout, stderr, timed_out, returncode, duration = await self._run_command(cmd, profile_timeout)
            if timed_out:
                Console.warn(f"Timeout en perfil Nuclei: {name}")
            elif returncode not in {0, None}:
                Console.warn(f"Perfil Nuclei finalizo con codigo {returncode}: {clean_text(stderr, 220)}")
            findings, parser_error = self._parse_nuclei_with_status(ctx, export_path, stdout)
            ctx.recon.setdefault('external_coverage', []).append({
                'tool': 'nuclei', 'profile': name, 'returncode': returncode,
                'timed_out': timed_out, 'parsed': len(findings), 'parser_error': parser_error,
                'state': 'partial' if timed_out or returncode != 0 or parser_error else 'completed',
                'export': str(export_path), 'duration_seconds': round(duration, 2),
            })
            empty_reason = self._nuclei_empty_reason(
                returncode,
                timed_out,
                stderr,
                stdout,
                export_path,
                len(findings),
                parser_error,
            )
            if empty_reason and not empty_reason.startswith('Nuclei completo correctamente:'):
                ctx.recon['external_coverage'][-1]['state'] = 'partial'
                ctx.recon['external_coverage'][-1]['reason'] = empty_reason
            self._log_external(
                "nuclei",
                name,
                cmd,
                returncode,
                timed_out,
                stderr,
                stdout,
                export_path,
                duration=duration,
                parsed_count=len(findings),
                empty_reason=empty_reason,
                target=ctx.target.display,
            )
            if findings:
                Console.ok(f"Nuclei perfil util: {name} ({len(findings)} hallazgo(s))")
                for finding in findings:
                    if finding.fingerprint not in seen:
                        seen.add(finding.fingerprint)
                        all_findings.append(finding)
            elif empty_reason.startswith('Nuclei completo correctamente:'):
                Console.ok(f"Nuclei {name}: completado sin coincidencias")
            else:
                Console.warn(f"Nuclei {name}: {empty_reason}")
            Console.ok(f"Nuclei perfil finalizado: {name} rc={returncode} duracion={duration:.1f}s parseados={len(findings)}")
        return all_findings

    async def run_zap(self, ctx: ScanContext) -> list[Finding]:
        self._validate_zap_connection()
        mode = self.config.zap_mode
        if mode == "active" and not self.config.policy.allow_state_changing_api_tests:
            Console.warn("Modo activo de ZAP degradado a baseline por politica")
            mode = "baseline"
        slug = self._slug(ctx.target.display)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        export_path = self._external_report_path("zap", f"zap_alerts_{slug}_{stamp}.json")
        command_label = ["ZAP API", self.config.zap_api_url, f"mode={mode}"]
        started = time.monotonic()
        zap_process: asyncio.subprocess.Process | None = None
        started_daemon = False
        owned_authenticated = False
        ready = False
        ctx.recon['_zap_export_path'] = str(export_path)
        ctx.recon['_zap_cached_alerts'] = []
        # ZAP's DOM XSS rule and AJAX spider drive a real browser that saves
        # fonts/favicons/PDFs of the target into the user's Downloads folder.
        download_guard = DownloadGuard({urllib.parse.urlparse(ctx.target.url).hostname or ''})
        Console.step(f"Integracion ZAP iniciada: modo={mode} -> {ctx.target.url}")
        if self.config.telemetry:
            self.config.telemetry.external_start("zap", mode, ctx.target.display, command_label)
        try:
            ready = await self._zap_wait_ready(self.config.zap_startup_timeout if not self.config.zap_start_daemon else 3)
            if ready and not getattr(self.config, "zap_api_key", ""):
                ready = False
                raise RuntimeError("Existing ZAP requires a configured API key; set SCAN_TITAN_ZAP_API_KEY. No scan was started.")
            if not ready:
                if not self.config.zap_start_daemon:
                    reason = "La API de ZAP no responde y start_daemon=false."
                    ctx.recon.setdefault('external_coverage', []).append({'tool': 'zap', 'state': 'unavailable', 'reason': reason})
                    Console.warn(reason)
                    self._log_external(
                        "zap",
                        mode,
                        command_label,
                        -1,
                        False,
                        reason,
                        "",
                        export_path,
                        duration=time.monotonic() - started,
                        parsed_count=0,
                        empty_reason=reason,
                        target=ctx.target.display,
                    )
                    return []
                self._validate_zap_connection(managed=True)
                binary = self._resolve_zap_binary()
                if not binary:
                    reason = "No se encontro el binario de ZAP en PATH ni en rutas comunes de Windows."
                    ctx.recon.setdefault('external_coverage', []).append({'tool': 'zap', 'state': 'unavailable', 'reason': reason})
                    Console.warn(reason)
                    self._log_external(
                        "zap",
                        mode,
                        ["zap.bat", "-daemon"],
                        -1,
                        False,
                        reason,
                        "",
                        export_path,
                        duration=time.monotonic() - started,
                        parsed_count=0,
                        empty_reason=reason,
                        target=ctx.target.display,
                    )
                    return []
                daemon_cmd = self._zap_daemon_command(binary)
                Console.step(f"ZAP daemon comando: {self._format_command(daemon_cmd)}")
                daemon_cwd = str(Path(binary).resolve().parent)
                daemon_log = self._external_report_path('zap', f'zap_daemon_{stamp}.log')
                with daemon_log.open('ab') as startup_log:
                    zap_process = await asyncio.create_subprocess_exec(
                        *daemon_cmd, stdout=startup_log, stderr=asyncio.subprocess.STDOUT,
                        cwd=daemon_cwd,
                    )
                ctx.recon['zap_daemon_log'] = str(daemon_log)
                started_daemon = True
                ready = await self._zap_wait_ready(self.config.zap_startup_timeout)
            if not ready:
                reason = "El daemon de ZAP no quedo listo antes del timeout de inicio."
                ctx.recon.setdefault('external_coverage', []).append({
                    'tool': 'zap', 'state': 'startup_failed', 'reason': reason,
                    'daemon_log': ctx.recon.get('zap_daemon_log', '')})
                Console.warn(reason)
                self._log_external(
                    "zap",
                    mode,
                    command_label,
                    -1,
                    True,
                    reason,
                    "",
                    export_path,
                    duration=time.monotonic() - started,
                    parsed_count=0,
                    empty_reason=reason,
                    target=ctx.target.display,
                )
                return []

            if started_daemon:
                ready = False
                await self._zap_assert_managed_auth()
                owned_authenticated = True
                ready = True
            version = await self._zap_api("core/view/version")
            Console.ok(f"API de ZAP lista: version={version.get('version', '-')}")
            await self._zap_rule_inventory(ctx)
            context_name = f'scan_titan_{slug}_{uuid.uuid4().hex[:8]}'
            context = await self._zap_api('context/action/newContext', {'contextName': context_name})
            context_id = str(context.get('contextId', ''))
            if not context_id.isdigit():
                raise RuntimeError('ZAP did not return a valid contextId')
            ctx.recon['_zap_context_name'] = context_name
            ctx.recon['_zap_context_id'] = context_id
            origin = self._origin_url(ctx.target.url).rstrip('/')
            await self._zap_api('context/action/includeInContext', {
                'contextName': context_name, 'regex': re.escape(origin) + r'(?:/.*)?'})
            await self._zap_api('context/action/setContextInScope', {'contextName': context_name, 'booleanInScope': 'true'})
            seeds = self._zap_seed_urls(ctx)
            accessed = await self._zap_access_urls(ctx, seeds)
            spider_count = 0
            ajax_count = 0
            api_imports = await self._zap_import_api_definitions(ctx)
            if mode in {"baseline", "active"}:
                spider_count = await self._zap_spider(ctx, ctx.target.url)
                if getattr(self.config, 'zap_ajax_spider', False):
                    ajax_count = await self._zap_ajax_spider(ctx, ctx.target.url)
            passive_records = await self._zap_wait_passive(ctx)
            active_count = 0
            active_completed = True
            active_progress = 100
            active_stop_reason = ""
            if mode == "active":
                active_count, active_completed, active_progress, active_stop_reason = await self._zap_active_scan(
                    ctx,
                    ctx.target.url,
                )
                passive_records = await self._zap_wait_passive(ctx)
            alerts = await self._zap_checkpoint(ctx, 'finished' if active_completed else 'partial')
            raw_alert_count = len(alerts)
            alerts, filtered_zap_alerts = await self._filter_zap_soft_auth_redirect_alerts(ctx, alerts)
            if filtered_zap_alerts:
                Console.ok(f"Falsos positivos ZAP por redireccion a login filtrados: {len(filtered_zap_alerts)}")
            urls_payload = await self._zap_api("core/view/urls")
            self._zap_merge_recon(ctx, alerts, urls_payload)
            export_payload = {
                "schema": "scan_titan_zap_alerts_v1",
                "target": ctx.target.url,
                "mode": mode,
                "version": version.get("version", ""),
                "accessed_urls": accessed,
                "spider_records": spider_count,
                "ajax_spider_records": ajax_count,
                "api_definitions_imported": api_imports,
                "active_scope": ctx.recon.get('zap_active_scope', ''),
                "active_records": active_count,
                "active_completed": active_completed,
                "active_progress": active_progress,
                "active_stop_reason": active_stop_reason,
                "passive_records_remaining": passive_records,
                "raw_alert_count": raw_alert_count,
                "filtered_soft_auth_alerts": filtered_zap_alerts,
                "alerts": alerts,
                "stages": ctx.recon.get('zap_stages', {}),
            }
            export_path.write_text(json.dumps(export_payload, indent=2, ensure_ascii=False), encoding="utf-8")
            findings = self._parse_zap_alerts(ctx, alerts)
            stages = ctx.recon.get('zap_stages', {})
            complete = (active_completed and passive_records == 0
                        and not ctx.recon.get('zap_alerts_capped')
                        and not ctx.recon.get('zap_rule_inventory', {}).get('missing_baseline_rules') and all(
                stage.get('state') == 'completed' for stage in stages.values())
                        )
            ctx.recon.setdefault('external_coverage', []).append({
                'tool': 'zap', 'state': 'completed' if complete else 'partial',
                'parsed': len(findings), 'raw_alerts': raw_alert_count,
                'stages': stages, 'export': str(export_path),
                'alerts_capped': ctx.recon.get('zap_alerts_capped', False),
                'rule_inventory': ctx.recon.get('zap_rule_inventory', {}),
            })
            pending_rules = (stages.get('ascan') or {}).get('pending_rules') or []
            partial_reason = (
                f"El escaneo activo de ZAP se detuvo en {active_progress}% ({active_stop_reason})."
                + (f" Reglas sin completar ({len(pending_rules)}): {', '.join(pending_rules[:12])}"
                   + ("..." if len(pending_rules) > 12 else "") if pending_rules else "")
                if not active_completed
                else ("Cobertura ZAP parcial; revisar etapas y limite de alertas." if not complete else "")
            )
            empty_reason = partial_reason or ("" if findings else (
                "ZAP finalizo sin alertas reportables."
                + (
                    f" Se filtraron {len(filtered_zap_alerts)} falso(s) positivo(s) por redireccion a login."
                    if filtered_zap_alerts
                    else ""
                )
            ))
            self._log_external(
                "zap",
                mode,
                command_label,
                0,
                active_stop_reason == "timeout",
                partial_reason,
                json.dumps(
                    {
                        "version": version.get("version", ""),
                        "alerts": len(alerts),
                        "raw_alerts": raw_alert_count,
                        "filtered_soft_auth": len(filtered_zap_alerts),
                        "accessed": accessed,
                        "spider": spider_count,
                        "active": active_count,
                    },
                    ensure_ascii=False,
                ),
                export_path,
                duration=time.monotonic() - started,
                parsed_count=len(findings),
                empty_reason=empty_reason,
                target=ctx.target.display,
            )
            Console.ok(
                "ZAP finalizado: "
                f"modo={mode} urls_accedidas={accessed} spider={spider_count} ajax={ajax_count} "
                f"api_importadas={api_imports} alcance_activo={ctx.recon.get('zap_active_scope', '-')} "
                f"activo={active_count} alertas={len(alerts)}/{raw_alert_count} hallazgos={len(findings)}"
            )
            return findings
        except Exception as exc:
            reason = clean_text(exc, 500)
            partial_alerts = ctx.recon.get('_zap_cached_alerts', [])
            if ready:
                try:
                    partial_alerts = await self._zap_checkpoint(ctx, 'failed_partial')
                except Exception:
                    pass
            partial_findings = self._parse_zap_alerts(ctx, partial_alerts)
            ctx.recon.setdefault('external_coverage', []).append({
                'tool': 'zap', 'state': 'failed_partial', 'reason': reason,
                'parsed': len(partial_findings), 'export': str(export_path),
            })
            Console.warn(f"Integracion ZAP fallida: {reason}")
            self._log_external(
                "zap",
                mode,
                command_label,
                -1,
                False,
                reason,
                "",
                export_path,
                duration=time.monotonic() - started,
                parsed_count=len(partial_findings),
                empty_reason=reason,
                target=ctx.target.display,
            )
            return partial_findings
        finally:
            if ctx.recon.pop('_zap_ajax_running', None):
                with contextlib.suppress(Exception):
                    await self._zap_api('ajaxSpider/action/stop', timeout=5)
            for component, scan_id in ctx.recon.pop('_zap_running', {}).items():
                with contextlib.suppress(Exception):
                    await self._zap_api(f'{component}/action/stop', {'scanId': scan_id}, timeout=5)
            await self._zap_restore_scan_exclusions(ctx)
            context_name = ctx.recon.pop('_zap_context_name', '')
            if context_name:
                with contextlib.suppress(Exception):
                    await self._zap_api('context/action/removeContext', {'contextName': context_name}, timeout=5)
            if started_daemon:
                if not owned_authenticated:
                    if zap_process is not None:
                        await self._terminate_process(zap_process)
                elif self.config.zap_shutdown_after_scan:
                    await self._zap_shutdown(zap_process)
            self._zap_quarantine_downloads(ctx, download_guard, slug, stamp)

    def _zap_quarantine_downloads(self, ctx: ScanContext, guard: DownloadGuard, slug: str, stamp: str) -> None:
        """Move browser downloads triggered by ZAP out of the user's Downloads folder."""
        try:
            dest = self.external_reports_dir / f"zap_browser_downloads_{slug}_{stamp}"
            moved = guard.quarantine(dest)
        except Exception as exc:  # never let hygiene break the scan
            Console.warn(f"No se pudieron revisar las descargas del navegador de ZAP: {clean_text(exc, 160)}")
            return
        if moved:
            ctx.recon['zap_browser_downloads'] = moved
            Console.warn(
                f"Navegador de ZAP descargo {len(moved)} archivo(s) del objetivo en Descargas; "
                f"movidos fuera de Descargas a {dest}")

    async def _zap_exclude_static_assets(self, ctx: ScanContext) -> None:
        """Keep the active scan (and its DOM XSS browser) off fonts, icons and binaries."""
        if not getattr(self.config, 'zap_exclude_static_assets', True):
            return
        regex = static_asset_regex(self._origin_url(ctx.target.url))
        try:
            current = await self._zap_api('ascan/view/excludedFromScan', timeout=10)
            existing = current.get('excludedFromScan', []) if isinstance(current, dict) else []
            if regex in existing:
                return
            await self._zap_api('ascan/action/excludeFromScan', {'regex': regex}, timeout=10)
            ctx.recon['_zap_scan_exclusion'] = {'regex': regex, 'previous': list(existing)}
        except Exception as exc:
            Console.warn(f"ZAP no acepto la exclusion de recursos estaticos: {clean_text(exc, 160)}")

    async def _zap_restore_scan_exclusions(self, ctx: ScanContext) -> None:
        """Remove only our exclusion so a shared ZAP instance keeps its own list."""
        saved = ctx.recon.pop('_zap_scan_exclusion', None)
        if not saved:
            return
        with contextlib.suppress(Exception):
            await self._zap_api('ascan/action/clearExcludedFromScan', timeout=10)
            for regex in saved.get('previous', []):
                await self._zap_api('ascan/action/excludeFromScan', {'regex': regex}, timeout=10)

    async def _zap_rule_inventory(self, ctx: ScanContext) -> None:
        rules = await self._zap_api('pscan/view/scanners', timeout=10)
        scanners = rules.get('scanners', [])
        enabled = {str(item.get('id')) for item in scanners if isinstance(item, dict)
                   and str(item.get('enabled', '')).lower() == 'true'
                   and str(item.get('alertThreshold', '')).upper() != 'OFF'}
        baseline = {'10010', '10020', '10021'}
        missing = sorted(baseline - enabled)
        ctx.recon['zap_rule_inventory'] = {'passive_rules_loaded': len(scanners),
                                         'passive_rules_enabled': len(enabled),
                                         'missing_baseline_rules': missing}
        if missing:
            Console.warn(f'ZAP cobertura pasiva incompleta: reglas base ausentes/desactivadas={missing}; revise complementos y zap_daemon*.log')

    # ZAP riskId values: 3=High, 2=Medium, 1=Low, 0=Informational.
    ZAP_RISK_ORDER = ('3', '2', '1', '0')

    async def _zap_checkpoint(self, ctx: ScanContext, state: str) -> list[dict[str, Any]]:
        """Page alerts by descending risk and persist them before the next phase.

        ZAP returns alerts ordered by creation id. Passive instances (headers,
        cookies, User Agent Fuzzer) are raised first, so a plain capped listing
        silently discarded the later active-scan alerts. Paging per risk level
        guarantees the cap only ever truncates the lowest risks.
        """
        alerts: list[dict[str, Any]] = []
        cap = max(1, self.config.zap_max_alerts)
        base = self._origin_url(ctx.target.url)
        capped = False
        for risk_id in self.ZAP_RISK_ORDER:
            start = 0
            while len(alerts) < cap:
                count = min(100, cap - len(alerts))
                payload = await self._zap_api('core/view/alerts', {
                    'baseurl': base, 'start': str(start), 'count': str(count),
                    'riskId': risk_id}, timeout=10)
                page = payload.get('alerts', [])
                if not isinstance(page, list):
                    raise RuntimeError('Invalid ZAP alerts payload')
                if any(not isinstance(item, dict) for item in page):
                    raise RuntimeError('Invalid ZAP alert entry')
                alerts.extend(page)
                start += len(page)
                if len(page) < count:
                    break
            else:
                capped = True
            if len(alerts) >= cap:
                capped = True
                break
        ctx.recon['zap_alerts_capped'] = capped
        ctx.recon['_zap_cached_alerts'] = alerts
        raw_path = ctx.recon.get('_zap_export_path')
        if raw_path:
            path = Path(raw_path)
            temporary = path.with_suffix('.tmp')
            temporary.write_text(json.dumps({
                'schema': 'scan_titan_zap_alerts_v2', 'target': ctx.target.url,
                'state': state, 'stages': ctx.recon.get('zap_stages', {}), 'alerts': alerts,
            }, indent=2, ensure_ascii=False), encoding='utf-8')
            temporary.replace(path)
        return alerts

    async def _zap_scan_requests(self, scan_id: str) -> int | None:
        """Requests sent so far by an active scan: liveness even when % does not move."""
        with contextlib.suppress(Exception):
            payload = await self._zap_api('ascan/view/scans', timeout=10)
            for scan in payload.get('scans', []) or []:
                if str(scan.get('id')) == str(scan_id):
                    return int(scan.get('reqCount') or 0)
        return None

    async def _zap_pending_rules(self, scan_id: str) -> list[str]:
        """Active-scan rules that did not complete (reported when the scan is stopped)."""
        pending: list[str] = []
        with contextlib.suppress(Exception):
            payload = await self._zap_api('ascan/view/scanProgress', {'scanId': scan_id}, timeout=15)
            for entry in payload.get('scanProgress', []) or []:
                if not isinstance(entry, dict):
                    continue
                for host in entry.get('HostProcess', []) or []:
                    plugin = host.get('Plugin') if isinstance(host, dict) else None
                    if isinstance(plugin, list) and len(plugin) >= 4 and str(plugin[3]) not in {'Complete', 'Skipped'}:
                        pending.append(f'{plugin[0]} ({plugin[3]})')
        return pending[:80]

    async def _zap_poll_scan(self, ctx: ScanContext, component: str, scan_id: str,
                             timeout: int) -> tuple[int, str]:
        active = component == 'ascan'
        hard_limit = timeout
        if active and int(timeout or 0) > 0:
            hard_limit = max(int(timeout), int(getattr(self.config, 'zap_active_max_timeout', 0) or 0))
        soft_deadline = self._external_deadline(timeout)
        deadline = self._external_deadline(hard_limit)
        progress = -1
        requests_seen = -1
        extended = False
        changed = time.monotonic()
        checkpoint_at = 0.0
        reason = 'timeout'
        ctx.recon.setdefault('_zap_running', {})[component] = scan_id
        try:
            while self._deadline_open(deadline):
                await self.config.runtime_control.wait_if_paused()
                if self.config.runtime_control.finish_requested:
                    reason = 'finalizacion_solicitada'
                    break
                payload = await self._zap_api(f'{component}/view/status', {'scanId': scan_id}, timeout=10)
                current = int(payload['status'])
                if current > progress:
                    changed = time.monotonic()
                    progress = current
                if active:
                    requests = await self._zap_scan_requests(scan_id)
                    if requests is not None and requests > requests_seen:
                        if requests_seen >= 0:
                            changed = time.monotonic()
                        requests_seen = requests
                    if not extended and soft_deadline is not None and not self._deadline_open(soft_deadline):
                        extended = True
                        Console.step(f"ZAP activo supera {timeout}s y sigue avanzando ({progress}%, "
                                     f"{max(0, requests_seen)} peticiones): continua hasta "
                                     f"{self._timeout_text(hard_limit)} mientras progrese")
                label = f'{progress}%' + (f' {requests_seen} req' if active and requests_seen >= 0 else '')
                ctx.heartbeat(f'zap_{component}', label, progress, 0)
                if time.monotonic() >= checkpoint_at:
                    await self._zap_checkpoint(ctx, 'running')
                    checkpoint_at = time.monotonic() + 15
                if progress >= 100:
                    reason = 'completed'
                    break
                if time.monotonic() - changed >= getattr(self.config, 'zap_progress_timeout', 180):
                    reason = 'stalled'
                    break
                await asyncio.sleep(2)
            return max(0, progress), reason
        finally:
            pending: list[str] = []
            if reason != 'completed':
                if active:
                    pending = await self._zap_pending_rules(scan_id)
                with contextlib.suppress(Exception):
                    await self._zap_api(f'{component}/action/stop', {'scanId': scan_id}, timeout=5)
            ctx.recon['_zap_running'].pop(component, None)
            stage: dict[str, Any] = {'state': reason, 'progress': max(0, progress)}
            if active:
                stage.update(requests=max(0, requests_seen), extended=extended, hard_limit=hard_limit)
                if pending:
                    stage['pending_rules'] = pending
            ctx.recon.setdefault('zap_stages', {})[component] = stage

    def _resolve_zap_binary(self) -> str | None:
        resolved = self._resolve_binary("zap", "zap.bat")
        if resolved:
            return resolved
        for name in ("zap.bat", "zap", "zaproxy"):
            resolved = shutil.which(name)
            if resolved:
                return resolved
        common_paths = [
            Path(r"C:\Program Files\ZAP\Zed Attack Proxy\zap.bat"),
            Path(r"C:\Program Files\OWASP\Zed Attack Proxy\zap.bat"),
            Path(r"C:\Program Files (x86)\ZAP\Zed Attack Proxy\zap.bat"),
            Path(r"C:\Program Files (x86)\OWASP\Zed Attack Proxy\zap.bat"),
        ]
        for path in common_paths:
            if path.exists():
                return str(path)
        return None

    def _validate_zap_connection(self, *, managed: bool = False) -> None:
        url = str(getattr(self.config, "zap_api_url", ""))
        if any(ord(char) < 32 for char in url):
            raise ValueError("Invalid ZAP API URL")
        try:
            parsed = urllib.parse.urlsplit(url)
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError:
            raise ValueError("Invalid ZAP API URL or port") from None
        if (parsed.scheme not in {"http", "https"} or not parsed.hostname
                or parsed.username is not None or parsed.password is not None
                or parsed.query or parsed.fragment):
            raise ValueError("ZAP API URL must be HTTP(S), without credentials, query or fragment")
        key = getattr(self.config, "zap_api_key", "")
        if not isinstance(key, str) or any(ord(char) < 32 for char in key):
            raise ValueError("Invalid ZAP API key")
        if managed:
            host = getattr(self.config, "zap_host", "127.0.0.1")
            daemon_port = getattr(self.config, "zap_port", 8090)
            local = {"127.0.0.1", "::1", "localhost"}
            if (host not in local or parsed.hostname != host or parsed.scheme != "http"
                    or parsed.path not in {"", "/"} or port != daemon_port
                    or not isinstance(daemon_port, int) or not 1 <= daemon_port <= 65535):
                raise ValueError("Managed ZAP must bind loopback with a matching local API URL/port; configure an external authenticated instance for remote use")

    def _zap_daemon_command(self, binary: str) -> list[str]:
        self._validate_zap_connection(managed=True)
        if not getattr(self.config, "zap_api_key", ""):
            self.config.zap_api_key = secrets.token_urlsafe(32)
        daemon_home = self.external_reports_dir / 'zap_runtime'
        daemon_home.mkdir(parents=True, exist_ok=True)
        host = self.config.zap_host
        api_address = "::1" if host == "::1" else "127.0.0.1"
        return [
            binary, "-daemon", "-silent", "-dir", str(daemon_home.resolve()),
            "-host", host, "-port", str(self.config.zap_port),
            "-config", f"api.addrs.addr.name={api_address}",
            "-config", "api.addrs.addr.regex=false",
            "-config", "api.disablekey=false",
            "-config", "api.nokeyforsafeops=false",
            "-config", "api.reportpermerrors=true",
            "-config", f"api.key={self.config.zap_api_key}",
        ]

    async def _zap_assert_managed_auth(self) -> None:
        """Reject an unprotected service that may have won a daemon startup race."""
        await self._zap_api("core/view/sites", timeout=5)
        url = f"{self.config.zap_api_url}/JSON/core/view/sites/"
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=5), trust_env=False) as session:
            async with session.get(url, allow_redirects=False) as response:
                if response.status in {401, 403}:
                    return
                if response.status == 400:
                    try:
                        denial = json.loads(await response.text(errors="replace"))
                    except (ValueError, TypeError):
                        denial = None
                    if isinstance(denial, dict) and str(denial.get("code", "")).lower() == "bad_api_key":
                        return
                raise RuntimeError("Managed ZAP did not enforce API authentication; no scan was started")

    async def _zap_wait_ready(self, timeout_seconds: int) -> bool:
        deadline = time.monotonic() + max(1, timeout_seconds)
        while time.monotonic() < deadline:
            try:
                result = await self._zap_api("core/view/version", timeout=5)
                if result.get("version"):
                    return True
            except Exception:
                await asyncio.sleep(2.0)
        return False

    async def _zap_api(
        self,
        path: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: int | None = None,
    ) -> dict[str, Any]:
        self._validate_zap_connection()
        clean_path = path.strip("/")
        key = getattr(self.config, "zap_api_key", "")
        if not key and clean_path != "core/view/version":
            raise RuntimeError("ZAP API key required before requesting scan data or actions")
        url = f"{self.config.zap_api_url}/JSON/{clean_path}/"
        query = {str(k): str(v) for k, v in (params or {}).items() if v is not None}
        if any(name.lower() == "apikey" for name in query):
            raise ValueError("ZAP credentials are managed by the client, not query parameters")
        headers = {"X-ZAP-API-Key": key} if key else {}
        request_timeout = aiohttp.ClientTimeout(total=max(3, int(timeout or min(self.config.zap_timeout, 30))))
        async with aiohttp.ClientSession(timeout=request_timeout, trust_env=False) as session:
            async with session.get(url, params=query, headers=headers, allow_redirects=False) as response:
                if response.status != 200:
                    raise RuntimeError(f"ZAP API returned HTTP {response.status}; redirects are disabled")
                reader = getattr(response, "read", None)
                text = decode_tool_bytes(await reader()) if reader else await response.text(errors="replace")
        try:
            data = json.loads(text or "{}")
        except json.JSONDecodeError:
            raise RuntimeError(f"ZAP returned a non-JSON response from {clean_path}") from None
        if isinstance(data, dict) and data.get("code"):
            code = str(data.get("code"))
            if key:
                code = code.replace(key, "[REDACTED]")
            message = str(data.get("message") or data.get("detail") or "")
            if key:
                message = message.replace(key, "[REDACTED]")
            if code.lower() in {"bad_api_key", "unauthorized"}:
                raise RuntimeError(
                    "ZAP rechazo la API key configurada. Defina tools.zap.api_key o permita que Scan Titan inicie ZAP."
                )
            raise RuntimeError(f"Error API ZAP {code}: {message}")
        return data if isinstance(data, dict) else {}

    def _zap_seed_urls(self, ctx: ScanContext) -> list[str]:
        seeds: list[str] = [ctx.target.url]
        for key in ("discovered_paths", "unauthenticated_routes", "raw_routes"):
            for item in ctx.recon.get(key, []) or []:
                seeds.append(self._zap_url_from_recon_item(ctx, item))
        for item in ctx.recon.get("endpoints", []) or []:
            if isinstance(item, dict):
                seeds.append(str(item.get("url") or ""))
            else:
                seeds.append(str(item or ""))
        clean: list[str] = []
        seen: set[str] = set()
        for raw in seeds:
            url = self._zap_normalize_seed(ctx, raw)
            if not url:
                continue
            key = url.lower()
            if key not in seen:
                seen.add(key)
                clean.append(url)
            if len(clean) >= max(1, self.config.zap_max_seed_urls):
                break
        return clean

    def _zap_url_from_recon_item(self, ctx: ScanContext, item: Any) -> str:
        if isinstance(item, dict):
            return str(item.get("url") or item.get("path") or "")
        text = str(item or "").strip()
        if not text:
            return ""
        if self._zap_reject_non_url_artifact(text):
            return ""
        match = re.search(r"https?://[^\s,|)]+", text)
        if match:
            return match.group(0)
        first = text.split()[0].strip()
        if first.startswith("/"):
            return urllib.parse.urljoin(ctx.target.url, first)
        return first

    def _zap_normalize_seed(self, ctx: ScanContext, raw: str) -> str:
        value = str(raw or "").strip()
        value = value.strip("'\"`[](){}<>,;")
        if not value:
            return ""
        if self._zap_reject_non_url_artifact(value):
            return ""
        if value.startswith(("http://", "https://")):
            parsed = urllib.parse.urlparse(value)
            if not self._zap_valid_same_target_url(ctx, parsed):
                return ""
            clean_path = parsed.path or "/"
            if self._zap_reject_non_url_artifact(clean_path):
                return ""
            return parsed._replace(path=clean_path, params="", fragment="").geturl()
        if re.match(r"^[a-z][a-z0-9+.-]*://", value, re.I):
            return ""
        if value.startswith("/"):
            if self._zap_reject_non_url_artifact(value):
                return ""
            return urllib.parse.urljoin(ctx.target.url, value)
        return ""

    @staticmethod
    def _zap_reject_non_url_artifact(value: str) -> bool:
        text = str(value or "").strip()
        if not text:
            return True
        if any(token in text for token in ('"*://', "'*://", "*://", "*.", "*", '"', "`")):
            return True
        if any(ch in text for ch in ("\r", "\n", "\t")):
            return True
        lowered = text.lower()
        artifact_markers = (
            "script-src",
            "connect-src",
            "img-src",
            "frame-src",
            "default-src",
            "style-src",
            "child-src",
            "font-src",
            "media-src",
            "worker-src",
            "manifest-src",
            "wss://*",
            "ws://*",
            "data:",
            "blob:",
            "filesystem:",
            "nonce-",
            "sha256-",
            "sha384-",
            "sha512-",
            "coin-hive",
            "coinhive",
            "jsecoin",
        )
        if any(marker in lowered for marker in artifact_markers):
            return True
        if re.search(r"\s+(src|href|connect|img|frame|font|style)-", lowered):
            return True
        if re.search(r"[\x00-\x1f]", text):
            return True
        return False

    @staticmethod
    def _zap_valid_same_target_url(ctx: ScanContext, parsed: urllib.parse.ParseResult) -> bool:
        if parsed.scheme not in {"http", "https"}:
            return False
        if not parsed.hostname:
            return False
        expected = urllib.parse.urlparse(ctx.target.url)
        if not expected.hostname:
            return False
        if parsed.hostname.lower() != expected.hostname.lower():
            return False
        if parsed.port and expected.port and parsed.port != expected.port:
            return False
        if parsed.username or parsed.password:
            return False
        return True

    async def _zap_access_urls(self, ctx: ScanContext, urls: list[str]) -> int:
        accessed = 0
        invalid_rejections = 0
        api_errors = 0
        for index, url in enumerate(urls, start=1):
            await self.config.runtime_control.wait_if_paused()
            if self.config.runtime_control.finish_requested:
                break
            Console.heartbeat("zap_access", clean_text(url, 80), index, accessed)
            try:
                await self._zap_api("core/action/accessUrl", {"url": url, "followRedirects": "false"}, timeout=20)
                accessed += 1
            except Exception as exc:
                message = clean_text(exc, 180)
                lowered = message.lower()
                if "illegal_parameter" in lowered or "parametro facilitado" in lowered or "parámetro facilitado" in lowered:
                    invalid_rejections += 1
                    if invalid_rejections <= 3:
                        Console.warn(f"ZAP omitio URL semilla invalida: {clean_text(url, 80)}")
                else:
                    api_errors += 1
                    if api_errors <= 5:
                        Console.warn(f"ZAP no pudo acceder la URL semilla: {clean_text(url, 80)} :: {message}")
            await asyncio.sleep(0.15)
        if invalid_rejections > 3:
            Console.warn(f"ZAP omitio {invalid_rejections} URL(s) semilla invalidas antes de escanear.")
        if api_errors > 5:
            Console.warn(f"ZAP registro {api_errors} error(es) de acceso a semillas; revise External_Tools_Observability.html.")
        return accessed

    def _external_deadline(self, timeout_seconds: int) -> float | None:
        seconds = max(0, int(timeout_seconds or 0))
        return None if seconds == 0 else time.monotonic() + seconds

    @staticmethod
    def _deadline_open(deadline: float | None) -> bool:
        return deadline is None or time.monotonic() < deadline

    @staticmethod
    def _timeout_text(timeout_seconds: int) -> str:
        seconds = max(0, int(timeout_seconds or 0))
        return "sin limite" if seconds == 0 else f"{seconds}s"

    async def _zap_spider(self, ctx: ScanContext, url: str) -> int:
        Console.step(f"Spider ZAP iniciado -> {url}")
        scan = await self._zap_api(
            "spider/action/scan",
            {
                "url": url,
                "maxChildren": str(max(1, self.config.zap_max_children)),
                "recurse": "true",
                "contextName": ctx.recon.get('_zap_context_name'),
            },
            timeout=20,
        )
        scan_id = str(scan.get('scan', scan.get('scanId', '')))
        if not scan_id.isdigit():
            raise RuntimeError('ZAP spider did not return a valid scan ID')
        await self._zap_poll_scan(ctx, 'spider', scan_id, self.config.zap_spider_timeout)
        results = await self._zap_api("spider/view/results", {"scanId": scan_id}, timeout=20)
        found = results.get("results", [])
        if isinstance(found, list):
            ctx.recon["discovered_paths"] = sorted(
                set(ctx.recon.get("discovered_paths", []) + [str(item) for item in found])
            )[:1200]
            return len(found)
        return 0

    async def _zap_import_api_definitions(self, ctx: ScanContext) -> int:
        """Import same-origin OpenAPI/GraphQL definitions found by api_dast.

        Imported operations become site-tree nodes, so the active scan attacks
        documented API parameters that a link spider never reaches.
        """
        if not getattr(self.config, 'zap_import_api_definitions', True):
            return 0
        imported = 0
        records: list[dict[str, Any]] = []
        for spec in list(ctx.recon.get('api_specs', []) or [])[:5]:
            url = self._zap_normalize_seed(ctx, str(spec))
            if not url:
                continue
            try:
                await self._zap_api('openapi/action/importUrl', {
                    'url': url, 'contextId': ctx.recon.get('_zap_context_id')}, timeout=120)
                imported += 1
                records.append({'type': 'openapi', 'url': url, 'state': 'imported'})
            except Exception as exc:
                records.append({'type': 'openapi', 'url': url, 'state': 'failed',
                                'reason': clean_text(exc, 200)})
        for endpoint in list(ctx.recon.get('graphql_endpoints', []) or [])[:3]:
            url = self._zap_normalize_seed(ctx, str(endpoint))
            if not url:
                continue
            try:
                await self._zap_api('graphql/action/importUrl', {'endurl': url}, timeout=120)
                imported += 1
                records.append({'type': 'graphql', 'url': url, 'state': 'imported'})
            except Exception as exc:
                records.append({'type': 'graphql', 'url': url, 'state': 'failed',
                                'reason': clean_text(exc, 200)})
        if records:
            ctx.recon['zap_api_imports'] = records
            Console.ok(f"ZAP definiciones API importadas: {imported}/{len(records)}")
        return imported

    async def _zap_ajax_spider(self, ctx: ScanContext, url: str) -> int:
        """Run the browser-driven AJAX spider with a hard wall-clock limit."""
        timeout = max(30, int(getattr(self.config, 'zap_ajax_spider_timeout', 240)))
        stage = ctx.recon.setdefault('zap_stages', {})
        Console.step(f"AJAX Spider ZAP iniciado -> {url} ({self.config.zap_ajax_spider_browser})")
        try:
            await self._zap_api('ajaxSpider/action/setOptionBrowserId',
                                {'String': self.config.zap_ajax_spider_browser}, timeout=10)
            await self._zap_api('ajaxSpider/action/setOptionMaxDuration',
                                {'Integer': str(max(1, timeout // 60))}, timeout=10)
            await self._zap_api('ajaxSpider/action/scan', {
                'url': url, 'inScope': 'true', 'contextName': ctx.recon.get('_zap_context_name'),
                'subtreeOnly': 'false'}, timeout=30)
        except Exception as exc:
            stage['ajax_spider'] = {'state': 'unavailable', 'reason': clean_text(exc, 240)}
            Console.warn(f"AJAX Spider ZAP no disponible: {clean_text(exc, 200)}")
            return 0
        ctx.recon['_zap_ajax_running'] = True
        deadline = time.monotonic() + timeout + 30
        state = 'timeout'
        results = 0
        try:
            while time.monotonic() < deadline:
                await self.config.runtime_control.wait_if_paused()
                if self.config.runtime_control.finish_requested:
                    state = 'finalizacion_solicitada'
                    break
                status = await self._zap_api('ajaxSpider/view/status', timeout=10)
                counter = await self._zap_api('ajaxSpider/view/numberOfResults', timeout=10)
                with contextlib.suppress(TypeError, ValueError):
                    results = int(counter.get('numberOfResults', results))
                ctx.heartbeat('zap_ajax_spider', f'resultados={results}', results, 0)
                if str(status.get('status', '')).lower() == 'stopped':
                    state = 'completed'
                    break
                await asyncio.sleep(3)
        finally:
            if state != 'completed':
                with contextlib.suppress(Exception):
                    await self._zap_api('ajaxSpider/action/stop', timeout=5)
            ctx.recon.pop('_zap_ajax_running', None)
        # The AJAX spider stops itself at maxDuration; reaching it is a normal end.
        stage['ajax_spider'] = {'state': state, 'results': results}
        Console.ok(f"AJAX Spider ZAP finalizado: estado={state} resultados={results}")
        return results

    async def _zap_wait_passive(self, ctx: ScanContext) -> int:
        Console.step("Espera de analisis pasivo ZAP iniciada")
        deadline = self._external_deadline(self.config.zap_passive_timeout)
        remaining = -1
        last_remaining = None
        changed = time.monotonic()
        while self._deadline_open(deadline):
            await self.config.runtime_control.wait_if_paused()
            if self.config.runtime_control.finish_requested:
                break
            records = await self._zap_api("pscan/view/recordsToScan", timeout=10)
            remaining = int(records.get("recordsToScan") or 0)
            if remaining != last_remaining:
                changed = time.monotonic()
                last_remaining = remaining
            Console.heartbeat(
                "zap_passive",
                f"pendientes={remaining} limite={self._timeout_text(self.config.zap_passive_timeout)}",
                remaining,
                0,
            )
            if remaining <= 0:
                break
            if time.monotonic() - changed >= getattr(self.config, 'zap_progress_timeout', 180):
                break
            await asyncio.sleep(2.0)
        ctx.recon.setdefault('zap_stages', {})['passive'] = {
            'state': 'completed' if remaining == 0 else 'partial', 'remaining': remaining}
        await self._zap_checkpoint(ctx, 'passive_checkpoint')
        return remaining

    async def _zap_tune_active_scan(self) -> None:
        """More threads per host and a per-rule cap: one slow rule must not consume the whole budget."""
        options = {
            'ascan/action/setOptionThreadPerHost': getattr(self.config, 'zap_threads_per_host', 4),
            'ascan/action/setOptionMaxRuleDurationInMins': getattr(self.config, 'zap_max_rule_minutes', 8),
            'ascan/action/setOptionMaxScanDurationInMins': 0,
        }
        for endpoint, value in options.items():
            try:
                await self._zap_api(endpoint, {'Integer': str(int(value))}, timeout=10)
            except Exception as exc:
                Console.warn(f"ZAP no acepto {endpoint.rsplit('/', 1)[-1]}={value}: {clean_text(exc, 120)}")

    async def _zap_active_scan(self, ctx: ScanContext, url: str) -> tuple[int, bool, int, str]:
        Console.step(f"Analisis activo ZAP iniciado -> {url}")
        await self._zap_tune_active_scan()
        await self._zap_exclude_static_assets(ctx)
        context_id = ctx.recon.get('_zap_context_id')
        params = {"recurse": "true", "inScopeOnly": "true", "contextId": context_id}
        scan: dict[str, Any] = {}
        if context_id:
            # Scan every node of the same-origin context. Passing the target URL
            # restricted the attack to its subtree (e.g. /app/login), leaving the
            # spidered /api, /admin and sibling routes without active coverage.
            try:
                scan = await self._zap_api("ascan/action/scan", params, timeout=20)
                ctx.recon['zap_active_scope'] = 'context'
            except RuntimeError as exc:
                Console.warn(f"ZAP rechazo el escaneo por contexto; se usa la URL objetivo: {clean_text(exc, 160)}")
                scan = {}
        if not str(scan.get('scan', scan.get('scanId', ''))).isdigit():
            scan = await self._zap_api("ascan/action/scan", {**params, "url": url}, timeout=20)
            ctx.recon['zap_active_scope'] = 'target_subtree'
        scan_id = str(scan.get('scan', scan.get('scanId', '')))
        if not scan_id.isdigit():
            raise RuntimeError('ZAP active scan did not return a valid scan ID')
        progress, stop_reason = await self._zap_poll_scan(ctx, 'ascan', scan_id, self.config.zap_active_timeout)
        completed = progress >= 100
        messages = await self._zap_api("ascan/view/messagesIds", {"scanId": scan_id}, timeout=20)
        ids = messages.get("messagesIds", [])
        return len(ids) if isinstance(ids, list) else 0, completed, progress, '' if completed else stop_reason

    async def _zap_shutdown(self, process: asyncio.subprocess.Process | None) -> None:
        with contextlib.suppress(Exception):
            await self._zap_api("core/action/shutdown", timeout=5)
        if process is None:
            return
        try:
            await asyncio.wait_for(process.communicate(), timeout=12)
        except asyncio.TimeoutError:
            await self._terminate_process(process)
        except Exception:
            pass

    async def _filter_zap_soft_auth_redirect_alerts(
        self,
        ctx: ScanContext,
        alerts: list[Any],
    ) -> tuple[list[Any], list[dict[str, str]]]:
        if not alerts:
            return [], []
        baseline = None
        kept: list[Any] = []
        filtered: list[dict[str, str]] = []
        for alert in alerts:
            if not self._is_zap_external_redirect_alert(alert):
                kept.append(alert)
                continue
            url = str(alert.get("url") or "")
            if not self._is_same_target_url(ctx, url):
                kept.append(alert)
                continue
            if baseline is None:
                baseline = await self._zap_soft_auth_baseline(ctx)
            reason = await self._zap_soft_auth_filter_reason(ctx, alert, baseline)
            if not reason:
                kept.append(alert)
                continue
            filtered.append(
                {
                    "alert": str(alert.get("alert") or alert.get("name") or "ZAP alert"),
                    "plugin": str(alert.get("pluginId") or alert.get("alertRef") or ""),
                    "url": url,
                    "param": str(alert.get("param") or ""),
                    "attack": clean_text(alert.get("attack") or "", 180),
                    "reason": reason,
                }
            )
        if filtered:
            labels = [f"{item['alert']} @ {item['url']} :: {item['reason']}" for item in filtered[:120]]
            ctx.recon["zap_filtered_alerts"] = sorted(set(ctx.recon.get("zap_filtered_alerts", []) + labels))[:300]
        return kept, filtered

    def _is_zap_external_redirect_alert(self, alert: Any) -> bool:
        if not isinstance(alert, dict):
            return False
        title = str(alert.get("alert") or alert.get("name") or "").lower()
        plugin = str(alert.get("pluginId") or alert.get("alertRef") or "")
        return plugin == "20019" or any(
            token in title
            for token in (
                "external redirect",
                "redirección externa",
                "redireccion externa",
                "open redirect",
                "unvalidated redirect",
            )
        )

    def _is_same_target_url(self, ctx: ScanContext, url: str) -> bool:
        parsed = urllib.parse.urlparse(str(url or ""))
        if not parsed.scheme or not parsed.netloc:
            return False
        expected = urllib.parse.urlparse(ctx.target.url)
        return parsed.hostname and expected.hostname and parsed.hostname.lower() == expected.hostname.lower()

    async def _zap_soft_auth_baseline(self, ctx: ScanContext) -> Any:
        token = f"/scan-titan-zap-softauth-{int(time.time())}-987654321"
        return await ctx.http.request(
            "GET",
            urllib.parse.urljoin(ctx.target.url, token),
            allow_redirects=False,
            timeout=min(ctx.limits.timeout, 6),
        )

    async def _zap_soft_auth_filter_reason(self, ctx: ScanContext, alert: dict[str, Any], baseline: Any) -> str:
        url = str(alert.get("url") or "")
        if not url:
            return ""
        parsed = urllib.parse.urlparse(url)
        path = parsed.path or "/"
        if is_authentication_url(url):
            return ""
        result = await ctx.http.request(
            "GET",
            url,
            allow_redirects=False,
            timeout=min(ctx.limits.timeout, 6),
        )
        if not result or not is_soft_auth_redirect(result, baseline, path):
            return ""
        reason = soft_auth_redirect_reason(result, baseline, path)
        return reason or "validated soft-auth catch-all response"

    def _zap_merge_recon(self, ctx: ScanContext, alerts: list[Any], urls_payload: dict[str, Any]) -> None:
        labels = []
        for item in alerts[:300]:
            if not isinstance(item, dict):
                continue
            risk = item.get("risk") or item.get("riskdesc") or "-"
            labels.append(f"{risk}: {item.get('alert') or item.get('name') or '-'} @ {item.get('url') or '-'}")
        if labels:
            ctx.recon["zap_alerts"] = sorted(set(ctx.recon.get("zap_alerts", []) + labels))[:500]
        urls = urls_payload.get("urls", [])
        if isinstance(urls, list) and urls:
            ctx.recon["discovered_paths"] = sorted(
                set(ctx.recon.get("discovered_paths", []) + [str(item) for item in urls])
            )[:1200]

    def _parse_zap_alerts(self, ctx: ScanContext, alerts: list[Any]) -> list[Finding]:
        findings: list[Finding] = []
        seen: dict[str, Finding] = {}
        for alert in alerts:
            if not isinstance(alert, dict):
                continue
            title = str(alert.get("alert") or alert.get("name") or "ZAP alert").strip()
            risk = str(alert.get("risk") or alert.get("riskdesc") or "Informational")
            severity = self._zap_severity(risk)
            confidence = self._zap_confidence(str(alert.get("confidence") or "medium"))
            url = str(alert.get("url") or ctx.target.url)
            plugin_id = str(alert.get("pluginId") or alert.get("alertRef") or "")
            if self._is_unconfirmed_zap_sqli_host(alert, plugin_id, confidence):
                label = (
                    f"Filtered unconfirmed ZAP SQLi Host-header variance @ {url} | "
                    f"attack={clean_text(alert.get('attack') or '', 160)}"
                )
                ctx.recon["zap_filtered_alerts"] = sorted(
                    set(ctx.recon.get("zap_filtered_alerts", []) + [label])
                )[:300]
                continue
            host_redirect = plugin_id == "20019" and str(alert.get("param") or "").strip().lower() in {
                "host",
                "host header",
                "http host",
            }
            url_key = url.lower() if severity in {"Critical", "High"} and not host_redirect else ""
            key = "|".join(
                [
                    title.lower(),
                    severity,
                    url_key,
                    str(alert.get("param") or "").lower(),
                    str(alert.get("attack") or "").lower(),
                    plugin_id,
                ]
            )
            if key in seen:
                existing = seen[key]
                if url and url != existing.url and url not in existing.details:
                    existing.details = " | ".join(
                        part for part in [existing.details, f"Affected URL: {url}"] if part
                    )
                continue
            cwe = self._zap_cwe(alert)
            evidence = self._zap_evidence(alert)
            finding = Finding(
                    target=ctx.target.display,
                    category="External/ZAP",
                    severity=severity,
                    title=f"ZAP: {title}",
                    url=url,
                    endpoint=urllib.parse.urlparse(url).path or "",
                    param=str(alert.get("param") or ""),
                    method=str(alert.get("method") or ""),
                    payload=str(alert.get("attack") or ""),
                    evidence=evidence,
                    source=f"zap:{plugin_id}" if plugin_id else "zap",
                    confidence=confidence,
                    cwe=cwe,
                    recommendation=clean_text(alert.get("solution") or "", 1600),
                    details=self._zap_details(alert),
            )
            findings.append(finding)
            seen[key] = finding
        return findings

    @staticmethod
    def _is_unconfirmed_zap_sqli_host(
        alert: dict[str, Any],
        plugin_id: str,
        confidence: str,
    ) -> bool:
        title = str(alert.get("alert") or alert.get("name") or "").lower()
        param = str(alert.get("param") or "").strip().lower()
        if plugin_id != "40018" and "sql" not in title:
            return False
        if param not in {"host", "host header", "http host"}:
            return False
        proof_text = " ".join(
            str(alert.get(key) or "")
            for key in ("evidence", "otherinfo", "otherInfo", "description")
        ).lower()
        database_errors = (
            "sql syntax",
            "sqlstate",
            "mysql",
            "postgresql",
            "sqlite",
            "ora-",
            "odbc",
            "unclosed quotation",
        )
        return confidence != "high" and not any(marker in proof_text for marker in database_errors)

    def _zap_severity(self, risk: str) -> str:
        lower = str(risk or "").lower()
        if "high" in lower:
            return "High"
        if "medium" in lower:
            return "Medium"
        if "low" in lower:
            return "Low"
        return "Info"

    def _zap_confidence(self, confidence: str) -> str:
        lower = str(confidence or "").lower()
        if "high" in lower:
            return "high"
        if "low" in lower:
            return "low"
        return "medium"

    def _zap_cwe(self, alert: dict[str, Any]) -> str:
        cwe = str(alert.get("cweid") or alert.get("cweId") or "").strip()
        if cwe and cwe not in {"0", "-1"}:
            return f"CWE-{cwe}" if cwe.isdigit() else cwe
        return ""

    def _zap_evidence(self, alert: dict[str, Any]) -> str:
        parts = [
            f"Risk={alert.get('risk') or alert.get('riskdesc') or '-'}",
            f"Confidence={alert.get('confidence') or '-'}",
            f"Evidence={alert.get('evidence') or '-'}",
            f"Param={alert.get('param') or '-'}",
            f"Attack={alert.get('attack') or '-'}",
            f"Plugin={alert.get('pluginId') or alert.get('alertRef') or '-'}",
        ]
        return clean_text(" | ".join(parts), 1400)

    def _zap_details(self, alert: dict[str, Any]) -> str:
        fields = [
            ("Description", alert.get("description")),
            ("Other Info", alert.get("otherinfo") or alert.get("otherInfo")),
            ("Reference", alert.get("reference")),
            ("WASC", alert.get("wascid") or alert.get("wascId")),
        ]
        return " | ".join(f"{key}: {clean_text(value, 900)}" for key, value in fields if value)

    def _write_ffuf_wordlist(self, ctx: ScanContext) -> Path:
        smart = [
            "",
            "login/",
            "login",
            "dashboard/",
            "dashboard",
            "admin/",
            "api/",
            "api/v1/",
            "swagger/",
            "swagger.json",
            "openapi.json",
            "graphql",
            "robots.txt",
            "sitemap.xml",
            ".well-known/security.txt",
            ".well-known/openid-configuration",
            ".git/config",
            ".env",
            "server-status",
            "server-status/",
            "metrics",
            "health",
            "debug/",
            "static/",
            "static/js/",
            "static/CSS/",
            "static/image/",
            "static/admin/",
            "javascript/",
            "saml/login/",
            "saml/metadata/",
            "saml/acs/",
            "logout/",
            "password_reset/",
        ]
        values: list[str] = []
        seen: set[str] = set()
        rutas = list(ctx.wordlists.get("rutas", []))
        origin = self._origin_url(ctx.target.url)
        already_probed = ctx.http.route_probed_urls
        for raw in smart + rutas:
            clean = str(raw or "").strip()
            if clean.startswith(("http://", "https://")):
                clean = urllib.parse.urlparse(clean).path or "/"
            clean = clean.lstrip("/")
            if not clean:
                clean = ""
            if any(char in clean for char in ["\x00", "\r", "\n"]):
                continue
            if len(clean) > 220:
                continue
            if urllib.parse.urljoin(origin, clean) in already_probed:
                continue
            key = clean.lower()
            if key not in seen:
                seen.add(key)
                values.append(clean)
                if self.config.ffuf_max_words > 0 and len(values) >= self.config.ffuf_max_words:
                    break
        path = Path(tempfile.gettempdir()) / f"scan_titan_ffuf_{self._slug(ctx.target.display)}.txt"
        path.write_text("\n".join(values) + "\n", encoding="utf-8")
        return path

    async def _ffuf_soft404_signature(self, ctx: ScanContext) -> dict[str, Any]:
        """Measure a catch-all response with multiple non-existent routes."""
        samples: list[dict[str, Any]] = []
        origin = self._origin_url(ctx.target.url)
        for index in range(3):
            marker = f"scan-titan-soft404-{uuid.uuid4().hex}-{index}"
            url = urllib.parse.urljoin(origin, marker)
            result = await ctx.http.request(
                "GET",
                url,
                allow_redirects=False,
                timeout=min(ctx.limits.timeout, 8),
            )
            if not result or int(result.status or 0) == 404 or int(result.body_len or 0) <= 0:
                continue
            location = next(
                (str(value) for key, value in (result.headers or {}).items() if str(key).lower() == "location"),
                "",
            )
            text = str(result.text or "")
            samples.append(
                {
                    "status": int(result.status or 0),
                    "size": int(result.body_len or 0),
                    "words": len(re.findall(r"\S+", text)),
                    "lines": max(1, len(text.splitlines())),
                    "redirect_shape": self._redirect_shape(location),
                }
            )
        if len(samples) < 2 or len({item["status"] for item in samples}) != 1:
            return {}
        sizes = sorted(int(item["size"]) for item in samples)
        midpoint = sizes[len(sizes) // 2]
        tolerance = max(4, int(midpoint * 0.02))
        signature = {
            "status": samples[0]["status"],
            "size_min": min(sizes),
            "size_max": max(sizes),
            "size_tolerance": tolerance,
            "words": samples[0]["words"] if len({item["words"] for item in samples}) == 1 else None,
            "lines": samples[0]["lines"] if len({item["lines"] for item in samples}) == 1 else None,
            "redirect_shape": (
                samples[0]["redirect_shape"]
                if samples[0]["redirect_shape"] and len({item["redirect_shape"] for item in samples}) == 1
                else ""
            ),
            "samples": len(samples),
        }
        ctx.recon["ffuf_soft404_signature"] = signature
        return signature

    def _ffuf_signature_is_catch_all(self, signature: dict[str, Any]) -> bool:
        """P2: True si 3 rutas inexistentes devolvieron el mismo 2xx/3xx con tamaño
        casi idéntico (origen catch-all / SPA). El fuzzing masivo ahí no aporta."""
        if not signature:
            return False
        status = int(signature.get("status") or 0)
        if not (200 <= status < 400):
            return False
        size_min = int(signature.get("size_min") or 0)
        size_max = int(signature.get("size_max") or 0)
        tolerance = int(signature.get("size_tolerance") or 0)
        return (size_max - size_min) <= max(16, tolerance * 3)

    def _ffuf_filter_args(self, signature: dict[str, Any]) -> list[str]:
        if not signature:
            return []
        filters: list[str] = []
        size_min = int(signature.get("size_min") or 0)
        size_max = int(signature.get("size_max") or 0)
        tolerance = int(signature.get("size_tolerance") or 0)
        if size_min > 0 and size_max - size_min <= max(8, tolerance * 2):
            filters.extend(["-fs", f"{max(1, size_min - tolerance)}-{size_max + tolerance}"])
        if signature.get("words") is not None:
            filters.extend(["-fw", str(signature["words"])])
        if signature.get("lines") not in {None, 1}:
            filters.extend(["-fl", str(signature["lines"])])
        criteria = sum(1 for item in ("-fs", "-fw", "-fl") if item in filters)
        if criteria >= 2:
            filters.extend(["-fmode", "and"])
        elif criteria == 0:
            return []
        return filters

    @staticmethod
    def _redirect_shape(value: Any) -> str:
        text = str(value or "").strip()
        if not text:
            return ""
        parsed = urllib.parse.urlsplit(text)
        query_keys = sorted(key.lower() for key, _value in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
        path = re.sub(r"/+", "/", parsed.path or "/").rstrip("/") or "/"
        return f"{path.lower()}?{','.join(query_keys)}"

    def _ffuf_matches_soft404(self, item: dict[str, Any], signature: dict[str, Any]) -> bool:
        if not signature or int(item.get("status") or 0) != int(signature.get("status") or -1):
            return False
        redirect = item.get("redirectlocation") or item.get("redirect-location") or ""
        expected_redirect = str(signature.get("redirect_shape") or "")
        if expected_redirect and self._redirect_shape(redirect) == expected_redirect:
            return True
        size = int(item.get("length") or 0)
        tolerance = int(signature.get("size_tolerance") or 0)
        size_matches = (
            size > 0
            and int(signature.get("size_min") or 0) - tolerance
            <= size
            <= int(signature.get("size_max") or 0) + tolerance
        )
        comparisons = [size_matches]
        if signature.get("words") is not None:
            comparisons.append(int(item.get("words") or -1) == int(signature["words"]))
        if signature.get("lines") is not None:
            comparisons.append(int(item.get("lines") or -1) == int(signature["lines"]))
        return sum(bool(value) for value in comparisons) >= 2

    async def _whatweb_supports_official_flags(self, binary: str) -> bool:
        cached = self._whatweb_official_cache.get(binary)
        if cached is not None:
            return cached
        supported = False
        try:
            stdout, stderr, timed_out, returncode, _duration = await self._run_command(
                [binary, "--help"],
                min(12, max(5, self.config.whatweb_timeout)),
            )
            text = f"{stdout}\n{stderr}"
            supported = (
                not timed_out
                and returncode in {0, None}
                and "--log-json" in text
                and "--aggression" in text
            )
        except Exception:
            supported = False
        self._whatweb_official_cache[binary] = supported
        if not supported:
            Console.warn("WhatWeb sin opciones JSON oficiales; se usa el modo de huella compatible")
        return supported

    def _whatweb_command(
        self,
        binary: str,
        ctx: ScanContext,
        export_path: Path,
        *,
        official_mode: bool,
    ) -> list[str]:
        if not official_mode:
            return [binary, ctx.target.url]
        return [
            binary,
            f"--aggression={self.config.whatweb_aggression}",
            f"--follow-redirect={self.config.whatweb_follow_redirect}",
            f"--max-redirects={self.config.whatweb_max_redirects}",
            f"--open-timeout={self.config.whatweb_open_timeout}",
            f"--read-timeout={self.config.whatweb_read_timeout}",
            f"--max-threads={self.config.whatweb_max_threads}",
            "--colour=never",
            "--no-errors",
            f"--log-json={export_path}",
            ctx.target.url,
        ]

    def _parse_whatweb(self, ctx: ScanContext, stdout: str, export_path: Path | None = None) -> list[Finding]:
        records = self._load_whatweb_json(export_path)
        if records:
            technologies = self._whatweb_json_technologies(records)
            evidence = self._whatweb_evidence(technologies, source="official-json")
            status = "OK"
        else:
            text = clean_text(stdout, 2200)
            if not text:
                return []
            technologies = self._whatweb_text_technologies(text)
            evidence = self._whatweb_evidence(technologies, source="compat-text") or text
            status = "TEXT_ONLY"
        if not technologies:
            return []
        self._merge_whatweb_recon(ctx, technologies, status=status, evidence=evidence)
        return [
            Finding(
                target=ctx.target.display,
                category="External/WhatWeb",
                severity="Info",
                title="WhatWeb technology fingerprint collected",
                url=ctx.target.url,
                evidence=clean_text(evidence, 1600),
                source="whatweb",
                confidence="high" if records else "medium",
            )
        ]

    def _load_whatweb_json(self, export_path: Path | None) -> list[dict[str, Any]]:
        if not export_path or not export_path.exists() or export_path.stat().st_size <= 2:
            return []
        try:
            parsed = json.loads(export_path.read_text(encoding="utf-8", errors="ignore"))
        except Exception as exc:
            Console.warn(f"WhatWeb JSON could not be parsed: {clean_text(exc, 180)}")
            return []
        if isinstance(parsed, dict):
            return [parsed]
        if isinstance(parsed, list):
            return [item for item in parsed if isinstance(item, dict)]
        return []

    def _whatweb_json_technologies(self, records: list[dict[str, Any]]) -> list[dict[str, str]]:
        technologies: list[dict[str, str]] = []
        seen: set[tuple[str, str, str, str]] = set()
        for record in records:
            plugins = record.get("plugins") if isinstance(record.get("plugins"), dict) else {}
            for plugin_name, plugin_data in plugins.items():
                name = clean_text(plugin_name, 120)
                if not name:
                    continue
                category = self._whatweb_category(name)
                values = plugin_data if isinstance(plugin_data, dict) else {}
                versions = self._whatweb_values(values.get("version") or values.get("versions"))
                strings = self._whatweb_values(values.get("string") or values.get("strings"))
                os_values = self._whatweb_values(values.get("os"))
                modules = self._whatweb_values(values.get("module") or values.get("modules"))
                certainty = self._whatweb_values(values.get("certainty"))
                version = ", ".join(versions[:3])
                evidence_parts = []
                if strings:
                    evidence_parts.append("string=" + ", ".join(strings[:3]))
                if os_values:
                    evidence_parts.append("os=" + ", ".join(os_values[:2]))
                if modules:
                    evidence_parts.append("module=" + ", ".join(modules[:3]))
                if certainty:
                    evidence_parts.append("certainty=" + ", ".join(certainty[:2]))
                evidence = "; ".join(evidence_parts)
                key = (category.casefold(), name.casefold(), version.casefold(), evidence.casefold())
                if key in seen:
                    continue
                seen.add(key)
                technologies.append(
                    {
                        "category": category,
                        "name": name,
                        "version": version,
                        "evidence": clean_text(evidence, 350),
                    }
                )
        return self._sort_whatweb_technologies(technologies)

    def _whatweb_text_technologies(self, text: str) -> list[dict[str, str]]:
        technologies: list[dict[str, str]] = []
        seen: set[tuple[str, str, str]] = set()
        for match in re.finditer(r"(?:^|,\s+)(?P<name>[A-Za-z][A-Za-z0-9_.+-]+)(?:\[(?P<value>[^\]]+)\])?", text):
            name = clean_text(match.group("name"), 120)
            value = clean_text(match.group("value") or "", 220)
            lower = name.casefold()
            if lower in {"http", "https", "ok", "moved", "permanently", "forbidden", "found"}:
                continue
            if "://" in name or len(name) < 2:
                continue
            category = self._whatweb_category(name)
            version = ""
            evidence = value
            version_match = re.search(r"\b\d+(?:\.\d+){1,3}[A-Za-z0-9._-]*\b", value)
            if version_match:
                version = version_match.group(0)
            key = (category.casefold(), name.casefold(), version.casefold())
            if key in seen:
                continue
            seen.add(key)
            technologies.append({"category": category, "name": name, "version": version, "evidence": evidence})
        return self._sort_whatweb_technologies(technologies)

    def _whatweb_values(self, value: Any) -> list[str]:
        values: list[str] = []
        if isinstance(value, dict):
            iterable: Any = value.values()
        elif isinstance(value, (list, tuple, set)):
            iterable = value
        elif value in (None, ""):
            iterable = []
        else:
            iterable = [value]
        for item in iterable:
            if isinstance(item, (list, tuple, set)):
                values.extend(self._whatweb_values(item))
                continue
            if isinstance(item, dict):
                values.extend(self._whatweb_values(item))
                continue
            text = clean_text(item, 180)
            if text and text.casefold() not in {"nil", "none", "null"}:
                values.append(text)
        return list(dict.fromkeys(values))

    def _whatweb_category(self, plugin_name: str) -> str:
        lower = plugin_name.casefold()
        if any(token in lower for token in ("apache", "nginx", "iis", "httpserver", "openresty", "tomcat", "jetty")):
            return "Web Server"
        if any(token in lower for token in ("cloudflare", "akamai", "fastly", "imperva", "sucuri", "incapsula", "varnish")):
            return "CDN/WAF/Proxy"
        if any(token in lower for token in ("jquery", "react", "angular", "vue", "bootstrap", "script", "javascript")):
            return "JavaScript/UI"
        if any(token in lower for token in ("wordpress", "drupal", "joomla", "moodle", "liferay", "cms")):
            return "CMS"
        if any(token in lower for token in ("php", "asp", "django", "laravel", "rails", "flask", "express", "framework")):
            return "Framework/Language"
        if any(token in lower for token in ("strict-transport", "x-frame", "content-security", "cookie", "httponly")):
            return "Security/Header"
        if any(token in lower for token in ("title", "html", "doctype", "country", "ip", "email")):
            return "Metadata"
        return "Technology"

    def _sort_whatweb_technologies(self, technologies: list[dict[str, str]]) -> list[dict[str, str]]:
        category_rank = {
            "Web Server": 0,
            "Framework/Language": 1,
            "CMS": 2,
            "JavaScript/UI": 3,
            "CDN/WAF/Proxy": 4,
            "Security/Header": 5,
            "Technology": 6,
            "Metadata": 7,
        }
        return sorted(
            technologies,
            key=lambda item: (
                category_rank.get(str(item.get("category", "")), 99),
                str(item.get("name", "")).casefold(),
                str(item.get("version", "")).casefold(),
            ),
        )

    def _whatweb_label(self, item: dict[str, str]) -> str:
        name = str(item.get("name") or "").strip()
        version = str(item.get("version") or "").strip()
        category = str(item.get("category") or "").strip()
        evidence = str(item.get("evidence") or "").strip()
        label = f"{name} {version}".strip()
        if category:
            label = f"{category}: {label}"
        if evidence:
            label = f"{label} ({clean_text(evidence, 120)})"
        return label

    def _whatweb_evidence(self, technologies: list[dict[str, str]], *, source: str) -> str:
        labels = [self._whatweb_label(item) for item in technologies[:40]]
        return f"WhatWeb {source}; technologies={len(technologies)}; " + " | ".join(labels)

    def _merge_whatweb_recon(
        self,
        ctx: ScanContext,
        technologies: list[dict[str, str]],
        *,
        status: str,
        evidence: str,
    ) -> None:
        labels = [self._whatweb_label(item) for item in technologies if item.get("name")]
        servers = [
            self._whatweb_label(item)
            for item in technologies
            if str(item.get("category", "")).casefold() in {"web server", "cdn/waf/proxy"}
        ]
        frameworks = [
            self._whatweb_label(item)
            for item in technologies
            if str(item.get("category", "")).casefold() in {"framework/language", "cms", "javascript/ui"}
        ]
        categories = [str(item.get("category", "")).strip() for item in technologies if item.get("category")]
        ctx.recon["whatweb_technologies"] = technologies
        ctx.recon["whatweb_status"] = status
        ctx.recon["whatweb_evidence"] = clean_text(evidence, 1800)
        ctx.recon["whatweb_categories"] = list(dict.fromkeys(categories))
        ctx.recon["whatweb_servers"] = list(dict.fromkeys(servers))
        ctx.recon["whatweb_frameworks"] = list(dict.fromkeys(frameworks))
        ctx.recon["technologies"] = self._merge_recon_values(ctx.recon.get("technologies", []), labels)[:400]

    def _merge_recon_values(self, existing: Any, incoming: list[str]) -> list[str]:
        values: list[str] = []
        seen: set[str] = set()
        if isinstance(existing, str):
            source_values = re.split(r"\s*\|\s*|\n+", existing)
        elif isinstance(existing, (list, tuple, set)):
            source_values = list(existing)
        else:
            source_values = []
        for item in [*source_values, *incoming]:
            clean = clean_text(item, 350)
            key = clean.casefold()
            if clean and key not in seen:
                seen.add(key)
                values.append(clean)
        return sorted(values, key=lambda value: value.casefold())

    async def _whatweb_fallback(self, ctx: ScanContext, stderr: str) -> list[Finding]:
        result = await ctx.http.request("GET", ctx.target.url, allow_redirects=True, timeout=min(ctx.limits.timeout, 10))
        if not result:
            return []
        technologies = []
        server = result.headers.get("Server") or result.headers.get("server") or ""
        powered = result.headers.get("X-Powered-By") or result.headers.get("x-powered-by") or ""
        if server:
            technologies.append({"category": "Web Server", "name": "HTTPServer", "version": "", "evidence": server})
        if powered:
            technologies.append({"category": "Framework/Language", "name": "X-Powered-By", "version": "", "evidence": powered})
        lower = result.text.lower()
        markers = {
            "Django": ["csrfmiddlewaretoken", "django"],
            "Bootstrap": ["bootstrap"],
            "jQuery": ["jquery"],
            "HTMX": ["htmx"],
            "Alpine.js": ["alpine"],
            "SAML": ["/saml/login", "samlrequest"],
        }
        for name, needles in markers.items():
            if any(needle in lower for needle in needles):
                technologies.append({"category": self._whatweb_category(name), "name": name, "version": "", "evidence": "HTML marker"})
        if technologies:
            technologies = self._sort_whatweb_technologies(technologies)
            evidence = self._whatweb_evidence(technologies, source="fallback-http")
            self._merge_whatweb_recon(ctx, technologies, status="FALLBACK_HTTP", evidence=evidence)
        else:
            evidence = clean_text(stderr, 400) or "HTTP fingerprint fallback executed"
        return [
            Finding(
                target=ctx.target.display,
                category="External/WhatWeb",
                severity="Info",
                title="HTTP technology fingerprint collected by fallback",
                url=ctx.target.url,
                status=str(result.status),
                size=f"{result.body_len}b",
                evidence=clean_text(evidence, 1000),
                source="whatweb:fallback",
                confidence="medium",
            )
        ]

    def _parse_subfinder(self, ctx: ScanContext, stdout: str) -> list[Finding]:
        subdomains = []
        for line in stdout.splitlines():
            clean = line.strip().lower()
            if not clean or clean.startswith("["):
                continue
            if re.fullmatch(r"[a-z0-9*_.-]+\.[a-z0-9.-]+", clean):
                subdomains.append(clean)
        subdomains = sorted(set(subdomains))
        if not subdomains:
            return []
        ctx.recon["subdomains"] = sorted(set(ctx.recon.get("subdomains", []) + subdomains))[:500]
        return [
            Finding(
                target=ctx.target.display,
                category="External/Subfinder",
                severity="Info",
                title="Passive subdomains discovered",
                url=ctx.target.url,
                evidence=clean_text(subdomains[:80], 1200),
                source="subfinder",
                confidence="medium",
            )
        ]

    def _parse_ffuf(
        self,
        ctx: ScanContext,
        export_path: Path,
        stdout: str,
        soft404_signature: dict[str, Any] | None = None,
    ) -> tuple[list[Finding], int]:
        items: list[dict[str, Any]] = []
        raw_count = 0
        if export_path.exists():
            try:
                data = json.loads(export_path.read_text(encoding="utf-8", errors="ignore") or "{}")
                if isinstance(data, dict):
                    raw_items = data.get("results") or []
                    if isinstance(raw_items, list):
                        raw_count = len(raw_items)
                        items.extend(
                            item
                            for item in raw_items[: self.MAX_FFUF_RECON_HITS]
                            if isinstance(item, dict)
                        )
            except Exception:
                pass
        if not items:
            for line in stdout.splitlines():
                clean = _ANSI.sub("", line).strip().split(" ", 1)[0] if line.strip() else ""
                if clean and not clean.startswith(("[", ":")):
                    items.append({"input": {"FUZZ": clean}, "status": 200, "url": urllib.parse.urljoin(self._origin_url(ctx.target.url), clean)})
                    if len(items) >= self.MAX_FFUF_RECON_HITS:
                        break
            raw_count = len(items)
        hits: list[dict[str, Any]] = []
        route_labels: list[str] = []
        soft404_filtered_count = 0
        for item in items:
            input_data = item.get("input", {}) if isinstance(item.get("input"), dict) else {}
            raw_path = str(input_data.get("FUZZ") or item.get("path") or "")
            path = "/" + raw_path.lstrip("/")
            status = int(item.get("status") or 0)
            url = item.get("url") or urllib.parse.urljoin(self._origin_url(ctx.target.url), path)
            redirect = item.get("redirectlocation") or item.get("redirect-location") or ""
            classification = self._ffuf_classification(path, status, redirect)
            soft_filtered = classification == "soft_auth_redirect" or self._ffuf_matches_soft404(
                item,
                soft404_signature or {},
            )
            if soft_filtered:
                soft404_filtered_count += 1
                continue
            hit = {
                "target": ctx.target.display,
                "ip": ctx.target.ip,
                "module": "ffuf",
                "wordlist": "ffuf_smart+rutas",
                "method": "GET",
                "status": status,
                "url": url,
                "path": path,
                "redirect_location": redirect,
                "content_type": "",
                "size_bytes": item.get("length", ""),
                "time_seconds": "",
                "title": "",
                "classification": classification,
                "soft404_filtered": soft_filtered,
                "sensitive_marker": self._ffuf_sensitive(path, classification),
                "evidence_summary": (
                    f"classification={classification} | words={item.get('words', '')} | "
                    f"lines={item.get('lines', '')} | redirect={redirect or '-'}"
                ),
                "notes": "soft-auth redirect catch-all" if soft_filtered else "External FFUF hit",
            }
            hits.append(hit)
            label = f"{path} ({status} {classification})" + (f" -> {redirect}" if redirect else "")
            route_labels.append(label)
        ctx.recon["ffuf_soft404_filtered_count"] = int(
            ctx.recon.get("ffuf_soft404_filtered_count", 0) or 0
        ) + soft404_filtered_count
        # Record truncation explicitly: the returned count is usable routes only.
        ctx.recon["ffuf_raw_results"] = raw_count
        ctx.recon["ffuf_results_truncated"] = raw_count > self.MAX_FFUF_RECON_HITS
        if ctx.recon["ffuf_results_truncated"]:
            Console.warn(
                f"FFUF devolvio {raw_count} resultados; se conservaron {self.MAX_FFUF_RECON_HITS} (limite de recon)")
        if hits:
            ctx.recon["wordlist_path_hits"] = list(
                ctx.recon.get("wordlist_path_hits", []) + hits[: self.MAX_FFUF_RECON_HITS]
            )[: self.MAX_FFUF_RECON_HITS]
            ctx.recon["discovered_paths"] = sorted(set(ctx.recon.get("discovered_paths", []) + route_labels))[:1200]
            ctx.recon["unauthenticated_routes"] = sorted(set(ctx.recon.get("unauthenticated_routes", []) + route_labels))[:700]
        # FFUF only discovers attack surface. A route name or HTTP status is not
        # proof of a vulnerability, so all results stay in the Recon dashboard.
        return [], len(hits)

    def _ffuf_classification(self, path: str, status: int, redirect: str) -> str:
        lower = path.lower()
        redirect_lower = str(redirect or "").lower()
        if status in {301, 302, 307, 308}:
            if "samlrequest=" in redirect_lower:
                return "saml_login_redirect"
            if redirect in {"/", "./"} or "login" in redirect_lower:
                if not is_authentication_url(path):
                    return "soft_auth_redirect"
                return "redirect_to_login"
            return "redirect"
        if status == 401:
            return "auth_required"
        if status == 403:
            return "forbidden"
        if status == 405:
            return "method_not_allowed"
        if lower.endswith((".save", ".bak", ".backup", ".old", ".orig", ".tmp", "~", ".swp")):
            return "static_residue"
        if lower.startswith("/static/"):
            return "static_asset_or_listing"
        if "saml/metadata" in lower:
            return "saml_metadata"
        if status == 200:
            return "public_200"
        return "http_hit"

    def _ffuf_sensitive(self, path: str, classification: str) -> bool:
        lower = path.lower()
        if classification in {"forbidden", "auth_required", "method_not_allowed", "static_residue", "saml_metadata"}:
            return True
        if classification == "soft_auth_redirect":
            return False
        return any(
            token in lower
            for token in [
                ".git",
                ".env",
                "admin",
                "server-status",
                "debug",
                "metrics",
                "actuator",
                "swagger",
                "openapi",
                "graphql",
                "backup",
                "config",
            ]
        )

    async def _run_command(self, cmd: list[str], timeout: int) -> tuple[str, str, bool, int | None, float]:
        started = time.monotonic()
        process: asyncio.subprocess.Process | None = None
        try:
            process_kwargs: dict[str, Any] = {}
            if os.name == "nt":
                process_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
            else:
                process_kwargs["start_new_session"] = True
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                **process_kwargs,
            )
            stdout_buffer: bytearray = bytearray()
            stderr_buffer: bytearray = bytearray()
            stream_stats: dict[str, Any] = {
                "stdout": 0,
                "stderr": 0,
                "last_activity": started,
                "last_output": "",
                "last_progress": started,
                "request_count": -1,
            }
            log_stem = f"{Path(cmd[0]).stem}_{datetime.now():%Y%m%d_%H%M%S}_{uuid.uuid4().hex[:6]}"
            stdout_task = asyncio.create_task(
                self._read_stream_limited(process.stdout, stdout_buffer, stream_stats, "stdout",
                                          self._external_report_path('process', log_stem + '.stdout.log'))
            )
            stderr_task = asyncio.create_task(
                self._read_stream_limited(process.stderr, stderr_buffer, stream_stats, "stderr",
                                          self._external_report_path('process', log_stem + '.stderr.log'))
            )
            wait_task = asyncio.create_task(process.wait())
            hard_timeout = max(0, int(timeout or 0))
            deadline = started + hard_timeout if hard_timeout > 0 else None
            next_heartbeat = started + 15.0
            try:
                while True:
                    if self.config.runtime_control.finish_requested:
                        with contextlib.suppress(Exception):
                            await self._terminate_process_tree(process, force=False)
                        await self._finish_wait_task(wait_task)
                        await self._finish_stream_tasks(stdout_task, stderr_task)
                        extra = b"\nScan Titan graceful finish requested; subprocess terminated."
                        return (
                            bytes(stdout_buffer).decode(errors="replace"),
                            (bytes(stderr_buffer) + extra).decode(errors="replace"),
                            False,
                            process.returncode,
                            time.monotonic() - started,
                        )
                    now = time.monotonic()
                    if Path(cmd[0]).stem.lower() == 'nuclei':
                        idle_limit = getattr(self.config, 'nuclei_idle_timeout', 180)
                        last_progress = (stream_stats['last_progress'] if stream_stats['request_count'] >= 0
                                         else stream_stats['last_activity'])
                        if now - last_progress >= idle_limit:
                            stderr_buffer.extend(b'\nScan Titan: Nuclei stopped after progress watchdog timeout.\n')
                            deadline = now
                    if deadline is not None and now >= deadline:
                        with contextlib.suppress(Exception):
                            await self._terminate_process_tree(process, force=False)
                        await self._finish_wait_task(wait_task)
                        await self._finish_stream_tasks(stdout_task, stderr_task)
                        return (
                            bytes(stdout_buffer).decode(errors="replace"),
                            bytes(stderr_buffer).decode(errors="replace"),
                            True,
                            process.returncode,
                            time.monotonic() - started,
                        )
                    if now >= next_heartbeat:
                        elapsed = now - started
                        output_bytes = int(stream_stats.get("stdout", 0)) + int(stream_stats.get("stderr", 0))
                        idle_seconds = max(0.0, now - float(stream_stats.get("last_activity", started)))
                        mode = "sin limite" if deadline is None else f"limite={hard_timeout}s"
                        detail = f"{mode} | salida={output_bytes}b | sin_salida={idle_seconds:.0f}s"
                        if Path(cmd[0]).stem.lower() == 'nuclei':
                            detail += f" | peticiones={stream_stats['request_count']}"
                        last_output = clean_text(stream_stats.get("last_output", ""), 90)
                        if last_output:
                            detail = f"{detail} | ultimo={last_output}"
                        Console.tool_heartbeat(Path(cmd[0]).stem, elapsed, detail)
                        if self.config.telemetry:
                            self.config.telemetry.external_heartbeat(
                                process.pid,
                                elapsed,
                            )
                        next_heartbeat = now + 15.0
                    done, _pending = await asyncio.wait(
                        {wait_task},
                        timeout=1.0,
                    )
                    if wait_task in done:
                        await wait_task
                        await self._finish_stream_tasks(stdout_task, stderr_task)
                        return (
                            bytes(stdout_buffer).decode(errors="replace"),
                            bytes(stderr_buffer).decode(errors="replace"),
                            False,
                            process.returncode,
                            time.monotonic() - started,
                        )
            except asyncio.CancelledError:
                with contextlib.suppress(Exception):
                    await self._terminate_process_tree(process, force=False)
                await self._finish_wait_task(wait_task)
                await self._finish_stream_tasks(stdout_task, stderr_task)
                raise
            except KeyboardInterrupt:
                with contextlib.suppress(Exception):
                    await self._terminate_process_tree(process, force=False)
                await self._finish_wait_task(wait_task)
                await self._finish_stream_tasks(stdout_task, stderr_task)
                raise
        except Exception as exc:
            return "", str(exc), False, -1, time.monotonic() - started

    async def _collect_process_output(self, process: asyncio.subprocess.Process) -> tuple[bytes, bytes]:
        stdout_task = asyncio.create_task(self._read_stream_limited(process.stdout))
        stderr_task = asyncio.create_task(self._read_stream_limited(process.stderr))
        await process.wait()
        return await stdout_task, await stderr_task

    async def _read_stream_limited(
        self,
        stream: asyncio.StreamReader | None,
        kept: bytearray | None = None,
        stats: dict[str, Any] | None = None,
        channel: str = "stdout",
        raw_path: Path | None = None,
    ) -> bytes:
        if stream is None:
            return b""
        buffer = kept if kept is not None else bytearray()
        discarded = 0
        raw_log = raw_path.open('ab') if raw_path else None
        try:
            while True:
                chunk = await stream.read(65536)
                if not chunk:
                    break
                if raw_log:
                    raw_log.write(chunk)
                    raw_log.flush()
                if stats is not None:
                    stats[channel] = int(stats.get(channel, 0)) + len(chunk)
                    stats["last_activity"] = time.monotonic()
                    last_line = chunk.decode(errors="replace").strip().splitlines()
                    if last_line:
                        stats["last_output"] = last_line[-1]
                    text_chunk = chunk.decode(errors='replace')
                    pending_key = f'_progress_pending_{channel}'
                    pending = str(stats.get(pending_key, '')) + text_chunk
                    lines = pending.split('\n')
                    stats[pending_key] = lines.pop()[-16384:]
                    for line in lines:
                        try:
                            progress = json.loads(line)
                            count = int(progress.get('requests', -1))
                        except (ValueError, TypeError, AttributeError):
                            continue
                        if count > stats.get('request_count', -1):
                            stats['request_count'] = count
                            stats['last_progress'] = time.monotonic()
                        stats['progress'] = tool_progress_from_nuclei(progress)
                    parsed = tool_progress_from_text(text_chunk)
                    if parsed:
                        stats['progress'] = parsed
                        stats['last_progress'] = time.monotonic()
                    if stats.get('progress'):
                        ScanStatus.set_progress(str(stats['progress']))
                buffer.extend(chunk)
                excess = len(buffer) - self.MAX_EXTERNAL_OUTPUT_BYTES
                if excess > 0:
                    midpoint = self.MAX_EXTERNAL_OUTPUT_BYTES // 2
                    del buffer[midpoint:midpoint + excess]
                    discarded += excess
        except (ConnectionResetError, OSError, ValueError) as exc:
            if stats is not None:
                stats["last_activity"] = time.monotonic()
                stats["last_output"] = f"stream cerrado: {clean_text(exc, 80)}"
        finally:
            if raw_log:
                raw_log.close()
        if discarded:
            buffer.extend(f"\n[Scan Titan truncated {discarded} output bytes]".encode())
        return bytes(buffer)

    async def _finish_stream_tasks(self, *tasks: asyncio.Task[bytes]) -> None:
        pending = [task for task in tasks if not task.done()]
        if not pending:
            return
        try:
            await asyncio.wait_for(asyncio.gather(*pending, return_exceptions=True), timeout=5)
        except asyncio.TimeoutError:
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)

    async def _finish_wait_task(self, wait_task: asyncio.Task[int]) -> None:
        if wait_task.done():
            with contextlib.suppress(Exception):
                await wait_task
            return
        try:
            await asyncio.wait_for(wait_task, timeout=5)
        except asyncio.TimeoutError:
            wait_task.cancel()
            await asyncio.gather(wait_task, return_exceptions=True)
        except Exception:
            pass

    async def _stop_process_with_task(
        self,
        process: asyncio.subprocess.Process,
        communicate_task: asyncio.Task[tuple[bytes, bytes]],
    ) -> tuple[bytes, bytes]:
        try:
            if process.returncode is None:
                await self._terminate_process_tree(process, force=False)
        except ProcessLookupError:
            pass
        except Exception:
            try:
                if process.returncode is None:
                    await self._terminate_process_tree(process, force=True)
            except Exception:
                pass
        try:
            return await asyncio.wait_for(asyncio.shield(communicate_task), timeout=2)
        except asyncio.TimeoutError:
            try:
                if process.returncode is None:
                    await self._terminate_process_tree(process, force=True)
            except Exception:
                pass
            try:
                return await asyncio.wait_for(asyncio.shield(communicate_task), timeout=2)
            except (asyncio.TimeoutError, asyncio.CancelledError):
                if not communicate_task.done():
                    communicate_task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await communicate_task
                return b"", b""
            except Exception:
                return b"", b""
        except asyncio.CancelledError:
            if not communicate_task.done():
                communicate_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await communicate_task
            return b"", b""
        except Exception:
            if not communicate_task.done():
                communicate_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await communicate_task
            return b"", b""

    async def _terminate_process_tree(self, process: asyncio.subprocess.Process, *, force: bool) -> None:
        if process.returncode is not None:
            return
        if os.name == "nt":
            killer = await asyncio.create_subprocess_exec(
                "taskkill",
                "/PID",
                str(process.pid),
                "/T",
                "/F",
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(killer.wait(), timeout=2)
            if process.returncode is None:
                with contextlib.suppress(ProcessLookupError):
                    process.kill()
            return
        sig = signal.SIGKILL if force else signal.SIGTERM
        with contextlib.suppress(ProcessLookupError):
            os.killpg(process.pid, sig)

    async def _terminate_process(self, process: asyncio.subprocess.Process) -> tuple[bytes, bytes]:
        try:
            if process.returncode is None:
                await self._terminate_process_tree(process, force=False)
        except ProcessLookupError:
            pass
        except Exception:
            try:
                if process.returncode is None:
                    await self._terminate_process_tree(process, force=True)
            except Exception:
                pass
        try:
            return await asyncio.wait_for(process.communicate(), timeout=5)
        except asyncio.TimeoutError:
            try:
                if process.returncode is None:
                    await self._terminate_process_tree(process, force=True)
            except Exception:
                pass
            try:
                return await asyncio.wait_for(process.communicate(), timeout=5)
            except asyncio.CancelledError:
                return b"", b""
            except Exception:
                return b"", b""
        except asyncio.CancelledError:
            return b"", b""
        except Exception:
            return b"", b""

    @staticmethod
    def _format_command(cmd: list[str]) -> str:
        parts: list[str] = []
        for raw_part in cmd:
            part = str(raw_part)
            part = re.sub(r"(?i)^(api\.key|apikey)=.*$", r"\1=[REDACTED]", part)
            if re.search(r"\s", part):
                part = '"' + part.replace('"', '\\"') + '"'
            parts.append(part)
        return " ".join(parts)

    def _log_external(
        self,
        tool: str,
        profile: str,
        cmd: list[str],
        returncode: int | None,
        timed_out: bool,
        stderr: str,
        stdout: str,
        export_path: Path | None = None,
        duration: float = 0.0,
        parsed_count: int = 0,
        empty_reason: str = "",
        target: str = "",
    ) -> None:
        if self.config.telemetry:
            self.config.telemetry.external_end(
                tool,
                profile,
                returncode,
                timed_out,
                duration,
                parsed_count,
                empty_reason or stderr,
            )
        try:
            log_path = REPORTS_DIR / "external_tools.log"
            export_info = ""
            if export_path is not None:
                size = export_path.stat().st_size if export_path.exists() else 0
                export_info = f" | export={export_path} size={size}"
            with log_path.open("a", encoding="utf-8") as handle:
                handle.write(
                    f"[{now_text()}] {tool}:{profile} rc={returncode} timeout={timed_out}"
                    f" duration={duration:.1f}s parsed={parsed_count}{export_info}\n"
                )
                handle.write(f"  CMD: {' '.join(cmd)}\n")
                if stderr.strip():
                    handle.write(f"  STDERR: {clean_text(stderr, 800)}\n")
                if stdout.strip():
                    handle.write(f"  STDOUT: {clean_text(stdout, 800)}\n")
                if empty_reason:
                    handle.write(f"  EMPTY_REASON: {empty_reason}\n")
            if self.config.policy.external_observability:
                self._write_observability_event(
                    tool=tool,
                    profile=profile,
                    cmd=cmd,
                    returncode=returncode,
                    timed_out=timed_out,
                    stderr=stderr,
                    stdout=stdout,
                    export_path=export_path,
                    duration=duration,
                    parsed_count=parsed_count,
                    empty_reason=empty_reason,
                    target=target,
                )
        except Exception:
            pass

    def _write_observability_event(
        self,
        *,
        tool: str,
        profile: str,
        cmd: list[str],
        returncode: int | None,
        timed_out: bool,
        stderr: str,
        stdout: str,
        export_path: Path | None,
        duration: float,
        parsed_count: int,
        empty_reason: str,
        target: str,
    ) -> None:
        event = {
            "timestamp": now_text(),
            "tool": tool,
            "profile": profile,
            "target": target,
            "command": cmd,
            "returncode": returncode,
            "timed_out": timed_out,
            "duration_seconds": round(duration, 2),
            "parsed_findings": parsed_count,
            "export": str(export_path) if export_path else "",
            "export_size": export_path.stat().st_size if export_path and export_path.exists() else 0,
            "stderr_summary": clean_text(stderr, 1000),
            "stdout_summary": clean_text(stdout, 1000),
            "empty_reason": empty_reason,
            "nuclei_templates_loaded": self._extract_templates_loaded(stdout + "\n" + stderr),
        }
        jsonl = REPORTS_DIR / "external_tools_observability.jsonl"
        with jsonl.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(event, ensure_ascii=False) + "\n")
        self._write_observability_html(jsonl)

    def _write_observability_html(self, jsonl: Path) -> None:
        try:
            rows = []
            for line in jsonl.read_text(encoding="utf-8", errors="ignore").splitlines()[-200:]:
                item = json.loads(line)
                rows.append(item)
            total = len(rows)
            failed = sum(1 for item in rows if item.get("returncode") not in {0, None} or item.get("timed_out"))
            useful = sum(1 for item in rows if int(item.get("parsed_findings") or 0) > 0)
            empty = sum(1 for item in rows if item.get("empty_reason"))
            tool_counts = Counter(str(item.get("tool", "-")) for item in rows)
            tool_summary = " | ".join(f"{html.escape(tool)}={count}" for tool, count in tool_counts.most_common())
            page = [
                "<!doctype html><meta charset='utf-8'><title>Scan Titan - Observabilidad de Herramientas Externas</title>",
                "<style>body{font-family:Segoe UI,Arial;background:#0f172a;color:#e5e7eb;padding:24px}"
                ".cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:18px 0}"
                ".card{background:#111827;border:1px solid #334155;border-radius:8px;padding:14px}.label{color:#94a3b8;font-size:12px;text-transform:uppercase}"
                ".value{font-size:26px;font-weight:700;margin-top:4px}.toolbar{margin:14px 0}"
                "input{width:100%;max-width:560px;background:#020617;color:#e5e7eb;border:1px solid #334155;border-radius:6px;padding:10px}"
                "table{border-collapse:collapse;width:100%;font-size:13px}th,td{border:1px solid #334155;padding:8px;vertical-align:top}"
                "th{background:#111827;color:white;position:sticky;top:0}.ok{color:#22c55e}.bad{color:#f87171}.warn{color:#fbbf24}"
                "code{white-space:pre-wrap;word-break:break-word;color:#bfdbfe}</style>",
                "<h1>Scan Titan - Observabilidad de Herramientas Externas</h1>",
                f"<p>Ultimos {total} eventos externos. Herramientas: {tool_summary or '-'}</p>",
                "<div class='cards'>",
                f"<div class='card'><div class='label'>Eventos</div><div class='value'>{total}</div></div>",
                f"<div class='card'><div class='label'>Con hallazgos</div><div class='value ok'>{useful}</div></div>",
                f"<div class='card'><div class='label'>Errores/Timeout</div><div class='value bad'>{failed}</div></div>",
                f"<div class='card'><div class='label'>Sin resultado util</div><div class='value warn'>{empty}</div></div>",
                "</div>",
                "<div class='toolbar'><input id='q' placeholder='Filtrar por tool, perfil, error o comando...' oninput='filterRows()'></div>",
                "<table><thead><tr><th>Fecha</th><th>Objetivo</th><th>Herramienta</th><th>Perfil</th><th>RC</th><th>Timeout</th>"
                "<th>Duracion</th><th>Parseados</th><th>Export</th><th>Razon sin hallazgos</th><th>Comando</th></tr></thead><tbody>",
            ]
            for item in rows:
                rc_class = "ok" if item.get("returncode") in {0, None} else "bad"
                row_text = " ".join(
                    str(item.get(key, ""))
                    for key in ("timestamp", "target", "tool", "profile", "returncode", "empty_reason")
                ) + " " + " ".join(item.get("command", []))
                page.append(
                    f"<tr data-search='{html.escape(row_text.lower())}'>"
                    f"<td>{html.escape(str(item.get('timestamp','')))}</td>"
                    f"<td>{html.escape(str(item.get('target','')))}</td>"
                    f"<td>{html.escape(str(item.get('tool','')))}</td>"
                    f"<td>{html.escape(str(item.get('profile','')))}</td>"
                    f"<td class='{rc_class}'>{item.get('returncode','')}</td>"
                    f"<td>{html.escape(str(item.get('timed_out','')))}</td>"
                    f"<td>{html.escape(str(item.get('duration_seconds','')))}</td>"
                    f"<td>{html.escape(str(item.get('parsed_findings','')))}</td>"
                    f"<td>{html.escape(Path(item.get('export','')).name if item.get('export') else '')} ({item.get('export_size',0)}b)</td>"
                    f"<td>{html.escape(clean_text(item.get('empty_reason',''), 260))}</td>"
                    f"<td><code>{html.escape(clean_text(' '.join(item.get('command', [])), 520))}</code></td>"
                    "</tr>"
                )
            page.append(
                "</tbody></table><script>"
                "function filterRows(){const q=document.getElementById('q').value.toLowerCase();"
                "document.querySelectorAll('tbody tr').forEach(r=>{r.style.display=r.dataset.search.includes(q)?'':'none';});}"
                "</script>"
            )
            (REPORTS_DIR / "External_Tools_Observability.html").write_text("\n".join(page), encoding="utf-8")
        except Exception as exc:
            Console.warn(f"No se pudo escribir la observabilidad HTML de herramientas externas: {exc}")

    def _empty_reason(
        self,
        returncode: int | None,
        timed_out: bool,
        stderr: str,
        stdout: str,
        export_path: Path | None,
        parsed_count: int,
    ) -> str:
        if parsed_count:
            return ""
        if timed_out:
            return "La ejecucion agoto el timeout antes de parsear salida util."
        if returncode not in {0, None}:
            return f"La herramienta finalizo con codigo de salida no cero {returncode}."
        if export_path and (not export_path.exists() or export_path.stat().st_size == 0):
            return "El archivo JSON de exportacion no fue creado o quedo vacio."
        text = (stdout + "\n" + stderr).lower()
        if "no results found" in text or "no templates provided" in text:
            return "La herramienta no reporto coincidencias o plantillas utilizables."
        if "cloudflare" in text or "rate-limit" in text or "429" in text:
            return "Posible rate-limit del objetivo o interferencia de WAF."
        return "El comando finalizo, pero el parser no identifico hallazgos utiles."

    def _extract_templates_loaded(self, text: str) -> int | None:
        patterns = [
            r"templates\s+loaded[^0-9]*(\d+)",
            r"loaded\s+templates[^0-9]*(\d+)",
            r"templates\s*:\s*(\d+)",
        ]
        for pattern in patterns:
            match = re.search(pattern, text, flags=re.IGNORECASE)
            if match:
                return int(match.group(1))
        return None

    def _parse_nmap(self, ctx: ScanContext, xml_text: str, profile: str = "nmap") -> list[Finding]:
        if profile == 'smb_security':
            try:
                findings, records = NmapNetworkAuditor.parse(ctx.target.display, xml_text)
                ctx.recon['smb_nse'] = records
                return findings
            except ET.ParseError:
                ctx.recon['smb_nse'] = [{'state': 'incomplete_xml'}]
                return []
        if profile == 'ssh_security':
            try:
                findings, records = NmapSSHAuditor.parse(ctx.target.display, xml_text)
                ctx.recon['ssh_audit'] = records
                return findings
            except ET.ParseError:
                ctx.recon['ssh_audit'] = [{'state': 'incomplete_xml'}]
                return []
        ports: list[str] = []
        services: list[str] = []
        ports_services: list[str] = []
        script_notes: list[str] = []
        findings: list[Finding] = []
        if not xml_text.strip():
            return []
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError:
            return []
        for port in root.findall(".//port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            port_id = port.get("portid", "?")
            protocol = port.get("protocol", "tcp")
            service = port.find("service")
            service_name = service.get("name", "?") if service is not None else "?"
            product = service.get("product", "") if service is not None else ""
            version = service.get("version", "") if service is not None else ""
            if product and version:
                ctx.recon.setdefault('component_observations', []).append({
                    'name': product, 'version': version, 'url': ctx.target.url,
                    'evidence': f'Nmap {profile}: {port_id}/{protocol} {product} {version}; '
                                f'{service.get("extrainfo", "")}',
                })
            ports.append(f"{port_id}/{protocol}")
            service_text = " ".join(item for item in [service_name, product, version] if item)
            services.append(service_text)
            ports_services.append(f"{port_id}/{protocol}: {service_text}")
            if profile in {"network_vulnerability_scan", "udp_services"}:
                service_meta = classify_service(
                    port_id, protocol, service_name, product,
                    service.get("tunnel", "") if service is not None else "",
                )
                if service_meta:
                    findings.append(self._exposure_finding(
                        ctx, port_id, protocol, service_text, "nmap:service-detection",
                        f"{port_id}/{protocol} open: {service_text} "
                        f"(method={service.get('method', '-') if service is not None else '-'}, "
                        f"conf={service.get('conf', '-') if service is not None else '-'})",
                        service_meta,
                    ))
            for script in port.findall("script"):
                output = script.get("output", "")
                script_id = script.get("id", "script")
                if output:
                    script_notes.append(
                        f"{profile} {port_id}/{protocol} {script_id}: {clean_text(output, 350)}"
                    )
                    exposures = classify_script_all(script_id, output)
                    implicit_tls = (service is not None and service.get("tunnel") == "ssl") or port_id in {"636", "3269"}
                    exposures = [meta for meta in exposures if not (meta.get("plaintext_only") and implicit_tls)]
                    if exposures:
                        for exposure in exposures:
                            findings.append(self._exposure_finding(
                                ctx, port_id, protocol, service_text, f"nmap:{script_id}", output, exposure))
                        continue
                    finding = self._nmap_script_finding(
                        ctx=ctx,
                        profile=profile,
                        port_id=port_id,
                        protocol=protocol,
                        service_text=service_text,
                        script_id=script_id,
                        output=output,
                    )
                    if finding:
                        findings.append(finding)
        ctx.recon["open_ports"] = sorted(set(ctx.recon.get("open_ports", []) + ports))
        ctx.recon["services"] = sorted(set(ctx.recon.get("services", []) + services))
        ctx.recon["ports_services"] = sorted(set(ctx.recon.get("ports_services", []) + ports_services))
        ctx.recon["nmap_scripts"] = sorted(set(ctx.recon.get("nmap_scripts", []) + script_notes))[:180]
        ctx.recon["nmap_profiles"] = sorted(set(ctx.recon.get("nmap_profiles", []) + [profile]))
        Console.ok(f"Nmap parseado ({profile}): {len(ports)} puerto(s) abierto(s), {len(findings)} hallazgo(s)")
        return findings

    def _exposure_finding(
        self,
        ctx: ScanContext,
        port_id: str,
        protocol: str,
        service_text: str,
        source: str,
        evidence: str,
        meta: dict[str, Any],
    ) -> Finding:
        """Build a service-exposure finding; the title omits the Nmap profile so
        the same exposure observed by two profiles deduplicates to one finding."""
        return Finding(
            target=ctx.target.display,
            category="External/Nmap",
            title=f"{meta['title']} en {port_id}/{protocol}",
            endpoint=f"{port_id}/{protocol}",
            status=service_text,
            evidence=clean_text(evidence, 1200),
            source=source,
            details="Clasificado por firma exacta de salida NSE o identificacion de servicio Nmap.",
            **finding_kwargs(meta),
        )

    def _nmap_script_finding(
        self,
        *,
        ctx: ScanContext,
        profile: str,
        port_id: str,
        protocol: str,
        service_text: str,
        script_id: str,
        output: str,
    ) -> Finding | None:
        if not self._script_looks_vulnerable(script_id, output):
            return None
        cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", output, flags=re.IGNORECASE)))
        scores = [float(match) for match in re.findall(r"\b(?:CVSS[:\s]*)?(10\.0|[0-9]\.[0-9])\b", output, flags=re.IGNORECASE)]
        max_score = max(scores) if scores else 0.0
        metadata = self._nmap_script_metadata(script_id, output)
        severity = metadata.get("severity") or self._severity_from_cvss(max_score, output)
        cve_text = ", ".join(cves[:8]) if cves else script_id
        if script_id.lower().strip() in {"vulners", "vulscan"}:
            title = f"Potential CVEs inferred from service version: {cve_text}"
        else:
            title = metadata.get("title") or cve_text
        cvss_text = metadata.get("cvss", "") or (self._cvss_text(max_score) if max_score else "")
        return Finding(
            target=ctx.target.display,
            category="External/Nmap",
            severity=severity,
            title=f"Nmap {profile}: {title} on {port_id}/{protocol}",
            endpoint=f"{port_id}/{protocol}",
            status=service_text,
            evidence=clean_text(output, 1200),
            source=f"nmap:{script_id}",
            confidence=metadata.get("confidence") or ("medium" if cves or max_score >= 5.0 else "low"),
            evidence_strength=metadata.get("evidence_strength", "Nmap NSE script output"),
            false_positive_risk=metadata.get("false_positive_risk", "Medium"),
            cwe=metadata.get("cwe", ""),
            owasp=metadata.get("owasp", ""),
            cvss=cvss_text,
            impact=metadata.get("impact", ""),
            remediation=metadata.get("remediation", ""),
            recommendation=metadata.get("recommendation") or self._nmap_recommendation(service_text, cves),
        )

    def _script_looks_vulnerable(self, script_id: str, output: str) -> bool:
        lower = f"{script_id} {output}".lower()
        output_lower = output.lower()
        negative_markers = [
            "no vulnerabilities found",
            "not vulnerable",
            "state: not_vulnerable",
            "couldn't find",
            "no cpe",
            "no vulnerable",
            "no weak",
        ]
        if any(marker in lower for marker in negative_markers):
            return False
        exposure_markers = {
            "http-git": ("git repository found", ".git/", ".git directory", "repository found"),
            "http-backup-finder": ("backup file found", "found backup", "200 ok"),
        }
        for script_name, markers in exposure_markers.items():
            if script_id.lower() == script_name and any(marker in output_lower for marker in markers):
                return True
        if script_id.lower() in {"ssl-dh-params", "ssl-enum-ciphers"} and any(
            marker in output_lower for marker in ("least strength: f", "weak", "anonymous", "export")
        ):
            return True
        positive_markers = [
            "cve-",
            "vulnerable",
            "likely vulnerable",
            "appears vulnerable",
            "vulnerability found",
            "state: likely vulnerable",
            "state: vulnerable",
            "exploit",
            "cvss",
            "anonymous access",
        ]
        return any(marker in lower for marker in positive_markers)

    def _nmap_script_metadata(self, script_id: str, output: str) -> dict[str, str]:
        sid = script_id.lower().strip()
        lower = output.lower()
        if sid in {"vulners", "vulscan"}:
            return {
                "severity": "Medium",
                "cvss": "5.3 (Medium)",
                "cwe": "CWE-1035",
                "owasp": "A03:2025 - Fallos en la cadena de suministro de software",
                "confidence": "medium",
                "evidence_strength": "Version/CPE correlation; vendor patch state unverified",
                "false_positive_risk": "Medium",
                "impact": "El banner coincide con versiones asociadas a CVE publicos, pero no confirma el estado real del paquete ni los backports del proveedor.",
                "remediation": "Validar el paquete instalado y su revision contra el boletin del proveedor; aplicar parches oficiales o documentar el backport antes de elevar la severidad.",
            }
        catalog: dict[str, dict[str, str]] = {
            "http-vuln-cve2011-3192": {
                "title": "Apache Range header denial-of-service CVE-2011-3192",
                "severity": "High",
                "cvss": "7.5 (High)",
                "cwe": "CWE-400",
                "owasp": "A06:2025 - Diseño inseguro",
                "confidence": "high",
                "evidence_strength": "Specific NSE CVE check",
                "false_positive_risk": "Low",
                "impact": "Un manejo vulnerable de cabeceras Range puede consumir recursos del servidor y provocar denegacion de servicio.",
                "remediation": "Actualizar Apache/paquetes del proveedor, bloquear rangos multiples anómalos en proxy/WAF y validar que el script NSE ya no marque el servicio como vulnerable.",
            },
            "http-vuln-cve2015-1635": {
                "title": "Microsoft HTTP.sys remote code execution CVE-2015-1635",
                "severity": "Critical",
                "cvss": "10.0 (Critical)",
                "cwe": "CWE-119",
                "owasp": "A03:2025 - Fallos en la cadena de suministro de software",
                "confidence": "high",
                "evidence_strength": "Specific NSE CVE check",
                "false_positive_risk": "Low",
                "impact": "Una version vulnerable de HTTP.sys puede permitir ejecucion remota de codigo o denegacion de servicio mediante solicitudes HTTP especialmente construidas.",
                "remediation": "Aplicar MS15-034 o parches acumulativos equivalentes, reiniciar el servicio afectado y repetir validacion NSE.",
            },
            "ssl-heartbleed": {
                "title": "OpenSSL Heartbleed CVE-2014-0160",
                "severity": "High",
                "cvss": "7.5 (High)",
                "cwe": "CWE-200",
                "owasp": "A04:2025 - Fallos criptográficos",
                "confidence": "high",
                "evidence_strength": "Specific NSE TLS vulnerability check",
                "false_positive_risk": "Low",
                "impact": "El servicio TLS podria exponer memoria del proceso, incluyendo credenciales, cookies, claves privadas u otros datos sensibles.",
                "remediation": "Actualizar OpenSSL/libreria TLS, rotar certificados y secretos potencialmente expuestos, y repetir prueba Heartbleed.",
            },
            "ssl-ccs-injection": {
                "title": "OpenSSL CCS Injection CVE-2014-0224",
                "severity": "Medium",
                "cvss": "6.8 (Medium)",
                "cwe": "CWE-327",
                "owasp": "A04:2025 - Fallos criptográficos",
                "confidence": "high",
                "evidence_strength": "Specific NSE TLS vulnerability check",
                "false_positive_risk": "Low",
                "impact": "Un atacante en posicion de intermediario podria debilitar la negociacion TLS y comprometer la confidencialidad del canal.",
                "remediation": "Actualizar OpenSSL/libreria TLS, deshabilitar stacks legacy y validar nuevamente la negociacion criptografica.",
            },
            "ssl-poodle": {
                "title": "POODLE SSLv3 downgrade exposure",
                "severity": "Medium",
                "cvss": "5.9 (Medium)",
                "cwe": "CWE-327",
                "owasp": "A04:2025 - Fallos criptográficos",
                "confidence": "high",
                "evidence_strength": "NSE protocol downgrade check",
                "false_positive_risk": "Low",
                "impact": "La aceptacion de SSLv3 o cifrados CBC legacy facilita ataques de downgrade y recuperacion parcial de informacion cifrada.",
                "remediation": "Deshabilitar SSLv2/SSLv3 y cifrados legacy, forzar TLS 1.2/1.3 con suites modernas y activar HSTS cuando aplique.",
            },
            "sslv2": {
                "title": "SSLv2 protocol enabled",
                "severity": "Medium",
                "cvss": "5.9 (Medium)",
                "cwe": "CWE-327",
                "owasp": "A04:2025 - Fallos criptográficos",
                "confidence": "high",
                "evidence_strength": "NSE protocol support check",
                "false_positive_risk": "Low",
                "impact": "SSLv2 es criptograficamente obsoleto y puede permitir downgrade o exposicion de trafico sensible.",
                "remediation": "Deshabilitar SSLv2/SSLv3 en el servidor y balanceadores, mantener solo TLS moderno con suites fuertes.",
            },
            "ssl-dh-params": {
                "title": "Weak Diffie-Hellman parameters",
                "severity": "Medium",
                "cvss": "5.9 (Medium)",
                "cwe": "CWE-326",
                "owasp": "A04:2025 - Fallos criptográficos",
                "confidence": "medium",
                "evidence_strength": "NSE DH parameter analysis",
                "false_positive_risk": "Medium",
                "impact": "Parametros DH debiles o grupos reutilizados reducen la fortaleza efectiva del canal TLS.",
                "remediation": "Usar ECDHE moderno, parametros DH de al menos 2048 bits si son necesarios, y eliminar suites export/weak.",
            },
            "smb-vuln-ms17-010": {
                "title": "SMB MS17-010 EternalBlue exposure",
                "severity": "Critical",
                "cvss": "9.8 (Critical)",
                "cwe": "CWE-119",
                "owasp": "A03:2025 - Fallos en la cadena de suministro de software",
                "confidence": "high",
                "evidence_strength": "Specific SMB NSE check",
                "false_positive_risk": "Low",
                "impact": "El servicio SMB podria permitir ejecucion remota de codigo explotable de forma no autenticada en sistemas no parcheados.",
                "remediation": "Aplicar MS17-010/parches acumulativos, deshabilitar SMBv1, restringir 445/TCP por segmentacion y repetir validacion.",
            },
            "http-git": {
                "title": "Exposed Git repository over HTTP",
                "severity": "Medium",
                "cvss": "5.3 (Medium)",
                "cwe": "CWE-548",
                "owasp": "A02:2025 - Configuración de seguridad incorrecta",
                "confidence": "high",
                "evidence_strength": "Nmap http-git exposure check",
                "false_positive_risk": "Low",
                "impact": "La exposicion de .git puede permitir reconstruir codigo fuente, rutas internas, secretos historicos o logica sensible.",
                "remediation": "Bloquear .git y artefactos VCS desde el servidor web, retirar el directorio expuesto y rotar secretos filtrados.",
            },
        }
        if sid == "ssl-enum-ciphers" and any(marker in lower for marker in ("least strength: f", "weak", "anonymous", "export")):
            return {
                "title": "Weak TLS cipher or protocol detected",
                "severity": "Medium",
                "cvss": "5.9 (Medium)",
                "cwe": "CWE-327",
                "owasp": "A04:2025 - Fallos criptográficos",
                "confidence": "medium",
                "evidence_strength": "NSE cipher enumeration",
                "false_positive_risk": "Medium",
                "impact": "El servicio acepta suites criptograficas debiles o protocolos heredados que reducen la confidencialidad del canal.",
                "remediation": "Restringir TLS a 1.2/1.3, priorizar AEAD/ECDHE y eliminar suites NULL, anonimas, export, RC4, DES/3DES o CBC legacy cuando sea posible.",
            }
        return catalog.get(sid, {})

    def _severity_from_cvss(self, score: float, output: str) -> str:
        upper = output.upper()
        if score >= 9.0 or "CRITICAL" in upper:
            return "Critical"
        if score >= 7.0 or "HIGH" in upper or "EXPLOIT" in upper:
            return "High"
        if score >= 5.0 or "MEDIUM" in upper:
            return "Medium"
        return "Low"

    def _cvss_text(self, score: float) -> str:
        if score >= 9.0:
            label = "Critical"
        elif score >= 7.0:
            label = "High"
        elif score >= 4.0:
            label = "Medium"
        elif score > 0:
            label = "Low"
        else:
            label = "Info"
        return f"{score:.1f} ({label})"

    def _nmap_recommendation(self, service_text: str, cves: list[str]) -> str:
        lower = service_text.lower()
        cve_note = f" CVEs principales: {', '.join(cves[:6])}." if cves else ""
        if "apache" in lower or "httpd" in lower:
            return "Actualizar Apache HTTP Server al paquete corregido por el proveedor, validar modulos cargados y restringir exposicion del vhost afectado." + cve_note
        if "openssh" in lower or "ssh" in lower:
            return "Validar el paquete OpenSSH instalado contra los avisos del proveedor, aplicar parches de seguridad y restringir acceso SSH por red/VPN/ACL." + cve_note
        return "Validar la version exacta del servicio contra advisories del proveedor, aplicar parches y documentar excepciones con controles compensatorios." + cve_note

    def _nuclei_common_flags(self) -> list[str]:
        flags: list[str] = []
        if self.config.nuclei_system_resolvers:
            flags.append("-sr")
        if self.config.nuclei_disable_host_error_skip:
            flags.append("-nmhe")
        flags.append("-fhr")
        return flags

    def _nuclei_seed_urls(self, ctx: ScanContext) -> list[str]:
        """Return bounded, same-origin endpoints discovered before Nuclei runs."""
        candidates: list[Any] = [ctx.target.url, self._origin_url(ctx.target.url)]
        for key in (
            "login_forms",
            "forms",
            "endpoints",
            "unauthenticated_routes",
            "browser_routes",
            "browser_login_routes",
            "raw_routes",
            "discovered_paths",
            "exposed_files",
        ):
            candidates.extend(ctx.recon.get(key, []) or [])
        for item in ctx.recon.get("wordlist_path_hits", []) or []:
            if isinstance(item, dict) and not item.get("soft404_filtered"):
                candidates.append(item)

        seeds: list[str] = []
        seen: set[str] = set()
        static_suffixes = (
            ".avif", ".bmp", ".css", ".eot", ".gif", ".ico", ".jpeg", ".jpg",
            ".map", ".mp3", ".mp4", ".otf", ".pdf", ".png", ".svg", ".ttf",
            ".webm", ".webp", ".woff", ".woff2",
        )
        for item in candidates:
            raw = self._zap_url_from_recon_item(ctx, item)
            if isinstance(item, dict):
                raw = str(item.get("url") or item.get("action") or item.get("path") or raw)
            normalized = self._zap_normalize_seed(ctx, raw)
            if not normalized:
                continue
            parsed = urllib.parse.urlsplit(normalized)
            if parsed.path.lower().endswith(static_suffixes):
                continue
            normalized = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", parsed.query, ""))
            key = normalized.casefold()
            if key in seen:
                continue
            seen.add(key)
            seeds.append(normalized)
            if len(seeds) >= self.config.nuclei_max_seed_urls:
                break
        return seeds or [ctx.target.url]

    def _write_nuclei_target_list(self, ctx: ScanContext, slug: str, stamp: str) -> Path:
        target_list = REPORTS_DIR / f"nuclei_targets_{slug}_{stamp}.txt"
        target_list.write_text("\n".join(self._nuclei_seed_urls(ctx)) + "\n", encoding="utf-8")
        return target_list

    def _resolve_nuclei_template_dirs(self, *relative_paths: str) -> list[Path]:
        configured = Path(self.config.nuclei_templates_path).expanduser()
        env_templates = os.environ.get("NUCLEI_TEMPLATES", "").strip()
        bases: list[Path] = []
        if env_templates:
            bases.append(Path(env_templates).expanduser())
        if configured.is_absolute():
            bases.append(configured)
        else:
            bases.extend([BASE_DIR / configured, Path.home() / configured, Path.cwd() / configured])

        resolved: list[Path] = []
        seen: set[str] = set()
        for base in bases:
            for relative in relative_paths:
                candidate = base / relative
                try:
                    if candidate.is_dir():
                        key = str(candidate.resolve()).casefold()
                        if key not in seen:
                            seen.add(key)
                            resolved.append(candidate.resolve())
                except OSError:
                    continue
        return resolved

    def _nuclei_network_targets(self, ctx: ScanContext) -> list[str]:
        """host:port inputs for every open TCP port Nmap identified.

        Network/JavaScript templates (Redis, MongoDB, SMB, SSH, RDP, MySQL...)
        target the input's port; a single https://host/ URL never reaches a
        database or management service on another port.
        """
        host = getattr(ctx.target, "host", "") or getattr(ctx.target, "ip", "")
        if not host:
            return []
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        ports: set[int] = set()
        for item in ctx.recon.get("open_ports", []) or []:
            match = re.fullmatch(r"(\d{1,5})/tcp", str(item).strip())
            if match and 1 <= int(match.group(1)) <= 65535:
                ports.add(int(match.group(1)))
        return [f"{host}:{port}" for port in sorted(ports)]

    def _nuclei_param_urls(self, ctx: ScanContext) -> list[str]:
        """Same-origin URLs with query parameters for Nuclei DAST fuzzing."""
        candidates: list[Any] = [ctx.target.url]
        for key in ("endpoints", "raw_routes", "discovered_paths", "unauthenticated_routes",
                    "browser_routes", "forms", "katana_urls"):
            candidates.extend(ctx.recon.get(key, []) or [])
        urls: list[str] = []
        seen: set[tuple[str, str, tuple[str, ...]]] = set()
        # URLs already fuzzed in this target scan (first pass) are not repeated.
        for done in ctx.recon.get('_nuclei_dast_done', []) or []:
            parsed_done = urllib.parse.urlsplit(str(done))
            seen.add((parsed_done.netloc.lower(), parsed_done.path.lower(), tuple(sorted(
                {name for name, _ in urllib.parse.parse_qsl(parsed_done.query, keep_blank_values=True)}))))
        for item in candidates:
            raw = self._zap_url_from_recon_item(ctx, item)
            if isinstance(item, dict):
                raw = str(item.get("url") or item.get("action") or raw)
            if not raw or "?" not in raw:
                continue
            normalized = self._zap_normalize_seed(ctx, raw)
            if not normalized:
                continue
            parsed = urllib.parse.urlsplit(normalized)
            names = tuple(sorted({name for name, _ in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)}))
            if not names:
                continue
            # One URL per (path, parameter set) keeps fuzzing cost linear in the surface.
            key = (parsed.netloc.lower(), parsed.path.lower(), names)
            if key in seen:
                continue
            seen.add(key)
            urls.append(urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", parsed.query, "")))
            if len(urls) >= int(getattr(self.config, 'nuclei_dast_max_urls', 40)):
                break
        return urls

    def _nuclei_templates_age_days(self) -> float | None:
        bases = self._resolve_nuclei_template_dirs(".")
        for base in bases:
            for marker in ("templates-checksum.txt", ".checksum", ".templates-index"):
                path = base / marker
                with contextlib.suppress(OSError):
                    if path.is_file():
                        return (time.time() - path.stat().st_mtime) / 86400
        return None

    async def _ensure_nuclei_templates_fresh(self, binary: str, ctx: ScanContext) -> None:
        """Update nuclei-templates once per execution when older than the limit."""
        if not getattr(self.config, "nuclei_update_templates", False):
            return
        lock = getattr(self, "_nuclei_update_lock", None)
        if lock is None:
            lock = self._nuclei_update_lock = asyncio.Lock()
        async with lock:
            state = getattr(self, "_nuclei_update_state", None)
            if state is None:
                age = self._nuclei_templates_age_days()
                limit = self.config.nuclei_templates_max_age_days
                if age is not None and age < limit:
                    state = {"state": "fresh", "age_days": round(age, 1)}
                else:
                    Console.step(f"Nuclei: actualizando plantillas (antiguedad={age if age is None else round(age, 1)} dias)")
                    cmd = [binary, "-ut", "-silent", "-nc"]
                    stdout, stderr, timed_out, returncode, duration = await self._run_command(cmd, 300)
                    new_age = self._nuclei_templates_age_days()
                    updated = returncode == 0 and not timed_out
                    state = {"state": "updated" if updated else "update_failed",
                             "age_days_before": None if age is None else round(age, 1),
                             "age_days_after": None if new_age is None else round(new_age, 1),
                             "returncode": returncode, "duration_seconds": round(duration, 1),
                             "reason": "" if updated else clean_text(stderr or stdout, 240)}
                    (Console.ok if updated else Console.warn)(f"Nuclei plantillas: {state['state']}")
                self._nuclei_update_state = state
            ctx.recon["nuclei_templates"] = dict(state)

    def _nuclei_cve_selector_args(self) -> list[str]:
        template_dirs = self._resolve_nuclei_template_dirs("http/cves", "network/cves", "javascript/cves", "cves")
        if template_dirs:
            args: list[str] = []
            for template_dir in template_dirs:
                args.extend(["-t", str(template_dir)])
            return args
        return ["-tags", "cve,cves"]

    def _nuclei_profiles(self, binary: str, ctx: ScanContext) -> list[tuple[str, list[str], Path]]:
        slug = self._slug(ctx.target.display)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output = self._external_report_path("nuclei", f"nuclei_out_{slug}_{stamp}_vulnerabilities.jsonl")
        conservative_output = self._external_report_path("nuclei", f"nuclei_out_{slug}_{stamp}_conservative.jsonl")
        cve_output = self._external_report_path("nuclei", f"nuclei_out_{slug}_{stamp}_cves.jsonl")
        common_flags = self._nuclei_common_flags()
        cve_selector_args = self._nuclei_cve_selector_args()
        target_list = self._write_nuclei_target_list(ctx, slug, stamp)
        target_args = ["-l", str(target_list)]
        broad_args = target_args
        if getattr(self.config, 'nuclei_origin_only', True):
            broad_list = target_list.with_name(target_list.stem + '_base.txt')
            base = urllib.parse.urlsplit(ctx.target.url)
            # Retain a configured application prefix without multiplying every
            # host-level template by every discovered route.
            broad_url = urllib.parse.urlunsplit((base.scheme, base.netloc, base.path or '/', '', ''))
            broad_list.write_text(broad_url + '\n', encoding='utf-8')
            broad_args = ['-l', str(broad_list)]
        common_flags = [*common_flags, '-duc', '-jsonl', '-stats-json']
        severity = getattr(self.config, 'nuclei_severity', 'low,medium,high,critical')
        retries = str(getattr(self.config, 'nuclei_retries', 1))
        request_timeout = str(getattr(self.config, 'nuclei_request_timeout', 10))
        policy = getattr(self.config, 'policy', None)
        brute_excluded = not bool(getattr(policy, 'allow_bruteforce', False))
        profiles = [
            (
                "vulnerability_scan",
                [
                    binary,
                    *common_flags,
                    *broad_args,
                    "-exclude-tags",
                    "cve,cves,misconfig,exposure,headers,tech" + (",brute,bruteforce" if brute_excluded else ""),
                    "-severity",
                    severity,
                    "-rl",
                    "35",
                    "-c",
                    "10",
                    "-timeout",
                    request_timeout,
                    "-retries",
                    retries,
                    "-stats",
                    "-si",
                    "5",
                    "-jle",
                    str(output),
                ],
                output,
            ),
            (
                "conservative_scan",
                [
                    binary,
                    *common_flags,
                    *target_args,
                    "-tags",
                    "misconfig,exposure,headers,tech",
                    "-severity",
                    "info,low,medium,high,critical",
                    "-rl",
                    "50",
                    "-c",
                    "10",
                    "-timeout",
                    request_timeout,
                    "-retries",
                    retries,
                    "-stats",
                    "-jle",
                    str(conservative_output),
                ],
                conservative_output,
            ),
            (
                "cve_scan",
                [
                    binary,
                    *common_flags,
                    *broad_args,
                    *cve_selector_args,
                    "-severity",
                    severity,
                    "-rl",
                    "50",
                    "-c",
                    "10",
                    "-timeout",
                    request_timeout,
                    "-retries",
                    retries,
                    "-stats",
                    "-jle",
                    str(cve_output),
                ],
                cve_output,
            ),
        ]
        network_targets = self._nuclei_network_targets(ctx)
        if network_targets:
            network_list = target_list.with_name(target_list.stem + '_services.txt')
            network_list.write_text("\n".join(network_targets) + "\n", encoding="utf-8")
            network_output = self._external_report_path("nuclei", f"nuclei_out_{slug}_{stamp}_network.jsonl")
            profiles.append((
                "network_services_scan",
                [
                    binary, *common_flags, "-l", str(network_list),
                    # Nuclei names network-protocol templates "tcp" in -pt.
                    "-pt", "tcp,javascript,ssl",
                    *(["-exclude-tags", "brute,bruteforce,dos"] if brute_excluded else ["-exclude-tags", "dos"]),
                    "-severity", severity,
                    "-rl", "35", "-c", "10", "-timeout", request_timeout, "-retries", retries,
                    "-stats", "-jle", str(network_output),
                ],
                network_output,
            ))
        dast_urls = self._nuclei_param_urls(ctx)
        if dast_urls:
            ctx.recon['_nuclei_dast_done'] = sorted(set(ctx.recon.get('_nuclei_dast_done', [])) | set(dast_urls))
        if dast_urls:
            dast_list = target_list.with_name(target_list.stem + '_dast.txt')
            dast_list.write_text("\n".join(dast_urls) + "\n", encoding="utf-8")
            dast_output = self._external_report_path("nuclei", f"nuclei_out_{slug}_{stamp}_dast.jsonl")
            profiles.append((
                "dast_scan",
                [
                    binary, *common_flags, "-l", str(dast_list), "-dast",
                    "-severity", severity,
                    "-rl", "25", "-c", "10", "-timeout", request_timeout, "-retries", retries,
                    "-stats", "-jle", str(dast_output),
                ],
                dast_output,
            ))
        return profiles

    @staticmethod
    def _nuclei_fuzzed_param(original_url: str, matched_url: str) -> str:
        """Query parameter whose value Nuclei changed (older builds omit fuzzing_parameter)."""
        before = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(original_url).query, keep_blank_values=True))
        after = urllib.parse.parse_qsl(urllib.parse.urlsplit(matched_url).query, keep_blank_values=True)
        changed = [name for name, value in after if before.get(name) != value]
        return changed[0] if len(changed) == 1 else ""

    def _parse_nuclei(self, ctx: ScanContext, export_path: Path, stdout: str) -> list[Finding]:
        findings, _parser_error = self._parse_nuclei_with_status(ctx, export_path, stdout)
        return findings

    def _parse_nuclei_with_status(
        self,
        ctx: ScanContext,
        export_path: Path,
        stdout: str,
    ) -> tuple[list[Finding], str]:
        items, parser_error = self._load_nuclei_records(export_path, stdout)
        unique_items: dict[tuple[str, ...], dict[str, Any]] = {}
        matched_locations: dict[tuple[str, ...], list[str]] = {}
        global_templates = {"django-debug-config-enabled"}
        for item in items:
            if (not item.get('template-id') or not isinstance(item.get('info'), dict)
                    or item.get('matcher-status') is False):
                continue
            template_id = str(item.get("template-id") or "unknown")
            matcher_name = str(item.get("matcher-name") or "-")
            finding_type = str(item.get("type") or "-").lower()
            host = str(item.get("host") or ctx.target.display)
            matched_at = str(item.get("matched-at") or host or ctx.target.url)
            extracted_key = clean_text(item.get("extracted-results") or item.get("extracted_results") or [], 400)
            if template_id in global_templates:
                key = ("global", host.lower(), template_id.lower())
            elif finding_type == "ssl":
                key = ("ssl", host.lower(), template_id.lower(), matcher_name.lower(), extracted_key.lower())
            else:
                key = (
                    "endpoint",
                    template_id.lower(),
                    matched_at.lower(),
                    matcher_name.lower(),
                    extracted_key.lower(),
                )
            unique_items.setdefault(key, item)
            locations = matched_locations.setdefault(key, [])
            if matched_at and matched_at not in locations:
                locations.append(matched_at)

        findings = []
        for key, item in unique_items.items():
            info = item.get("info", {}) or {}
            severity = normalize_severity(info.get("severity", "Info"))
            extracted = item.get("extracted-results") or item.get("extracted_results") or []
            locations = matched_locations.get(key, [])
            evidence_parts = [
                f"Template={item.get('template-id', 'N/A')}",
                f"Matcher={item.get('matcher-name', '-')}",
                f"Type={item.get('type', '-')}",
                f"Host={item.get('host', '-')}",
            ]
            if extracted:
                evidence_parts.append(f"Extracted={clean_text(extracted, 400)}")
            if locations:
                evidence_parts.append(f"MatchedAt={locations[0]}")
            if len(locations) > 1:
                evidence_parts.append(f"AffectedLocations={clean_text(locations, 800)}")
            fuzzing = bool(item.get("is_fuzzing_result")) or "\\dast\\" in str(item.get("template-path", "")) \
                or "/dast/" in str(item.get("template-path", ""))
            param = str(item.get("fuzzing_parameter") or "")
            matched_url = locations[0] if locations else str(item.get("host") or ctx.target.url)
            original_url = str(item.get("url") or "")
            if fuzzing and not param and str(item.get("fuzzing_position") or "query") == "query":
                param = self._nuclei_fuzzed_param(original_url, matched_url)
            finding = Finding(
                target=ctx.target.display,
                category="External",
                severity=severity,
                title=f"Nuclei: {info.get('name') or item.get('template-id') or 'finding'}",
                url=matched_url,
                endpoint=item.get("template-id", ""),
                # DAST results name the fuzzed parameter; it lets the
                # independent injection replay target the same input.
                param=param,
                method=str(item.get("fuzzing_method") or ""),
                evidence=" | ".join(evidence_parts) + (" | Fuzzing=DAST" if fuzzing else ""),
                source=f"nuclei:{item.get('template-id', 'unknown')}",
                confidence="medium",
            )
            classification = info.get("classification") or {}
            cwe_ids = [str(item).upper() for item in (classification.get("cwe-id") or []) if str(item).strip()]
            cve_ids = [str(item).upper() for item in (classification.get("cve-id") or []) if str(item).strip()]
            # Template metadata is specific to the check; generic CWE-1035/OWASP placeholders are not.
            useful_cwe = next((cwe for cwe in cwe_ids if cwe not in {"CWE-1035", "CWE-937", "CWE-1104"}), "")
            if useful_cwe:
                finding.cwe = useful_cwe
            score = classification.get("cvss-score")
            if isinstance(score, (int, float)) and 0 < float(score) <= 10:
                finding.cvss = f"{float(score):.1f}"
            if not finding_guidance(canonical_vulnerability_family(finding)):
                if info.get("description"):
                    finding.impact = clean_text(info.get("description"), 900)
                if info.get("remediation"):
                    finding.remediation = finding.recommendation = clean_text(info.get("remediation"), 900)
            references = [str(ref) for ref in (info.get("reference") or []) if str(ref).startswith("http")][:3]
            tags = {str(tag).lower() for tag in (info.get("tags") or [])} if isinstance(info.get("tags"), list) \
                else {tag.strip().lower() for tag in str(info.get("tags") or "").split(",")}
            extra = []
            if cve_ids:
                extra.append(f"CVE={','.join(cve_ids)}")
            if "kev" in tags:
                extra.append("CISA KEV=explotacion activa conocida")
            if references:
                extra.append(f"Referencias={' '.join(references)}")
            if extra:
                finding.evidence = clean_text(f"{finding.evidence} | {' | '.join(extra)}", 1500)
            if fuzzing:
                # Fuzzing templates only run with -dast and must start from the
                # original URL; replaying the matched URL without it loads nothing.
                finding.manual_command = (
                    f"nuclei -u {powershell_quote(original_url or matched_url)} -id "
                    f"{powershell_quote(str(item.get('template-id', '')))} -dast -jsonl -duc -nc")
            findings.append(finding)
        info_n = sum(1 for item in findings if str(item.severity).lower() in {"info", "informational"})
        detalle = f"{len(findings) - info_n} hallazgo(s)"
        if info_n:
            detalle += f" (+{info_n} informativo(s))"
        Console.ok(f"Nuclei parseado: {detalle}")
        return findings, parser_error

    def _load_nuclei_records(self, export_path: Path, stdout: str) -> tuple[list[dict[str, Any]], str]:
        items: list[dict[str, Any]] = []
        invalid_export_lines = 0
        if export_path.exists():
            raw = export_path.read_text(encoding="utf-8", errors="replace").strip()
            if raw:
                try:
                    parsed = json.loads(raw)
                    if isinstance(parsed, list):
                        items.extend(item for item in parsed if isinstance(item, dict))
                    elif isinstance(parsed, dict):
                        nested = parsed.get("findings") or parsed.get("results")
                        if isinstance(nested, list):
                            items.extend(item for item in nested if isinstance(item, dict))
                        else:
                            items.append(parsed)
                except json.JSONDecodeError:
                    for line in raw.splitlines():
                        clean = line.strip()
                        if not clean:
                            continue
                        try:
                            parsed = json.loads(clean)
                        except json.JSONDecodeError:
                            invalid_export_lines += 1
                            continue
                        if isinstance(parsed, dict):
                            items.append(parsed)
                        elif isinstance(parsed, list):
                            items.extend(item for item in parsed if isinstance(item, dict))
        items.extend(self._parse_json_lines(stdout))
        parser_error = ""
        if invalid_export_lines:
            parser_error = (
                f"Error de parser Nuclei: {invalid_export_lines} linea(s) JSONL invalidas "
                f"en {export_path.name}."
            )
        return items, parser_error

    def _nuclei_empty_reason(
        self,
        returncode: int | None,
        timed_out: bool,
        stderr: str,
        stdout: str,
        export_path: Path,
        parsed_count: int,
        parser_error: str,
    ) -> str:
        text = f"{stdout}\n{stderr}".lower()
        if timed_out:
            return "Nuclei agoto el timeout antes de completar el perfil."
        host_abandoned_markers = (
            "found unresponsive permanently",
            "from target list as found unresponsive",
            "no address found for host",
            "could not resolve host",
            "dial tcp: lookup",
        )
        if any(marker in text for marker in host_abandoned_markers):
            return "Nuclei abandono el host por errores repetidos de resolucion o conectividad."
        template_error_markers = (
            "no templates provided",
            "no templates found",
            "no templates available",
            "could not load template",
            "failed to load template",
        )
        templates_loaded = self._extract_templates_loaded(text)
        if any(marker in text for marker in template_error_markers) or templates_loaded == 0:
            return "Nuclei no cargo plantillas utilizables para este perfil."
        if parser_error:
            return parser_error
        if returncode not in {0, None}:
            return f"Nuclei finalizo con codigo de salida no cero {returncode}."
        if parsed_count:
            return ""
        return "Nuclei completo correctamente: 0 hallazgos."

    def _parse_json_lines(self, text: str) -> list[dict[str, Any]]:
        out = []
        for line in text.splitlines():
            try:
                parsed = json.loads(line)
                if isinstance(parsed, dict):
                    out.append(parsed)
            except json.JSONDecodeError:
                continue
        return out

    def _slug(self, value: str) -> str:
        return re.sub(r"[^A-Za-z0-9._-]+", "_", value) or "target"

    @staticmethod
    def _registrable_domain(host: str) -> str:
        """Derive a practical base domain without adding a network PSL dependency."""
        value = str(host or "").strip().strip(".").lower()
        try:
            ipaddress.ip_address(value)
            return value
        except ValueError:
            pass
        labels = [label for label in value.split(".") if label]
        if len(labels) <= 2:
            return value
        common_second_level = {"ac", "co", "com", "edu", "gob", "gov", "mil", "net", "org"}
        if len(labels[-1]) == 2 and labels[-2] in common_second_level and len(labels) >= 3:
            return ".".join(labels[-3:])
        return ".".join(labels[-2:])

    @staticmethod
    def _origin_url(value: str) -> str:
        parsed = urllib.parse.urlsplit(value)
        if parsed.scheme and parsed.netloc:
            return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, "/", "", ""))
        return value.rstrip("/") + "/"


def build_target_classification_finding(target: Target) -> Finding:
    return Finding(
        target=target.display,
        category="Recon",
        severity="Info",
        title=f"Objetivo clasificado como {'IP' if target.is_ip else 'URL'}",
        url=target.url,
        evidence=f"Host={target.host} | IP={target.ip} | Puerto={target.port}",
        source="target_validation",
        confidence="high",
    )


class FindingScorer:
    IMPACT_REMEDIATION = {
        "CWE-89": (
            "Manipulacion de consultas SQL, extraccion o modificacion de datos, bypass de autenticacion y posible compromiso completo de la base de datos.",
            "Usar consultas parametrizadas/prepared statements, validacion server-side estricta y controles de menor privilegio en la cuenta de base de datos.",
        ),
        "CWE-79": (
            "Ejecucion de JavaScript en el navegador de la victima, robo de sesion, acciones en nombre del usuario y pivote hacia ataques client-side.",
            "Aplicar output encoding contextual, sanitizacion robusta, validacion server-side y Content-Security-Policy restrictiva.",
        ),
        "CWE-918": (
            "Abuso del servidor para consultar recursos internos, metadatos cloud, paneles privados o servicios no expuestos publicamente.",
            "Validar destinos, bloquear rangos internos/link-local, aplicar allowlists de egress y resolver DNS de forma segura antes de conectar.",
        ),
        "CWE-22": (
            "Lectura de archivos sensibles del servidor, exposicion de credenciales, configuracion interna o codigo fuente.",
            "Normalizar rutas, bloquear secuencias de traversal y servir archivos solo desde directorios permitidos mediante IDs controlados.",
        ),
        "CWE-78": (
            "Ejecucion de comandos del sistema con privilegios del proceso vulnerable, exfiltracion de datos y posible toma del servidor.",
            "Evitar shell execution con input de usuario, usar APIs seguras, allowlists estrictas y separacion de privilegios.",
        ),
        "CWE-90": (
            "Manipulacion de filtros LDAP, enumeracion de usuarios, bypass de autenticacion o acceso no autorizado a directorios corporativos.",
            "Escapar filtros LDAP, usar consultas parametrizadas y validar atributos permitidos.",
        ),
        "CWE-1336": (
            "Ejecucion de expresiones o codigo en el motor de plantillas, lectura de variables internas y posible RCE segun el engine.",
            "No renderizar input de usuario como plantilla, usar sandboxing, allowlists de plantillas y separar datos de logica de render.",
        ),
        "CWE-287": (
            "Bypass de autenticacion, emision de sesion/token a usuarios no autorizados y acceso directo a funcionalidades protegidas.",
            "Reforzar autenticacion server-side, bloquear payloads de bypass, validar flujos de login y revisar controles de sesion.",
        ),
        "CWE-639": (
            "Acceso horizontal o vertical a objetos de otros usuarios, fuga de datos sensibles y acciones no autorizadas.",
            "Validar autorizacion objeto por objeto en backend, no confiar en IDs del cliente y aplicar controles por rol/propietario.",
        ),
        "CWE-862": (
            "Recursos sensibles pueden servirse sin una comprobacion de autorizacion adecuada.",
            "Exigir autenticacion y autorizacion centralizada antes de servir recursos protegidos.",
        ),
        "CWE-942": (
            "Lectura de respuestas desde origenes no confiables, posible exposicion de datos si existen cookies o tokens accesibles.",
            "Restringir Access-Control-Allow-Origin a dominios confiables y evitar credenciales con origenes dinamicos o wildcard.",
        ),
        "CWE-347": (
            "Tokens manipulables, sesiones persistentes o claims sensibles expuestos pueden facilitar suplantacion o escalamiento.",
            "Validar firma, algoritmo, expiracion y claims; evitar datos sensibles dentro del JWT.",
        ),
        "CWE-326": (
            "Debilitamiento del canal cifrado, downgrade TLS, exposicion a MITM o perdida de garantias de transporte seguro.",
            "Habilitar TLS moderno, certificados validos, HSTS y cifrados fuertes; retirar protocolos obsoletos.",
        ),
        "CWE-693": (
            "Defensas del navegador debilitadas frente a XSS, clickjacking, MIME sniffing, cacheo indebido o fuga de informacion.",
            "Aplicar cabeceras de seguridad consistentes: HSTS, CSP, X-Frame-Options/frame-ancestors, X-Content-Type-Options y Cache-Control.",
        ),
        "CWE-200": (
            "Exposicion de metadatos, rutas internas, versiones, documentacion tecnica o informacion util para ampliar superficie de ataque.",
            "Restringir documentacion y archivos auxiliares en produccion, sanitizar metadatos y limitar acceso por autenticacion.",
        ),
        "CWE-346": (
            "Metadatos de confianza inconsistentes pueden romper integraciones SSO, causar redirecciones incorrectas o facilitar confusion entre entidades.",
            "Publicar metadata SAML alineada con el host, esquema y puerto reales; validar entityID, ACS, SLO y certificados contra el entorno desplegado.",
        ),
        "CWE-548": (
            "Listados de directorio exponen estructura interna, librerias, archivos auxiliares y rutas que aceleran enumeracion y ataques posteriores.",
            "Deshabilitar autoindex/Options Indexes, bloquear listados de directorio y publicar solo artefactos estaticos necesarios.",
        ),
        "CWE-1035": (
            "Versiones o componentes con CVEs conocidos pueden permitir explotacion directa segun servicio, version y exposicion.",
            "Validar version afectada, aplicar parches del proveedor, mitigar exposicion y documentar excepciones con controles compensatorios.",
        ),
    }

    RULES = [
        (
            ("directory listing", "autoindex"),
            "CWE-548",
            "A02:2025 - Configuración de seguridad incorrecta",
            "5.3",
            "Disable directory listing and expose only required static assets.",
        ),
        (
            ("saml metadata", "entityid", "acs"),
            "CWE-346",
            "A02:2025 - Configuración de seguridad incorrecta",
            "6.5",
            "Align SAML metadata entityID, ACS and SLO URLs with the deployed host, scheme and port.",
        ),
        (
            ("ffuf discovered sensitive-looking", "sensitive-looking unauthenticated routes"),
            "CWE-200",
            "A01:2025 - Falla de control de acceso",
            "5.3",
            "Review exposed routes, require authentication where needed and remove debug/admin/static listings.",
        ),
        (
            ("sqli", "sql injection"),
            "CWE-89",
            "A05:2025 - Inyección",
            "9.1",
            "Use parameterized queries and server-side input validation.",
        ),
        (
            ("x-xss-protection", "x-content-type-options", "x-frame-options", "security headers", "missing security headers"),
            "CWE-693",
            "A02:2025 - Configuración de seguridad incorrecta",
            "5.3",
            "Deploy browser security headers consistently across all responses.",
        ),
        (
            ("xss", "cross-site", "dom xss"),
            "CWE-79",
            "A05:2025 - Inyección",
            "8.0",
            "Apply contextual output encoding and enforce a restrictive CSP.",
        ),
        (
            ("ssrf",),
            "CWE-918",
            "A01:2025 - Falla de control de acceso",
            "9.0",
            "Validate outbound URLs, block internal ranges, and use egress allowlists.",
        ),
        (
            ("lfi", "traversal", "path traversal"),
            "CWE-22",
            "A01:2025 - Falla de control de acceso",
            "8.6",
            "Normalize paths and restrict file access to approved directories.",
        ),
        (
            ("command injection",),
            "CWE-78",
            "A05:2025 - Inyección",
            "9.8",
            "Avoid shell execution with user input and use strict command allowlists.",
        ),
        (
            ("ldap injection",),
            "CWE-90",
            "A05:2025 - Inyección",
            "8.1",
            "Escape LDAP filters and use parameterized directory queries.",
        ),
        (
            ("ssti", "template injection"),
            "CWE-1336",
            "A05:2025 - Inyección",
            "9.0",
            "Avoid rendering user input as templates and sandbox template engines.",
        ),
        (
            ("auth", "login bypass", "authentication"),
            "CWE-287",
            "A07:2025 - Fallos de autenticación",
            "9.0",
            "Enforce server-side authentication checks and harden login workflows.",
        ),
        (
            ("authorization", "idor", "bola"),
            "CWE-639",
            "A01:2025 - Falla de control de acceso",
            "8.8",
            "Perform object-level authorization checks for every sensitive request.",
        ),
        (
            ("cors",),
            "CWE-942",
            "A02:2025 - Configuración de seguridad incorrecta",
            "7.4",
            "Restrict CORS origins and never allow credentials with wildcard origins.",
        ),
        (
            ("jwt",),
            "CWE-347",
            "A08:2025 - Fallos de integridad de software o datos",
            "7.5",
            "Use strong JWT algorithms, verify signatures, and enforce exp/iat claims.",
        ),
        (
            ("tls", "ssl", "certificate"),
            "CWE-326",
            "A04:2025 - Fallos criptográficos",
            "6.5",
            "Use modern TLS, valid certificates, HSTS, and strong cipher suites.",
        ),
        (
            ("headers", "csp", "clickjacking"),
            "CWE-693",
            "A02:2025 - Configuración de seguridad incorrecta",
            "5.3",
            "Deploy security headers consistently across all responses.",
        ),
        (
            ("openapi", "swagger", "source map", "information disclosure"),
            "CWE-200",
            "A02:2025 - Configuración de seguridad incorrecta",
            "4.3",
            "Restrict exposed metadata and remove sensitive operational details.",
        ),
        (
            ("nmap", "cve", "nuclei"),
            "CWE-1035",
            "A03:2025 - Fallos en la cadena de suministro de software",
            "7.5",
            "Validate affected software versions and apply vendor remediation.",
        ),
    ]

    def __init__(self, knowledge_base: KnowledgeBase | None = None) -> None:
        self.knowledge_base = knowledge_base

    def apply(self, findings: list[Finding]) -> None:
        for finding in findings:
            self._apply_one(finding)

    def _apply_one(self, finding: Finding) -> None:
        guidance = finding_guidance(canonical_vulnerability_family(finding))
        if guidance:
            # The family decides CWE, impact and remediation: engines often attach a
            # generic CWE whose text belongs to another problem (e.g. TLS ciphers on
            # a self-signed certificate, "patch the version" on LDAP anonymous bind).
            finding.cwe = guidance.get("cwe", finding.cwe)
            finding.impact = guidance.get("impact", finding.impact)
            finding.remediation = finding.recommendation = guidance.get("remediation", finding.remediation)
            finding.owasp = ""
        haystack = " ".join([finding.category, finding.title, finding.source, finding.evidence]).lower()
        for needles, cwe, owasp, cvss, recommendation in self.RULES:
            if any(needle in haystack for needle in needles):
                finding.cwe = finding.cwe or cwe
                finding.owasp = finding.owasp or owasp
                finding.cvss = finding.cvss or self._severity_cvss(finding.severity, cvss)
                finding.recommendation = finding.recommendation or recommendation
                break
        if self.knowledge_base:
            self.knowledge_base.apply(finding)
        if finding.cwe in self.IMPACT_REMEDIATION:
            impact, remediation = self.IMPACT_REMEDIATION[finding.cwe]
            finding.impact = finding.impact or impact
            finding.remediation = finding.remediation or remediation
        if finding.cvss and self._cvss_label(finding.cvss) != finding.severity:
            finding.cvss = self._severity_cvss(finding.severity, "")
        finding.evidence_strength = finding.evidence_strength or self._evidence_strength(finding)
        finding.false_positive_risk = finding.false_positive_risk or self._false_positive_risk(finding)
        if not finding.cvss:
            finding.cvss = self._severity_cvss(finding.severity, "")
        if not finding.recommendation and finding.severity != "Info":
            finding.recommendation = "Validar la condicion manualmente, capturar evidencia de soporte y corregir el control afectado."
        finding.remediation = finding.remediation or finding.recommendation
        if finding.owasp or finding.cwe or finding.severity != "Info":
            finding.owasp = normalize_owasp_2025(
                finding.owasp,
                cwe=finding.cwe,
                category=finding.category,
                title=finding.title,
                source=finding.source,
                evidence=finding.evidence,
                details=finding.details,
            )
        self._localize_finding(finding)

    def _localize_finding(self, finding: Finding) -> None:
        finding.title = translate_visible_text(finding.title)
        finding.evidence = translate_visible_text(finding.evidence)
        finding.impact = translate_visible_text(finding.impact)
        finding.remediation = translate_visible_text(finding.remediation)
        finding.recommendation = translate_visible_text(finding.recommendation)
        finding.details = translate_visible_text(finding.details)
        finding.cvss = translate_visible_text(finding.cvss)

    def _severity_cvss(self, severity: str, suggested: str) -> str:
        if suggested:
            suggested_label = self._cvss_label(suggested)
            if suggested_label == severity:
                return f"{suggested} ({suggested_label})"
        score = {
            "Critical": "9.0",
            "High": "7.5",
            "Medium": "5.3",
            "Low": "3.1",
            "Info": "0.0",
        }.get(severity, "0.0")
        return f"{score} ({self._cvss_label(score)})"

    def _cvss_label(self, value: str) -> str:
        try:
            score = float(str(value).split()[0])
        except Exception:
            return "Info"
        if score >= 9.0:
            return "Critical"
        if score >= 7.0:
            return "High"
        if score >= 4.0:
            return "Medium"
        if score > 0:
            return "Low"
        return "Info"

    def _evidence_strength(self, finding: Finding) -> str:
        if finding.confidence == "high" and any([finding.payload, finding.status, finding.evidence]):
            return "strong"
        if finding.confidence in {"high", "medium"}:
            return "moderate"
        return "weak"

    def _false_positive_risk(self, finding: Finding) -> str:
        if finding.confidence == "high" and finding.evidence_strength == "strong":
            return "low"
        if finding.confidence == "low" or finding.severity == "Info":
            return "high"
        return "medium"


class ScanTitan:
    MODULE_HEARTBEAT_SECONDS = 15.0

    def __init__(self, config: RuntimeConfig) -> None:
        self.config = config
        self.telemetry = RuntimeTelemetry(RUNTIME_FILE)
        self.resource_sampler = ProcessTreeSampler(os.getpid())
        self.config.telemetry = self.telemetry
        self.config.runtime_control.telemetry = self.telemetry
        self.telemetry.phase("initializing", "Runtime Scan Titan inicializado")
        self.state = StateStore(STATE_FILE)
        self.reporter = ReportWriter(REPORTS_DIR, HISTORY_DIR)
        self.recon_matrix = ReconMatrixManager(RECON_FILE)
        self.external = ExternalTools(config)
        self._external_lock = asyncio.Lock()
        self._recon_lock = asyncio.Lock()
        version_options = config.config_data.get('version_intelligence', {})
        self.version_config = version_options if isinstance(version_options, dict) else {}
        self.version_catalog = VersionCatalog(BASE_DIR / 'data' / 'version_catalog.json')
        self.evidence = EvidenceManager(
            REPORTS_DIR,
            enable_cards=config.policy.evidence_cards,
            enable_console_screenshots=config.policy.console_screenshots,
            enable_browser_evidence=config.policy.browser_evidence,
            browser_timeout_seconds=config.policy.browser_timeout_seconds,
            browser_max_per_target=config.policy.browser_evidence_max_per_target,
        )
        self.technical_detail = TechnicalDetailExporter(config.technical_detail)
        self._emitted_occurrences: set[str] = set()
        self.knowledge_base = (
            KnowledgeBase.load(config.knowledge_path, config.knowledge_min_score)
            if config.knowledge_enabled
            else KnowledgeBase(config.knowledge_path, [], config.knowledge_min_score)
        )
        if config.verbose_startup and config.knowledge_enabled and self.knowledge_base.entries:
            Console.ok(f"Base de conocimiento cargada: {len(self.knowledge_base.entries)} entradas")
        elif config.knowledge_enabled:
            if not self.knowledge_base.entries:
                Console.warn(f"Base de conocimiento no encontrada o vacia: {config.knowledge_path}")
        self.scorer = FindingScorer(self.knowledge_base if config.knowledge_enabled else None)
        self.wordlists = WordlistLoader(WORDLISTS_DIR, config.max_wordlist_entries).load(
            verbose=config.verbose_startup
        )

    async def run(self) -> int:
        control_task = asyncio.create_task(self.config.runtime_control.keyboard_loop())
        resource_task: asyncio.Task[None] | None = None
        bar_task: asyncio.Task[None] | None = None
        try:
            self.telemetry.phase("target_loading", "carga de targets sin limpieza implicita")
            targets = TargetLoader(self.config).load()
            # F-07/P3: descartar objetivos fuera del alcance autorizado antes de
            # lanzar cualquier subproceso contra ellos. El alcance (scope.txt /
            # --scope / config) gobierna QUE se permite atacar; es independiente de
            # targets.txt (QUE escanear) y NO afecta a las operaciones de
            # mantenimiento (actualizacion de plantillas/dependencias), que no van
            # dirigidas a un host del engagement.
            if self.config.scope_guard.active:
                Console.ok(
                    f"Guardia de alcance ACTIVO | origen={getattr(self.config, 'scope_source', '-')} | "
                    f"inclusiones={len(self.config.scope_guard.includes)} "
                    f"exclusiones={len(self.config.scope_guard.excludes)}"
                )
                in_scope, out_scope = [], []
                for t in targets:
                    (in_scope if self.config.scope_guard.allows(t.host, t.ip) else out_scope).append(t)
                for t in out_scope:
                    Console.warn(f"Objetivo fuera de alcance, omitido por el guardia interno: {t.display}")
                targets = in_scope
            else:
                Console.step(
                    f"Guardia de alcance SIN restriccion ({getattr(self.config, 'scope_source', '-')}); "
                    f"se escanean todos los objetivos de la lista"
                )
            # F-09: checkpoint reanudable. Cada objetivo completado se persiste al
            # instante; con --resume se omiten los ya hechos y se conservan sus
            # resultados para el reporte final.
            self._preloaded_results = []
            if self.config.resume:
                done = self._load_checkpoint(targets)
                if done:
                    self._preloaded_results = list(done.values())
                    pending = [t for t in targets if t.display not in done]
                    Console.ok(
                        f"Reanudacion: {len(done)} objetivo(s) ya completados, "
                        f"{len(pending)} pendiente(s)"
                    )
                    targets = pending
                else:
                    # Sin checkpoint reutilizable para estos objetivos: se parte de
                    # cero y se limpia cualquier archivo de otra ejecucion, para que
                    # el reporte parcial no mezcle resultados ajenos.
                    self._reset_checkpoint(targets)
            else:
                self._reset_checkpoint(targets)
            if not targets and self._preloaded_results:
                Console.ok("Todos los objetivos ya estaban completados; se genera el reporte desde el checkpoint")
                self._write_reports(self._preloaded_results)
                self.telemetry.start([], self.config)
                self.telemetry.finish("finished")
                return 0
            if not targets:
                Console.error(f"No se encontraron objetivos. Agregue targets en {self.config.targets_file}.")
                self.telemetry.start([], self.config)
                self.telemetry.finish("no_targets")
                return 2
            audit_id = self.config.ensure_audit_id()
            # Start the scan clock before the cleanup so every log line keeps a
            # monotonic timestamp (the cleanup used to print 00:00:06 and then 00:00:00).
            ScanStatus.reset(len(targets))
            self._apply_retention()
            Console.verbose = bool(self.config.verbose_startup)
            bar_task = asyncio.create_task(self._status_bar_loop(), name="scan-titan-status-bar")
            self.telemetry.start(targets, self.config)
            if self.version_config.get('enabled', True) and self.version_config.get('auto_update', False):
                try:
                    status = await self.version_catalog.refresh(
                        days=max(1, int(self.version_config.get('refresh_days', 7))))
                    Console.ok(f"Base de versiones: {status['sources']} fuentes locales, {status['updated']} actualizadas")
                    for diagnostic in self.version_catalog.diagnostics:
                        Console.warn(f"Base de versiones (se conserva cache): {diagnostic}")
                except (OSError, ValueError) as exc:
                    Console.warn(f"Actualizacion de versiones omitida; se usa base local: {exc}")
            resource_task = asyncio.create_task(self._resource_loop(), name="scan-titan-resource-monitor")
            Console.ok(f"Objetivos cargados: {len(targets)}")
            if audit_id:
                label = "ID maestro automatico de auditoria" if self.config.audit_id_automatic else "ID maestro de auditoria"
                Console.ok(f"{label}: {audit_id}")
            if self.config.verbose_startup:
                Console.ok(
                    "Modo de red estable: TCPConnector=25 | semaforo HTTP<=20 | "
                    f"targets={self.config.target_concurrency} | general={self.config.jitter_min_seconds:.1f}-"
                    f"{self.config.jitter_max_seconds:.1f}s/{self.config.throttle_batch_size} peticiones | "
                    f"payload={self.config.payload_jitter_min_seconds:.1f}-"
                    f"{self.config.payload_jitter_max_seconds:.1f}s/{self.config.payload_throttle_batch_size} peticion"
                )
                Console.ok(
                    "Perfil de politica: "
                    f"{self.config.policy.profile} | browser={self.config.policy.enable_browser} | "
                    f"pruebas-con-cambio={self.config.policy.allow_state_changing_api_tests} | "
                    f"tarjetas-evidencia={self.config.policy.evidence_cards} | "
                    f"evidencia-browser={self.config.policy.browser_evidence}"
                )
            if self.config.full_power:
                Console.warn(
                    "MODO FULL POWER: todos los modulos/perfiles externos habilitados | "
                    f"max-tests={self.config.max_tests_per_module} | wordlists=sin-limite | "
                    f"ZAP={self.config.zap_mode} | report-min={self.config.report_min_severity}"
                )
            if self.config.verbose_startup:
                Console.ok(
                    "ZAP externo: "
                    f"enabled={self.config.policy.enable_zap} | mode={self.config.zap_mode} | "
                    f"api={self.config.zap_api_url}"
                )
            self.telemetry.phase("tool_inventory", "inventario de herramientas externas")
            self.external.write_tool_inventory()
            target_semaphore = asyncio.Semaphore(self.config.target_concurrency)
            http_semaphore = asyncio.Semaphore(self.config.concurrency)
            self.telemetry.phase("scan", "pipeline de objetivos")
            results = await asyncio.gather(
                *(self._scan_target_guarded(target, target_semaphore, http_semaphore) for target in targets)
            )
            bar_task.cancel()
            LiveBar.stop()
            valid_results = list(self._preloaded_results) + [item for item in results if item]
            if valid_results:
                self._write_reports(valid_results)
            # P1: reconciliar el inventario con la ejecucion real (executed/failed/missing).
            with contextlib.suppress(Exception):
                self.external.finalize_tool_inventory()
            self.state.save()
            self.telemetry.set_counts_from_records(self.state.active_records())
            self.print_dashboard()
            try:
                recon_dashboard = self.recon_matrix.write_dashboard(REPORTS_DIR / "Recon_Dashboard.html")
                Console.ok(f"Dashboard de recon actualizado: {recon_dashboard}")
            except Exception as exc:
                Console.warn(f"No se pudo generar el dashboard de recon: {clean_text(exc, 240)}")
            self.telemetry.phase("dashboard", "generacion de dashboard HTML")
            await self.generate_html_dashboard()
            self.telemetry.finish("finished")
            Console.final_summary()
            return 0
        except KeyboardInterrupt:
            self._emit_partial_report("interrumpido")
            self.telemetry.finish("interrupted")
            raise
        except asyncio.CancelledError:
            self._emit_partial_report("cancelado")
            self.telemetry.finish("cancelled")
            raise
        except Exception as exc:
            self.telemetry.state["last_error"] = clean_text(exc, 600)
            self._emit_partial_report("fallido")
            self.telemetry.finish("failed")
            raise
        finally:
            if bar_task is not None:
                bar_task.cancel()
            LiveBar.stop()
            if resource_task is not None:
                resource_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await resource_task
            self.config.runtime_control.stop_listener()
            control_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await control_task

    PULSE_SECONDS = 30.0

    @property
    def _checkpoint_path(self) -> Path:
        return getattr(self, "_checkpoint_override", None) or (REPORTS_DIR / "scan_titan_checkpoint.json")

    def _checkpoint_signature(self, targets: list[Target]) -> str:
        return "|".join(sorted(t.display for t in targets))

    def _write_reports(self, valid_results: list[dict[str, Any]]) -> None:
        self.reporter.write_history(valid_results, now_text())
        self.write_master_technical_detail(valid_results)
        formal_report = self.reporter.write_formal_report(valid_results, now_text())
        Console.ok(f"Reporte formal generado: {formal_report}")

    def _reset_checkpoint(self, targets: list[Target]) -> None:
        try:
            self._checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
            self._checkpoint_path.write_text(
                json.dumps(
                    {
                        "schema": "scan_titan_checkpoint_v1",
                        "signature": self._checkpoint_signature(targets),
                        "generated": now_text(),
                        "results": {},
                    },
                    ensure_ascii=False,
                ),
                encoding="utf-8",
            )
        except OSError as exc:  # el checkpoint es best-effort, nunca bloquea el escaneo
            Console.warn(f"No se pudo inicializar el checkpoint: {clean_text(exc, 160)}")

    def _serialize_result(self, result: dict[str, Any]) -> dict[str, Any]:
        """F-09: proyecta un resultado a JSON (Target/Finding son dataclasses; Path -> str)."""
        target = result.get("target")
        findings = result.get("findings") or []
        report = result.get("report")
        return {
            "target": dataclasses.asdict(target) if dataclasses.is_dataclass(target) else target,
            "findings": [dataclasses.asdict(f) if dataclasses.is_dataclass(f) else f for f in findings],
            "duration": result.get("duration") or 0.0,
            "report": str(report) if report is not None else "",
            "timestamp": result.get("timestamp", ""),
        }

    def _deserialize_result(self, data: dict[str, Any]) -> dict[str, Any] | None:
        """F-09: reconstruye objetos Target/Finding para que _write_reports no cambie."""
        if not isinstance(data, dict):
            return None
        tgt = data.get("target")
        try:
            if isinstance(tgt, dict):
                tnames = {f.name for f in dataclasses.fields(Target)}
                target = Target(**{k: v for k, v in tgt.items() if k in tnames})
            elif isinstance(tgt, Target):
                target = tgt
            else:
                return None
            fnames = {f.name for f in dataclasses.fields(Finding)}
            findings = [
                Finding(**{k: v for k, v in fd.items() if k in fnames})
                for fd in (data.get("findings") or [])
                if isinstance(fd, dict)
            ]
        except (TypeError, ValueError):
            return None
        return {
            "target": target,
            "findings": findings,
            "duration": data.get("duration") or 0.0,
            "report": Path(data["report"]) if data.get("report") else REPORTS_DIR,
            "timestamp": data.get("timestamp", ""),
        }

    def _load_checkpoint(self, targets: list[Target]) -> dict[str, dict[str, Any]]:
        try:
            data = json.loads(self._checkpoint_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            Console.warn("No hay checkpoint reutilizable; se escanea desde cero")
            return {}
        if data.get("signature") != self._checkpoint_signature(targets):
            Console.warn("El checkpoint corresponde a otro conjunto de objetivos; se ignora")
            return {}
        results = data.get("results", {})
        if not isinstance(results, dict):
            return {}
        restored: dict[str, dict[str, Any]] = {}
        for key, value in results.items():
            recovered = self._deserialize_result(value)
            if recovered is not None:
                restored[key] = recovered
        return restored

    def _append_checkpoint(self, target: Target, result: dict[str, Any] | None) -> None:
        if not result:
            return
        try:
            try:
                data = json.loads(self._checkpoint_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                data = {"schema": "scan_titan_checkpoint_v1", "results": {}}
            results = data.get("results")
            if not isinstance(results, dict):
                results = {}
            results[target.display] = self._serialize_result(result)
            data["results"] = results
            data["generated"] = now_text()
            temporary = self._checkpoint_path.with_suffix(".json.tmp")
            # default=str: un valor atipico en validation nunca rompe el checkpoint.
            temporary.write_text(json.dumps(data, ensure_ascii=False, default=str), encoding="utf-8")
            temporary.replace(self._checkpoint_path)
        except (OSError, TypeError, ValueError) as exc:
            Console.warn(f"No se pudo actualizar el checkpoint de {target.display}: {clean_text(exc, 160)}")

    def _emit_partial_report(self, reason: str) -> None:
        """F-09: ante corte, escribe un reporte con los objetivos ya completados."""
        try:
            data = json.loads(self._checkpoint_path.read_text(encoding="utf-8"))
            raw = data.get("results", {}).values() if isinstance(data.get("results"), dict) else []
            results = [r for r in (self._deserialize_result(v) for v in raw) if r is not None]
        except (OSError, ValueError):
            results = []
        if not results:
            Console.warn(
                f"Escaneo {reason} sin objetivos completos; hallazgos parciales en "
                f"{STATE_FILE.name}/runtime. Use --resume para continuar."
            )
            return
        try:
            self._write_reports(results)
            with contextlib.suppress(Exception):
                self.external.finalize_tool_inventory()
            Console.ok(
                f"Escaneo {reason}: reporte PARCIAL con {len(results)} objetivo(s) completado(s). "
                f"Use --resume para terminar los pendientes."
            )
        except Exception as exc:  # nunca enmascarar la excepción original
            Console.warn(f"No se pudo generar el reporte parcial: {clean_text(exc, 200)}")

    def _apply_retention(self) -> None:
        """Before scanning: delete raw tool outputs of previous days; the Daily history stays."""
        settings = getattr(self.config, "retention", {}) or {}
        if not self.config._bool_config(settings.get("enabled", True)):
            return
        try:
            from retention import run_cleanup

            summary = run_cleanup(REPORTS_DIR, Path(self.external.external_reports_dir), STATE_FILE, settings)
        except Exception as exc:  # cleanup must never block a scan
            Console.warn(f"Limpieza de salidas antiguas omitida: {clean_text(exc, 160)}")
            return
        if summary.get("external_skipped"):
            Console.warn("Limpieza: external_reports_dir apunta fuera de este proyecto "
                         f"({summary['external_skipped']}); esa carpeta no se limpia. Revise config.local.yaml.")
        if summary.get("files") or summary.get("log_lines_trimmed"):
            failed = f" | {summary['failed']} en uso, se reintentan" if summary.get("failed") else ""
            Console.ok(f"Limpieza: {summary['files']} archivo(s) de dias anteriores eliminados "
                       f"({summary['bytes'] / 1_048_576:.1f} MB); historial del Daily intacto{failed}")

    async def _status_bar_loop(self) -> None:
        """Redraw the pinned status line once per second (terminal only)."""
        while LiveBar.enabled:
            ScanStatus.paused = self.config.runtime_control.is_paused
            LiveBar.draw()
            await asyncio.sleep(1.0)

    async def _resource_loop(self) -> None:
        last_pulse = time.monotonic()
        while True:
            sample = await asyncio.to_thread(self.resource_sampler.sample)
            self.telemetry.resource_sample(sample)
            now = time.monotonic()
            if now - last_pulse >= self.PULSE_SECONDS:
                # CPU/RAM stay in the monitor and the runtime JSON; the CLI shows the scan itself.
                Console.pulse(float(self.telemetry.state.get("global_percent") or 0.0),
                              paused=self.config.runtime_control.is_paused)
                last_pulse = now
            await asyncio.sleep(2.0)

    # Backoff del chequeo de salud: cubre el arranque en frio tipico de dynos
    # dormidos (Heroku/Render) sin castigar a un objetivo sano (primer intento 0s).
    HEALTH_BACKOFFS = (0.0, 1.5, 3.0, 5.0, 8.0)

    async def _probe_target_health(self, http: "AsyncHttpClient", url: str) -> tuple[Any, dict[str, Any]]:
        """Sondea la raiz con reintentos escalonados antes de escanear.

        Un solo fallo no basta para marcar un objetivo como inalcanzable: muchos
        hosts (free-tier) despiertan en segundos. Devuelve (respuesta, salud) y
        'calienta' la conexion para que los modulos posteriores no fallen a ratos.
        """
        attempts = 0
        last = None
        for delay in self.HEALTH_BACKOFFS:
            if self.config.runtime_control.finish_requested:
                break
            if delay:
                await asyncio.sleep(delay)
            attempts += 1
            resp = await http.request("GET", url, allow_redirects=False)
            last = resp if resp is not None else last
            status = int(getattr(resp, "status", 0) or 0) if resp is not None else 0
            if resp is not None and 0 < status < 500:
                location = ""
                if 300 <= status < 400:
                    headers = getattr(resp, "headers", {}) or {}
                    location = next((str(v) for k, v in headers.items() if str(k).lower() == "location"), "")
                # Deteccion de bloqueo perimetral: si la raiz ya responde con un
                # codigo de bloqueo Y una huella de WAF, el escaner esta siendo
                # filtrado. Se devuelve la respuesta (los modulos siguen, por si el
                # WAF deja pasar algo), pero el estado marca la cobertura como no
                # fiable para no dar por limpio lo que no se pudo probar.
                vendor = AdaptiveResponseGuard.detect_waf_vendor(resp)
                blocked = AdaptiveResponseGuard.looks_blocked(resp, vendor)
                if blocked and status >= 400:
                    return resp, {
                        "state": "blocked", "url": url, "attempts": attempts,
                        "warmed_up": attempts > 1, "status": status, "location": location,
                        "waf_vendor": vendor or "proteccion perimetral no identificada",
                    }
                return resp, {
                    "state": "observed", "url": url, "attempts": attempts,
                    "warmed_up": attempts > 1, "status": status, "location": location,
                }
        status = int(getattr(last, "status", 0) or 0) if last is not None else None
        state = "degraded" if last is not None else "unreachable"
        return last, {
            "state": state, "url": url, "attempts": attempts,
            "warmed_up": False, "status": status,
        }

    async def _scan_target_guarded(
        self,
        target: Target,
        target_semaphore: asyncio.Semaphore,
        http_semaphore: asyncio.Semaphore,
    ) -> dict[str, Any] | None:
        async with target_semaphore:
            try:
                await self.config.runtime_control.wait_if_paused()
                if self.config.runtime_control.finish_requested:
                    Console.warn(f"Objetivo omitido por solicitud de finalizacion controlada: {target.display}")
                    return None
                # F-07: defensa en profundidad. Ningun subproceso se lanza contra
                # un host fuera del alcance autorizado, aunque se haya colado.
                if not self.config.scope_guard.allows(target.host, target.ip):
                    Console.warn(f"Objetivo fuera de alcance, no se ejecuta ningun motor: {target.display}")
                    return None
                result = await self.scan_target(target, http_semaphore)
                # F-09: persistir el objetivo completado al instante, para que un
                # corte posterior no borre su trabajo.
                self._append_checkpoint(target, result)
                return result
            except Exception as exc:
                Console.error(f"Objetivo fallido {target.display}: {exc}")
                self.telemetry.target_failed(target, exc)
                return None

    async def scan_target(self, target: Target, http_semaphore: asyncio.Semaphore) -> dict[str, Any]:
        Console.phase(f"TARGET: {target.url} ({target.ip})")
        self.telemetry.target_start(target)
        started = time.monotonic()
        limits = ScanLimits(
            timeout=self.config.timeout,
            max_tests_per_module=self.config.max_tests_per_module,
            delay_seconds=self.config.delay_seconds,
            jitter_min_seconds=self.config.jitter_min_seconds,
            jitter_max_seconds=self.config.jitter_max_seconds,
            throttle_batch_size=self.config.throttle_batch_size,
            adaptive_waf_block_threshold=self.config.adaptive_waf_block_threshold,
            adaptive_plateau_threshold=self.config.adaptive_plateau_threshold,
            allow_cloud_ssrf=self.config.allow_cloud_ssrf,
            allow_state_changing_api_tests=self.config.policy.allow_state_changing_api_tests,
            perform_upload_attempts=self.config.policy.perform_upload_attempts,
            allow_bruteforce=self.config.policy.allow_bruteforce,
            allow_rate_limit_probes=self.config.policy.allow_rate_limit_probes,
            rate_limit_probe_requests=self.config.policy.rate_limit_probe_requests,
            policy=self.config.policy,
            runtime_control=self.config.runtime_control,
        )
        connector = aiohttp.TCPConnector(limit=25, limit_per_host=20, ttl_dns_cache=300)
        session_headers = {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/124.0 Safari/537.36 ScanTitan/18"
            ),
            "Accept": "text/html,application/xhtml+xml,application/json,text/plain,*/*;q=0.8",
            "Accept-Encoding": "gzip, deflate",
            "Accept-Language": "en-US,en;q=0.9,es;q=0.8",
        }
        # Cabecera de autorizacion del engagement (allowlist pactada con el WAF).
        session_headers.update(getattr(self.config, "engagement_headers", {}) or {})
        async with aiohttp.ClientSession(
            connector=connector,
            cookie_jar=aiohttp.DummyCookieJar(),
            headers=session_headers,
            trust_env=True,
        ) as session, SessionManager(
            target.url, self.config.policy.auth_profiles, timeout=self.config.timeout,
            verify_tls=self.config.verify_tls, control=self.config.runtime_control,
        ) as sessions:
            http = AsyncHttpClient(
                session=session,
                semaphore=http_semaphore,
                limits=limits,
                verify_tls=self.config.verify_tls,
            )
            recon: dict[str, Any] = {
                "target": target.display,
                "url": target.url,
                "ip": target.ip,
                "host_type": "IP" if target.is_ip else "URL",
                "technologies": [],
                "open_ports": [],
                "services": [],
                "ports_services": [],
                "discovered_paths": [],
                "login_forms": [],
                "js_libraries": [],
                "headers_exposed": [],
                "cookies_status": "",
                "endpoints": [],
                "exposed_files": [],
                "subdomains": [],
                "websockets": [],
                "raw_routes": [],
                "forms": [],
                "http_methods": [],
                "waf_cdn": [],
                "tls_supported_protocols": [],
                "nmap_scripts": [],
                "zap_alerts": [],
                "wordlist_path_hits": [],
                "unauthenticated_routes": [],
                "directory_listings": [],
                "static_residue_files": [],
                "saml_metadata": {},
                "whatweb_technologies": [],
                "whatweb_frameworks": [],
                "whatweb_servers": [],
                "whatweb_categories": [],
                "whatweb_status": "",
                "whatweb_evidence": "",
                "wafw00f_status": "",
                "wafw00f_vendor": "",
                "wafw00f_evidence": "",
                "waf_resilience_summary": "",
                "waf_probe_results": [],
            }
            ctx = ScanContext(
                target=target,
                http=http,
                wordlists=self.wordlists,
                limits=limits,
                recon=recon,
                heartbeat=lambda module, detail, tested, found: self._heartbeat(
                    module,
                    detail,
                    tested,
                    found,
                    target.display,
                ),
                policy=self.config.policy,
            )
            ctx.sessions = sessions
            ctx.injection_validator = InjectionValidator()
            ctx.recon['session_profiles'] = sessions.summary()
            web_probe, health = await self._probe_target_health(http, target.url)
            ctx.recon['http_availability'] = health
            if health.get('warmed_up') and health['state'] == 'observed':
                Console.ok(
                    f"Objetivo respondio tras {health['attempts']} intento(s) "
                    f"(posible arranque en frio): {target.display}"
                )
            if health['state'] == 'blocked':
                aviso = (
                    f"AVISO: {target.display} bloquea al escaner desde la raiz "
                    f"(HTTP {health.get('status')}, WAF={health.get('waf_vendor')}). "
                    f"La aplicacion de origen queda detras del WAF: la ausencia de "
                    f"hallazgos NO significa que este limpia. Para auditar el origen, "
                    f"coordine una regla de allowlist en el WAF (por IP o cabecera de "
                    f"autorizacion del engagement) y repita el escaneo."
                )
                Console.warn(aviso)
                self.telemetry.state['last_warning'] = aviso
            elif health['state'] != 'observed':
                aviso = (
                    f"AVISO: {target.display} no respondio de forma fiable "
                    f"(estado={health['state']}, intentos={health['attempts']}, "
                    f"ultimo_status={health.get('status')}). El objetivo puede estar caido, "
                    f"dormido o degradado: el informe podria quedar incompleto por el objetivo, "
                    f"no por el escaner."
                )
                Console.warn(aviso)
                self.telemetry.state['last_warning'] = aviso
            findings: list[Finding] = []
            if self.config.include_recon_info_findings:
                findings.append(build_target_classification_finding(target))
            for module_cls in DEFAULT_MODULES:
                await self.config.runtime_control.wait_if_paused()
                if self.config.runtime_control.finish_requested:
                    Console.warn(f"Finalizacion ordenada antes del siguiente modulo en {target.display}")
                    break
                module = module_cls()
                if web_probe is None and module.name not in {'service_access', 'infra_network'}:
                    ctx.recon.setdefault('policy_deferred_tests', []).append(f'{module.name}:no_http_response')
                    continue
                if not self.config.policy.module_enabled(module.name):
                    Console.warn(f"{ctx.target.display} » modulo omitido por politica: {module.name}")
                    continue
                try:
                    ctx.limits.max_tests_per_module = self.config.module_test_budget(module.name)
                    findings.extend(await self._run_module(module, ctx, self.config.module_timeout_for(module.name)))
                    if module.name == 'recon_surface' and not self.config.skip_external:
                        async with self._external_lock:
                            await self.external.run_recon_extensions(ctx)
                except Exception as exc:
                    Console.warn(f"Componente del pipeline fallido: {module_cls.__name__}: {exc}")
                await asyncio.sleep(2.0)
            if self.config.runtime_control.finish_requested:
                Console.warn(f"Herramientas externas omitidas por finalizacion ordenada en {target.display}")
            else:
                await self.config.runtime_control.wait_if_paused()
                async with self._external_lock:
                    external_findings = await self.external.run(ctx)
                await ctx.injection_validator.validate_all(ctx, external_findings)
                self._emit_new_findings(external_findings)
                findings.extend(external_findings)
            if (self.version_config.get('enabled', True) and not self.config.runtime_control.finish_requested
                    and self.config.policy.module_enabled('component_versions')):
                findings.extend(await self._run_module(VersionAuditor(self.version_catalog), ctx, 120))

        recon['route_probe_cache'] = {
            'unique_successful_urls': len(http.route_probed_urls),
            'reused_responses': http.route_cache_hits,
        }
        Console.ok(
            f"Rutas HTTP: {len(http.route_probed_urls)} consultas unicas | "
            f"{http.route_cache_hits} respuestas reutilizadas"
        )
        coverage_path = REPORTS_DIR / f"coverage_{self.reporter._slug(target.display)}_{datetime.now():%Y%m%d_%H%M%S}.json"
        coverage_path.parent.mkdir(parents=True, exist_ok=True)
        coverage = {key: value for key, value in recon.items() if key in {
            'session_profiles', 'session_lifecycle', 'role_audit', 'stored_xss_results', 'race_results',
            'race_candidates', 'websocket_results', 'ssh_audit', 'external_coverage',
            'service_access', 'smb_nse', 'ssrf_status', 'ssrf_note', 'rce_checks', 'http_availability',
            'timeout_skips', 'module_errors', 'policy_deferred_tests', 'route_probe_cache',
            'component_versions',
            'injection_triage', 'javascript_recon',
        }}
        timestamp = now_text()
        intelligence_path = REPORTS_DIR / f"recon_intelligence_{self.reporter._slug(target.display)}.json"
        intelligence = {"target": target.display, "timestamp": timestamp,
                        "javascript": recon.get("javascript_recon", {}),
                        "injection_triage": recon.get("injection_triage", [])}
        intelligence_tmp = intelligence_path.with_suffix('.tmp')
        intelligence_tmp.write_text(json.dumps(intelligence, ensure_ascii=False, indent=2), encoding='utf-8')
        intelligence_tmp.replace(intelligence_path)
        quality_candidates: list[Finding] = []
        reportable_findings = correlate_findings(
            self._reportable_findings(findings, quality_candidates),
            asset=target.ip or target.display,
        )
        self.scorer.apply(reportable_findings)
        # Findings excluded by quality rules (no proof yet) are kept in the state
        # as candidates so the Daily lists them under "Por validar"; they never
        # reach reports, console totals or evidence capture.
        candidate_findings = (correlate_findings(quality_candidates, asset=target.ip or target.display)
                              if quality_candidates else [])
        self.scorer.apply(candidate_findings)
        incomplete = (self.config.runtime_control.finish_requested
                      or any(item.get('state') == 'INCONCLUSIVE' for item in recon.get('injection_triage', []))
                      or bool(recon.get('timeout_skips'))
                      or bool(recon.get('module_errors'))
                      or any(item.get('state') != 'completed' for item in recon.get('external_coverage', []))
                      or any(item.get('state') in {'partial', 'error', 'timeout', 'dependency_missing'}
                             for item in recon.get('service_access', []))
                      or any(item.get('state') in {'partial', 'error', 'incomplete_xml'} for item in recon.get('smb_nse', []))
                      or recon.get('http_availability', {}).get('state') in {'unreachable', 'blocked'})
        coverage.update({'target': target.display, 'scanner': SCAN_VERSION,
                         'evidence_file': str(coverage_path),
                         'execution_state': 'partial' if incomplete else 'finished',
                         'findings_before_reporting_filters': len(findings),
                         'reportable_correlated_findings': len(reportable_findings)})
        coverage_path.write_text(json.dumps(coverage, indent=2, ensure_ascii=False), encoding='utf-8')
        Console.step(f"Cobertura y diagnostico: {coverage_path}")
        if incomplete:
            Console.warn('Cobertura incompleta: los hallazgos historicos ausentes conservan su estado anterior.')
        completed_sources = self._completed_sources(recon)
        coverage['completed_sources'] = sorted(completed_sources)
        coverage['quality_candidates'] = len(candidate_findings)
        coverage_path.write_text(json.dumps(coverage, indent=2, ensure_ascii=False), encoding='utf-8')
        enriched = [item for item in self.state.enrich(
            reportable_findings + candidate_findings, target.display, timestamp, complete=not incomplete,
            completed_sources=completed_sources) if not finding_quality_exclusion(item)]
        await asyncio.to_thread(
            self.evidence.attach_artifacts,
            enriched,
            timestamp,
            capture_browser=self.config.policy.browser_evidence,
        )
        self.state.sync_artifacts(enriched)
        report_path = self.reporter.write_target_report(target, enriched, timestamp, coverage)
        recon_hits = recon.get("wordlist_path_hits", [])
        Console.step(
            f"Actualizacion compacta de Recon Matrix iniciada: objetivo={target.display} rutas_raw={len(recon_hits)}"
        )
        self.telemetry.phase("recon_matrix", f"Compact update for {target.display}")
        async with self._recon_lock:
            recon_task = asyncio.create_task(
                asyncio.to_thread(
                    self.recon_matrix.update_target_bundle,
                    self._recon_row(target, recon, timestamp),
                    target.display,
                    recon_hits,
                    timestamp,
                )
            )
            while not recon_task.done():
                done, _pending = await asyncio.wait({recon_task}, timeout=5.0)
                if recon_task in done:
                    break
                Console.heartbeat("recon_matrix", "compacting and saving", 0, 0)
                self.telemetry.heartbeat("recon_matrix", "compacting and saving", 0, 0)
            recon_stats = await recon_task
        Console.ok(
            "Recon Matrix updated once: "
            f"kept={recon_stats['kept']} discarded/duplicate={recon_stats['discarded']}"
        )
        duration = time.monotonic() - started
        self.print_target_summary(target, enriched, duration, report_path)
        self.telemetry.target_end(target, enriched, duration)
        return {
            "target": target,
            "findings": enriched,
            "duration": duration,
            "report": report_path,
            "timestamp": timestamp,
        }

    def _reportable_findings(self, findings: list[Finding],
                             candidates: list[Finding] | None = None) -> list[Finding]:
        min_rank = SEVERITY_ORDER.get(self.config.report_min_severity, SEVERITY_ORDER["Low"])
        reportable: list[Finding] = []
        decisions = load_decisions()
        for finding in findings:
            if is_discarded(finding, decisions):
                continue
            severity = normalize_severity(finding.severity)
            if SEVERITY_ORDER.get(severity, 99) > min_rank:
                continue
            category = str(finding.category or "").lower()
            source = str(finding.source or "").lower()
            title = str(finding.title or "").lower()
            if category == "pipeline" and not self.config.include_pipeline_findings:
                continue
            if severity == "Info" and not self.config.include_recon_info_findings:
                continue
            if category.startswith("recon") or category in {
                "external/ffuf",
                "external/whatweb",
                "external/subfinder",
                "external/wappy",
                "external/wafw00f",
            }:
                continue
            if source == "target_validation" or source.startswith(("whatweb", "subfinder", "ffuf", "wappy", "wafw00f")):
                continue
            if "classified as" in title or title.startswith("functional site map"):
                continue
            if finding_quality_exclusion(finding):
                if candidates is not None:
                    finding.severity = severity
                    candidates.append(finding)
                continue
            if str(finding.confidence or "").lower() == "low":
                continue
            if str(finding.false_positive_risk or "").lower() == "high":
                continue
            finding.severity = severity
            reportable.append(finding)
        return reportable

    def write_master_technical_detail(self, results: list[dict[str, Any]]) -> Path | None:
        if not self.config.technical_detail.enabled:
            return None
        Console.step(
            f"Actualizando un Detalle Tecnico historico para la auditoria {self.config.technical_detail.audit_id} "
            f"con {len(results)} objetivo(s) analizados"
        )
        try:
            output_path = self.technical_detail.export_results(results)
        except Exception as exc:
            Console.warn(f"Detalle tecnico maestro omitido: {clean_text(exc, 240)}")
            return None
        if output_path:
            Console.ok(f"Detalle tecnico maestro actualizado una vez para esta ejecucion: {output_path}")
        else:
            Console.warn("Detalle tecnico maestro omitido: no hay hallazgos elegibles o la plantilla no esta disponible")
        return output_path

    def _heartbeat(self, module: str, detail: str, tested: int, found: int,
                   target: str | None = None) -> None:
        Console.heartbeat(module, detail, tested, found)
        self.telemetry.heartbeat(module, detail, tested, found, target=target)

    async def _module_pulse(self, module: str, ctx: ScanContext) -> None:
        started = time.monotonic()
        initial_completed = ctx.http.requests_completed
        while True:
            await asyncio.sleep(self.MODULE_HEARTBEAT_SECONDS)
            now = time.monotonic()
            active = ctx.http.requests_active
            stats = {
                "completed": ctx.http.requests_completed - initial_completed,
                "active": active,
                "waiting": max(0, ctx.http.requests_waiting - active),
                "seconds_without_response": round(now - max(started, ctx.http.last_completed_at), 1),
            }
            status = "en pausa" if self.config.runtime_control.is_paused else "sigue probando"
            detail = (
                f"{status} | {stats['completed']} respuestas HTTP | "
                f"{active} activas | ultima hace {stats['seconds_without_response']:.0f}s"
            )
            if now - ScanStatus.last_output >= 12.0:
                # Only when the console has been quiet: proof the module is alive, not noise.
                Console.tool_heartbeat(module, now - started, detail)
            self.telemetry.module_activity(
                module, detail, stats,
                target=getattr(getattr(ctx, 'target', None), 'display', None),
            )

    MODULE_SOURCE_ALIASES = {"component_versions": {"version_intelligence"}}

    def _completed_sources(self, recon: dict[str, Any]) -> set[str]:
        """Modules/tools that fully ran in this scan (no module/probe timeout, no error)."""
        if self.config.runtime_control.finish_requested:
            return set()
        broken = {str(item.get("module", "")).lower() for key in ("timeout_skips", "module_errors")
                  for item in (recon.get(key) or []) if isinstance(item, dict)}
        sources: set[str] = set()
        for name in recon.get("completed_modules") or []:
            name = str(name).lower()
            if name and name not in broken:
                sources.add(name)
                sources.update(self.MODULE_SOURCE_ALIASES.get(name, set()))
        tools: dict[str, bool] = {}
        for item in recon.get("external_coverage") or []:
            if isinstance(item, dict) and item.get("tool"):
                tool = str(item["tool"]).lower()
                tools[tool] = tools.get(tool, True) and item.get("state") == "completed"
        sources.update(tool for tool, done in tools.items() if done)
        return sources

    @staticmethod
    def _module_grace_seconds(timeout: int) -> float:
        """Margen antes del timeout duro para que el modulo cierre y entregue resultados."""
        return float(min(120.0, max(1.0, timeout * 0.1))) if timeout > 2 else 0.0

    async def _run_module(self, module: Any, ctx: ScanContext, timeout: int) -> list[Finding]:
        where = f"{ctx.target.display} » "
        Console.phase(f"MODULE: {module.name}", target=ctx.target.display)
        throttle = self.config.apply_module_throttle(module.name, ctx.limits)
        timeout_label = f"{max(1, int(timeout or 1))}s"
        Console.step(
            f"{where}controles {module.name}: pruebas<={ctx.limits.max_tests_per_module} "
            f"timeout={timeout_label} ritmo={throttle['mode']} "
            f"jitter={throttle['jitter_min']}-{throttle['jitter_max']}s/"
            f"{throttle['batch_size']} peticion(es)"
        )
        self.telemetry.module_start(ctx.target, module.name, ctx.limits.max_tests_per_module, timeout)
        started = time.monotonic()
        pulse_task = asyncio.create_task(self._module_pulse(module.name, ctx))
        try:
            await self.config.runtime_control.wait_if_paused()
            if self.config.runtime_control.finish_requested:
                self.telemetry.module_end(module.name, [], "skipped", "Finalizacion controlada solicitada",
                                          target=ctx.target.display)
                return []
            hard_timeout = max(1, int(timeout or 1))
            # Plazo blando: el modulo deja de lanzar pruebas antes del timeout
            # duro y devuelve lo encontrado. Sin el, la cancelacion de wait_for
            # descartaba todos los hallazgos parciales del modulo.
            ctx.deadline = time.monotonic() + max(1.0, hard_timeout - self._module_grace_seconds(hard_timeout))
            try:
                findings = await asyncio.wait_for(module.run(ctx), timeout=hard_timeout)
                budget_hit = ctx.budget_exhausted()
            finally:
                ctx.deadline = 0.0
            if budget_hit and not self.config.runtime_control.finish_requested:
                skips = ctx.recon.setdefault("timeout_skips", [])
                if isinstance(skips, list):
                    skips.append({"module": module.name, "reason": "module_budget_reached",
                                  "timeout_seconds": hard_timeout,
                                  "partial_findings": len(findings or [])})
                Console.warn(
                    f"{where}{module.name}: tiempo del modulo agotado ({hard_timeout}s); "
                    f"cobertura parcial, se conservan {len(findings or [])} resultado(s)"
                )
            if not hasattr(ctx, 'injection_validator'):
                ctx.injection_validator = InjectionValidator()
            await ctx.injection_validator.validate_all(ctx, findings)
            self._emit_new_findings(findings)
            status = "skipped" if self.config.runtime_control.finish_requested else "finished"
            if status == "finished" and budget_hit:
                # Cobertura parcial: el modulo no cuenta como fuente completada,
                # asi sus hallazgos historicos no se dan por corregidos.
                status = "timeout"
            if status == "finished":
                completed = ctx.recon.setdefault("completed_modules", [])
                if isinstance(completed, list) and module.name not in completed:
                    completed.append(module.name)
            self.telemetry.module_end(
                module.name, findings, status,
                "Tiempo del modulo agotado: resultados parciales conservados" if status == "timeout" else "",
                target=ctx.target.display)
            # F-04: contar reportables (severidad > Info) aparte de informativos,
            # para que la linea por modulo cuadre con el resumen global.
            info_n = sum(1 for f in findings if normalize_severity(getattr(f, "severity", "Info")) == "Info")
            report_n = len(findings) - info_n
            detalle = f"{report_n} hallazgo(s)"
            if info_n:
                detalle += f" (+{info_n} informativo(s))"
            Console.ok(f"{where}{module.name}: {detalle} en {time.monotonic() - started:.1f}s")
            return findings
        except asyncio.TimeoutError:
            Console.warn(f"{where}{module.name}: timeout del modulo despues de {timeout}s")
            skips = ctx.recon.setdefault("timeout_skips", [])
            if isinstance(skips, list):
                skips.append(
                    {
                        "module": module.name,
                        "reason": "module_timeout",
                        "timeout_seconds": max(1, int(timeout or 1)),
                    }
                )
            if not self.config.include_pipeline_findings:
                self.telemetry.module_end(module.name, [], "timeout", f"Timeout despues de {timeout}s",
                                          target=ctx.target.display)
                return []
            timeout_findings = [
                Finding(
                    target=ctx.target.display,
                    category="Pipeline",
                    severity="Info",
                    title=f"Timeout del modulo: {module.name}",
                    url=ctx.target.url,
                    evidence=f"Timeout despues de {timeout}s",
                    source=module.name,
                    confidence="high",
                )
            ]
            self.telemetry.module_end(module.name, timeout_findings, "timeout", f"Timeout despues de {timeout}s",
                                      target=ctx.target.display)
            return timeout_findings
        except Exception as exc:
            Console.warn(f"{where}{module.name}: {exc}")
            ctx.recon.setdefault('module_errors', []).append({'module': module.name, 'reason': str(exc)})
            failed_findings = [
                Finding(
                    target=ctx.target.display,
                    category="Pipeline",
                    severity="Info",
                    title=f"Modulo fallido: {module.name}",
                    url=ctx.target.url,
                    evidence=str(exc),
                    source=module.name,
                    confidence="high",
                )
            ]
            self.telemetry.module_end(module.name, failed_findings, "failed", str(exc),
                                      target=ctx.target.display)
            return failed_findings
        finally:
            pulse_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await pulse_task

    def _emit_new_findings(self, findings: list[Finding]) -> None:
        display_findings = correlate_findings(self._reportable_findings(findings))
        display_findings = [
            finding
            for finding in display_findings
            if finding.fingerprint not in self._emitted_occurrences
        ]
        if not display_findings:
            return
        timestamp = now_text()
        self.scorer.apply(display_findings)
        self.evidence.attach_artifacts(display_findings, timestamp)
        for finding in display_findings:
            Console.finding(finding)
            self._emitted_occurrences.add(finding.fingerprint)
        self.telemetry.add_findings(display_findings)
        self.telemetry.write()

    def _recon_row(self, target: Target, recon: dict[str, Any], timestamp: str) -> dict[str, Any]:
        endpoints = [
            item.get("url", "")
            for item in recon.get("endpoints", [])
            if isinstance(item, dict) and item.get("url")
        ]
        raw_routes = recon.get("raw_routes", [])[:1000]
        ports_services = recon.get("ports_services") or recon.get("open_ports", [])
        services = recon.get("services", [])
        headers = recon.get("headers_exposed") or recon.get("security_headers", "")
        if recon.get("nmap_scripts"):
            services = list(services) + [f"Nmap Scripts: {clean_text(recon.get('nmap_scripts'), 1500)}"]
        if recon.get("waf_cdn"):
            services = list(services) + [f"WAF/CDN: {clean_text(recon.get('waf_cdn'), 500)}"]
        if recon.get("wafw00f_evidence"):
            services = list(services) + [f"wafw00f: {clean_text(recon.get('wafw00f_evidence'), 700)}"]
        if recon.get("waf_resilience_summary"):
            services = list(services) + [f"Perfil WAF: {clean_text(recon.get('waf_resilience_summary'), 700)}"]
        if recon.get("adaptive_stops"):
            services = list(services) + [f"Cortes adaptativos: {clean_text(recon.get('adaptive_stops'), 1200)}"]
        if recon.get("http_methods"):
            services = list(services) + [f"HTTP Methods: {', '.join(recon.get('http_methods', []))}"]
        if recon.get("tls_supported_protocols"):
            services = list(services) + [f"TLS Protocols: {', '.join(recon.get('tls_supported_protocols', []))}"]
        if recon.get("zap_alerts"):
            services = list(services) + [f"ZAP Alerts: {clean_text(recon.get('zap_alerts'), 1800)}"]
        for item in recon.get('httpx_metadata', []):
            if isinstance(item, dict):
                services = list(services) + [
                    f"httpx: HTTP {item.get('status_code', '-')} | "
                    f"servidor={clean_text(item.get('webserver', ''), 100)} | "
                    f"titulo={clean_text(item.get('title', ''), 100)}"
                ]
        return {
            "Target": target.display,
            "IP": target.ip,
            "Tipo": recon.get("host_type"),
            "URL Base": recon.get("url") or target.url,
            "Puertos Expuestos": ports_services,
            "Servicios": services,
            "Tecnologias": recon.get("technologies", []),
            "Enrutamiento/Endpoints descubiertos": list(
                dict.fromkeys(endpoints + raw_routes + recon.get("discovered_paths", []))
            ),
            "Formularios de Login": list(dict.fromkeys(recon.get("login_forms", []) + recon.get("forms", []))),
            "Librerias JS": recon.get("js_libraries", []),
            "Estado de Cookies": recon.get("cookies_status", ""),
            "Headers Expuestos": headers,
            "WAF/CDN": recon.get("waf_cdn", []),
            "WAF wafw00f": recon.get("wafw00f_evidence", ""),
            "Perfil WAF": recon.get("waf_resilience_summary", ""),
            "Pruebas WAF": [
                (
                    f"{item.get('categoria', '')}:{item.get('tecnica', '')} "
                    f"estado={item.get('status', '')} veredicto={item.get('veredicto', '')}"
                )
                for item in recon.get("waf_probe_results", [])
                if isinstance(item, dict)
            ][:120],
            "Cortes Adaptativos": [
                (
                    f"{item.get('module', '')}: "
                    f"{item.get('stop_reason') or (str(item.get('stopped_inputs', 0)) + ' entrada(s) sin variacion')}"
                )
                for item in recon.get("adaptive_stops", [])
                if isinstance(item, dict)
            ],
            "Archivos Expuestos": recon.get("exposed_files", []),
            "Subdominios": recon.get("subdomains", []),
            "WebSockets": recon.get("websockets", []),
            "API Specs": recon.get("api_specs", []),
            "GraphQL": recon.get("graphql_endpoints", []),
            "Browser Routes": recon.get("browser_routes", []) or recon.get("browser_login_routes", []),
            "Browser Storage": recon.get("browser_storage_keys", ""),
            "Browser Screenshots": recon.get("browser_screenshots", []),
            "Sitemap Sin Autenticacion": recon.get("unauthenticated_routes", []),
            "Directory Listings": recon.get("directory_listings", []),
            "SAML Metadata": recon.get("saml_metadata", {}),
            "Residuos Staticos": recon.get("static_residue_files", []),
            "Pruebas Diferidas Por Politica": recon.get("policy_deferred_tests", []),
            "Ultima Ejecucion": timestamp,
            "WhatWeb Tecnologias": [
                self.external._whatweb_label(item)
                for item in recon.get("whatweb_technologies", [])
                if isinstance(item, dict)
            ],
            "WhatWeb Frameworks": recon.get("whatweb_frameworks", []),
            "WhatWeb Servidores": recon.get("whatweb_servers", []),
            "WhatWeb Categorias": recon.get("whatweb_categories", []),
            "WhatWeb Estado": recon.get("whatweb_status", ""),
            "WhatWeb Evidencia": recon.get("whatweb_evidence", ""),
        }

    def print_target_summary(self, target: Target, findings: list[Finding], duration: float, report_path: Path) -> None:
        counts = Counter(finding.severity for finding in findings)
        print(f"\n{Fore.WHITE}Resumen del objetivo: {target.display}")
        for severity in ("Critical", "High", "Medium", "Low", "Info"):
            print(f"  {severity_label_es(severity):<10}: {counts.get(severity, 0)}")
        print(f"  Total     : {len(findings)}")
        print(f"  Duracion  : {duration:.1f}s")
        print(f"  Reporte   : {report_path}{Style.RESET_ALL}")

    def print_dashboard(self) -> None:
        min_rank = SEVERITY_ORDER.get(self.config.report_min_severity, SEVERITY_ORDER["Low"])
        records = [
            record
            for record in self.state.active_records()
            if SEVERITY_ORDER.get(normalize_severity(record.get("severity", "Info")), 99) <= min_rank
        ]
        print(f"\n{Fore.MAGENTA}{HEADER_SEPARATOR}")
        print(f"{Fore.MAGENTA}  DASHBOARD GENERAL - VULNERABILIDADES VIGENTES")
        print(f"{Fore.MAGENTA}{HEADER_SEPARATOR}{Style.RESET_ALL}")
        if not records:
            Console.ok("No hay vulnerabilidades activas en el estado local.")
            return
        counts = Counter(normalize_severity(record.get("severity", "Info")) for record in records)
        for severity in ("Critical", "High", "Medium", "Low", "Info"):
            print(f"  {severity_label_es(severity):<10}: {counts.get(severity, 0)}")
        header = (
            f"{'SEV':<9} {'CVSS':<5} {'OBJETIVO':<24} {'HALLAZGO':<42} "
            f"{'PRIMERA VEZ':<19} {'ULTIMA VEZ':<19} {'VECES':<6} {'EVID':<8}"
        )
        print("\n" + header)
        print("-" * len(header))
        for record in records[:90]:
            print(
                f"{severity_label_es(record.get('severity', 'Info')).upper():<9} "
                f"{clean_text(record.get('cvss', ''), 5):<5} "
                f"{clean_text(record.get('target', ''), 24):<24} "
                f"{clean_text(translate_visible_text(record.get('title', '')), 42):<42} "
                f"{clean_text(record.get('first_seen', ''), 19):<19} "
                f"{clean_text(record.get('last_seen', ''), 19):<19} "
                f"{str(record.get('occurrences', 1)):<6} "
                f"{'si' if record.get('evidence_artifact') else 'no':<8}"
            )

    async def generate_html_dashboard(self) -> None:
        dashboard = ENGINE_DIR / "Dashboard.py"
        if not dashboard.exists():
            Console.warn("Dashboard.py no encontrado; dashboard HTML omitido")
            return
        Console.step("Generando dashboard HTML con Dashboard.py")
        process = await asyncio.create_subprocess_exec(
            sys.executable,
            str(dashboard),
            cwd=str(BASE_DIR),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        started = time.monotonic()
        communicate_task = asyncio.create_task(process.communicate())
        next_heartbeat = started + 10.0
        try:
            while True:
                done, _pending = await asyncio.wait({communicate_task}, timeout=1.0)
                if communicate_task in done:
                    stdout, stderr = communicate_task.result()
                    break
                if time.monotonic() >= next_heartbeat:
                    elapsed = time.monotonic() - started
                    Console.heartbeat("dashboard", "Dashboard.py generando salida sin limite de tiempo", int(elapsed), 0)
                    self.telemetry.heartbeat("dashboard", "Dashboard.py generando salida sin limite de tiempo", int(elapsed), 0)
                    next_heartbeat = time.monotonic() + 10.0
        except asyncio.CancelledError:
            await self.external._terminate_process(process)
            raise
        except KeyboardInterrupt:
            await self.external._terminate_process(process)
            raise
        if process.returncode == 0:
            Console.ok("Dashboard.py ejecutado correctamente")
            return
        details = (stderr or stdout or b"").decode(errors="replace")
        Console.warn(f"Dashboard.py finalizo con codigo {process.returncode}: {clean_text(details, 300)}")


def now_text() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def build_argparser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="Scan Titan",
        description="Escaner asincrono zero-touch de vulnerabilidades.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
        add_help=False,
    )
    parser._optionals.title = "opciones"
    parser.add_argument("-h", "--help", action="help", help="mostrar esta ayuda y salir")
    parser.add_argument("--version", action="version", version=SCAN_VERSION, help="mostrar la version y salir")
    parser.add_argument("-t", "--target", help="Objetivo unico opcional")
    parser.add_argument(
        "--audit-id",
        help="ID maestro opcional; zero-touch asigna y reutiliza un ID ST0 automaticamente",
    )
    parser.add_argument("--timeout", type=float, help="Timeout HTTP")
    parser.add_argument("--concurrency", type=int, help="Concurrencia HTTP global")
    parser.add_argument("--target-concurrency", type=int, help="Objetivos concurrentes")
    parser.add_argument("--max-tests", type=int, help="Maximo de pruebas por modulo")
    parser.add_argument("--max-wordlist-entries", type=int, help="Maximo de entradas cargadas por wordlist")
    parser.add_argument("--verbose-startup", action="store_true", help="Mostrar detalles de configuracion y conteos reales al iniciar")
    parser.add_argument("--delay", type=float, help="Delay base entre peticiones HTTP")
    parser.add_argument("--module-timeout", type=int, help="Timeout estricto por modulo en segundos")
    parser.add_argument("--nmap-timeout", type=int, help="Timeout estricto de Nmap en segundos")
    parser.add_argument("--nuclei-timeout", type=int,
                        help="Limite total opcional de Nuclei en segundos (0=sin limite; vigilante de progreso activo)")
    parser.add_argument("--verify-tls", action="store_true", help="Verificar certificados TLS")
    parser.add_argument("--skip-external", action="store_true", help="Omitir todos los motores externos")
    parser.add_argument("--allow-cloud-ssrf", action="store_true", help="Habilitar pruebas SSRF contra metadata cloud")
    parser.add_argument("--resume", action="store_true",
                        help="Reanudar (F-09): omite objetivos ya completados en el checkpoint y "
                             "conserva sus resultados para el reporte final")
    parser.add_argument("--scope", action="append", metavar="PATRON",
                        help="Guardia de alcance interno (F-07): host, .dominio, CIDR o rango a-b. "
                             "Repetible. Prefijo ! para excluir. Vacio = sin restriccion")
    parser.add_argument("--lab-profile", choices=["off", "juice-shop", "auto"],
                        help="Perfil de laboratorio (F-03): off=motor generico (por defecto), "
                             "juice-shop=huellas y pruebas de OWASP Juice Shop, auto=si se detecta")
    parser.add_argument(
        "--profile",
        choices=["safe", "balanced", "precision", "daily", "deep", "zero-touch"],
        help="Perfil de politica",
    )
    parser.add_argument(
        "-Full",
        "-full",
        "--full",
        dest="full",
        action="store_true",
        help=(
            "Habilita modo de maxima cobertura: perfil profundo, motores externos, browser audit, "
            "evidencias PNG, wordlists completas y timeouts estrictos ampliados"
        ),
    )
    parser.add_argument("--enable-browser", action="store_true", help="Forzar auditoria de navegador con Playwright")
    parser.add_argument("--disable-browser", action="store_true", help="Deshabilitar auditoria de navegador")
    parser.add_argument("--enable-zap", action="store_true", help="Forzar integracion OWASP ZAP")
    parser.add_argument("--disable-zap", action="store_true", help="Deshabilitar integracion OWASP ZAP")
    parser.add_argument("--zap-mode", choices=["passive", "baseline", "active"], help="Modo de escaneo OWASP ZAP")
    parser.add_argument("--evidence-cards", action="store_true", help="Habilitar tarjetas PNG de evidencia")
    parser.add_argument("--no-evidence-cards", action="store_true", help="Deshabilitar tarjetas PNG de evidencia")
    parser.add_argument("--console-screenshots", action="store_true", help="Habilitar captura best-effort de pantalla en Windows")
    parser.add_argument("--monitor", action="store_true", help="Abrir monitor live de solo lectura desde el lanzador raiz")
    parser.add_argument("--dashboard", action="store_true", help="Generar dashboard HTML desde reportes existentes")
    parser.add_argument("--health-check", action="store_true", help="Validar estructura, imports y herramientas externas")
    parser.add_argument("--tool-inventory", action="store_true",
                        help="P1: listar el estado de cada herramienta integrada "
                             "(executed/failed/skipped-missing-binary/disabled) y escribir el inventario, sin escanear")
    parser.add_argument("--retest", metavar="IDS", help="Reprobar hallazgos registrados: IDs STV separados por coma, all o target=<texto> (lanzador raiz)")
    return parser


async def async_main(argv: list[str] | None = None) -> int:
    install_asyncio_noise_filter()
    args = build_argparser().parse_args(argv)
    Console.banner()
    config = RuntimeConfig(args)
    scanner = ScanTitan(config)
    if getattr(args, "tool_inventory", False):
        # P1: diagnostico barato, sin red ni escaneo: estado actual de cada herramienta.
        inventory = scanner.external.build_tool_inventory()
        scanner.external.write_tool_inventory(inventory)
        for item in inventory:
            if item["kind"] == "resource":
                continue
            Console.step(
                f"{item['tool']:<11} {item['status']:<24} "
                f"habilitada={'si' if item['enabled'] else 'no':<3} "
                f"fuente={item['source'] or '-'}"
            )
        missing = [i["tool"] for i in inventory
                   if i["kind"] != "resource" and i["status"] == scanner.external.STATUS_MISSING]
        disabled = [i["tool"] for i in inventory
                    if i["kind"] != "resource" and i["status"] == scanner.external.STATUS_DISABLED]
        Console.ok(f"Inventario escrito en {REPORTS_DIR / 'Tool_Inventory.html'}")
        if missing:
            Console.warn(f"Ausentes (binario no encontrado): {', '.join(missing)}")
        if disabled:
            Console.warn(f"Deshabilitadas por politica/omitidas: {', '.join(disabled)}")
        return 0
    return await scanner.run()


def main(argv: list[str] | None = None) -> int:
    # Help/version/argument errors must not initialize an event loop or campaign.
    build_argparser().parse_args(argv)
    try:
        return asyncio.run(async_main(argv))
    except KeyboardInterrupt:
        Console.warn("Interrumpido por el usuario")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
