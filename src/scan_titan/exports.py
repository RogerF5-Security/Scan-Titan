"""Machine-readable exports of the current findings: SARIF 2.1.0, DefectDojo and Excel.

They are generated from ``scan_titan_state.json`` with the same rules as the
Daily: only ACTIVE findings with proof count as vulnerabilities; findings in
"Por validar" (quality candidates) are exported to Excel in their own sheet and
never to SARIF/DefectDojo, so an import does not create unproven tickets.
Analyst discards are excluded everywhere.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from excel_safety import write_openpyxl_data
from finding_triage import is_discarded
from quality_rules import finding_quality_exclusion

try:
    from modules.common import canonical_vulnerability_family, normalize_severity
except Exception:  # pragma: no cover - standalone fallback
    canonical_vulnerability_family = None  # type: ignore[assignment]

    def normalize_severity(value: Any) -> str:  # type: ignore[no-redef]
        return str(value or "Info").title()

SEVERITIES = ["Critical", "High", "Medium", "Low", "Info"]
SARIF_LEVEL = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note", "Info": "note"}
SECURITY_SEVERITY = {"Critical": "9.5", "High": "8.0", "Medium": "5.5", "Low": "3.0", "Info": "0.0"}
FILES = {"sarif": "Scan_Titan_Findings.sarif", "defectdojo": "Scan_Titan_Findings_DefectDojo.json",
         "excel": "Scan_Titan_Findings.xlsx"}


def _text(value: Any) -> str:
    if isinstance(value, (list, tuple)):
        return ", ".join(str(item) for item in value if str(item).strip())
    return "" if value is None else str(value)


def _cvss(record: dict[str, Any]) -> float | None:
    match = re.match(r"\s*(\d+(?:\.\d+)?)", _text(record.get("cvss")))
    value = float(match.group(1)) if match else 0.0
    return value if 0 < value <= 10 else None


def _cwe(record: dict[str, Any]) -> int | None:
    match = re.search(r"CWE-(\d+)", _text(record.get("cwe")), re.I)
    return int(match.group(1)) if match else None


def _rule(record: dict[str, Any]) -> str:
    rule = _text(record.get("rule_id"))
    if not rule and canonical_vulnerability_family:
        rule = canonical_vulnerability_family({**record, "url": record.get("last_url", "")})
    return rule or _text(record.get("title"))[:80]


def split_records(state: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """(vulnerabilities with proof, pending validation), both ACTIVE and not discarded."""
    proven, pending = [], []
    for record in (state.get("findings") or {}).values():
        if not isinstance(record, dict) or record.get("state") != "ACTIVE" or is_discarded(record):
            continue
        if normalize_severity(record.get("severity") or "Info") == "Info":
            continue
        (pending if finding_quality_exclusion(record) else proven).append(record)
    order = {name: index for index, name in enumerate(SEVERITIES)}
    key = lambda r: (order.get(normalize_severity(r.get("severity") or "Info"), 9), _text(r.get("target")), _text(r.get("title")))
    return sorted(proven, key=key), sorted(pending, key=key)


def sarif(records: list[dict[str, Any]], version: str) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for record in records:
        severity = normalize_severity(record.get("severity") or "Info")
        rule_id = _rule(record)
        cvss = _cvss(record)
        rule = rules.setdefault(rule_id, {
            "id": rule_id, "name": re.sub(r"[^A-Za-z0-9]+", "", rule_id.title())[:60] or "Finding",
            "shortDescription": {"text": _text(record.get("title"))[:200]},
            "help": {"text": _text(record.get("remediation") or record.get("recommendation") or "Ver evidencia.")[:1000]},
            "properties": {"tags": ["security", *([_text(record.get("cwe"))] if record.get("cwe") else [])],
                           "security-severity": f"{cvss:.1f}" if cvss else SECURITY_SEVERITY[severity]},
        })
        if cvss and float(rule["properties"]["security-severity"]) < cvss:
            rule["properties"]["security-severity"] = f"{cvss:.1f}"
        url = _text(record.get("last_url") or record.get("target"))
        results.append({
            "ruleId": rule_id, "level": SARIF_LEVEL[severity],
            "message": {"text": f"{_text(record.get('title'))}. Evidencia: {_text(record.get('last_evidence'))[:600]}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": url}}}],
            "partialFingerprints": {"scanTitanId": _text(record.get("canonical_id"))},
            "properties": {"severity": severity, "target": _text(record.get("target")), "cwe": _text(record.get("cwe")),
                           "owasp": _text(record.get("owasp")), "confidence": _text(record.get("confidence")),
                           "firstSeen": _text(record.get("first_seen")), "lastSeen": _text(record.get("last_seen")),
                           "manualCommand": _text(record.get("manual_command")),
                           "sources": _text(record.get("correlated_sources") or record.get("source"))},
        })
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "Scan Titan", "version": version,
                                          "informationUri": "https://github.com/RogerF5-Security/Scan-Titan",
                                          "rules": list(rules.values())}},
                      "results": results}]}


def _endpoint(url: str) -> dict[str, Any]:
    parts = urlsplit(url if "://" in url else f"https://{url}")
    endpoint: dict[str, Any] = {"protocol": parts.scheme or "https", "host": parts.hostname or url}
    if parts.port:
        endpoint["port"] = parts.port
    if parts.path and parts.path != "/":
        endpoint["path"] = parts.path.lstrip("/")
    return endpoint


def defectdojo(records: list[dict[str, Any]]) -> dict[str, Any]:
    """DefectDojo 'Generic Findings Import' JSON."""
    findings = []
    for record in records:
        severity = normalize_severity(record.get("severity") or "Info")
        evidence = _text(record.get("last_evidence"))
        item = {
            "title": _text(record.get("title"))[:500],
            "severity": severity if severity in SEVERITIES else "Info",
            "description": "\n\n".join(part for part in (
                f"Objetivo: {_text(record.get('target'))}", f"URL: {_text(record.get('last_url'))}",
                f"Evidencia: {evidence}", f"Confianza: {_text(record.get('confidence'))}",
                f"OWASP: {_text(record.get('owasp'))}") if part.split(': ', 1)[1]),
            "mitigation": _text(record.get("remediation") or record.get("recommendation")),
            "impact": _text(record.get("impact")),
            "steps_to_reproduce": _text(record.get("manual_command")),
            "unique_id_from_tool": _text(record.get("canonical_id")),
            "vuln_id_from_tool": _rule(record),
            "date": _text(record.get("first_seen"))[:10] or datetime.now().strftime("%Y-%m-%d"),
            "active": True, "verified": False, "static_finding": False, "dynamic_finding": True,
            "endpoints": [_endpoint(_text(record.get("last_url") or record.get("target")))],
        }
        if _cwe(record):
            item["cwe"] = _cwe(record)
        if _cvss(record):
            item["cvssv3_score"] = _cvss(record)
        match = re.match(r"Componente con avisos de seguridad publicados: (\S+) (\S+)", _text(record.get("title")))
        if match:
            item["component_name"], item["component_version"] = match.groups()
        findings.append(item)
    return {"findings": findings}


COLUMNS = [("Severidad", 11), ("Objetivo", 30), ("Hallazgo", 55), ("URL", 50), ("Categoría", 18), ("CWE", 11),
           ("OWASP 2025", 26), ("CVSS", 8), ("Confianza", 11), ("Primera vez", 19), ("Última vez", 19),
           ("Ocurrencias", 11), ("Evidencia", 70), ("Comando de verificación", 70), ("Remediación", 50), ("ID", 18)]
FILL = {"Critical": "7F1D1D", "High": "C2410C", "Medium": "B45309", "Low": "1D4ED8", "Info": "4B5563"}


def _row(record: dict[str, Any]) -> list[Any]:
    occurrences = record.get("occurrences")
    return [normalize_severity(record.get("severity") or "Info"), _text(record.get("target")), _text(record.get("title")),
            _text(record.get("last_url")), _text(record.get("category")), _text(record.get("cwe")), _text(record.get("owasp")),
            _cvss(record) or "", _text(record.get("confidence")), _text(record.get("first_seen")), _text(record.get("last_seen")),
            int(occurrences) if str(occurrences or "").isdigit() else 1, _text(record.get("last_evidence"))[:2000],
            _text(record.get("manual_command"))[:2000], _text(record.get("remediation"))[:1000], _text(record.get("canonical_id"))]


def excel(path: Path, proven: list[dict[str, Any]], pending: list[dict[str, Any]], version: str) -> None:
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    book = Workbook()
    summary = book.active
    summary.title = "Resumen"
    header_font, white = Font(bold=True, color="FFFFFF"), Font(color="FFFFFF", bold=True)
    dark = PatternFill("solid", fgColor="1F2937")
    write_openpyxl_data(summary["A1"], f"Scan Titan {version} — hallazgos vigentes")
    summary["A1"].font = Font(bold=True, size=14)
    write_openpyxl_data(summary["A2"], f"Generado {datetime.now().strftime('%Y-%m-%d %H:%M')}. "
                                       "Por validar: señales sin prueba reproducible, no cuentan como vulnerabilidades.")
    targets = sorted({_text(r.get("target")) for r in proven + pending})
    head = ["Objetivo", *SEVERITIES[:4], "Total", "Por validar"]
    for column, title in enumerate(head, start=1):
        cell = summary.cell(row=4, column=column)
        write_openpyxl_data(cell, title)
        cell.font, cell.fill = header_font, dark
    for index, target in enumerate(targets, start=5):
        counts = Counter(normalize_severity(r.get("severity") or "Info") for r in proven if _text(r.get("target")) == target)
        values = [target, *[counts.get(s, 0) for s in SEVERITIES[:4]], sum(counts.values()),
                  sum(1 for r in pending if _text(r.get("target")) == target)]
        for column, value in enumerate(values, start=1):
            write_openpyxl_data(summary.cell(row=index, column=column), value)
    summary.column_dimensions["A"].width = 40
    for column in range(2, len(head) + 1):
        summary.column_dimensions[get_column_letter(column)].width = 12

    for title, records in (("Hallazgos", proven), ("Por validar", pending)):
        sheet = book.create_sheet(title)
        for column, (name, width) in enumerate(COLUMNS, start=1):
            cell = sheet.cell(row=1, column=column)
            write_openpyxl_data(cell, name)
            cell.font, cell.fill = header_font, dark
            sheet.column_dimensions[get_column_letter(column)].width = width
        for row_index, record in enumerate(records, start=2):
            for column, value in enumerate(_row(record), start=1):
                cell = sheet.cell(row=row_index, column=column)
                write_openpyxl_data(cell, value)
                cell.alignment = Alignment(vertical="top", wrap_text=column in {3, 13, 14, 15})
            severity_cell = sheet.cell(row=row_index, column=1)
            severity_cell.fill = PatternFill("solid", fgColor=FILL.get(severity_cell.value, "4B5563"))
            severity_cell.font = white
        sheet.freeze_panes = "A2"
        sheet.auto_filter.ref = f"A1:{get_column_letter(len(COLUMNS))}{max(1, len(records) + 1)}"
    temporary = path.with_name(path.stem + ".tmp.xlsx")
    book.save(temporary)
    temporary.replace(path)


def write_all(state_path: Path, reports_dir: Path, version: str = "") -> dict[str, Any]:
    if not state_path.is_file():
        return {}
    state = json.loads(state_path.read_text(encoding="utf-8", errors="ignore"))
    proven, pending = split_records(state)
    reports_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, Any] = {"vulnerabilities": len(proven), "pending": len(pending)}
    for kind, payload in (("sarif", sarif(proven, version)), ("defectdojo", defectdojo(proven))):
        target = reports_dir / FILES[kind]
        temporary = target.with_suffix(target.suffix + ".tmp")
        temporary.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        temporary.replace(target)
        written[kind] = str(target)
    try:
        excel(reports_dir / FILES["excel"], proven, pending, version)
        written["excel"] = str(reports_dir / FILES["excel"])
    except PermissionError:
        written["excel_error"] = "Archivo Excel abierto en otra aplicacion; se conserva la version anterior."
    return written
