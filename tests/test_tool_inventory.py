"""P1: inventario de herramientas con estado explícito (executed/missing/failed/disabled)."""
from __future__ import annotations

import json
import os
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault("SCAN_TITAN_BASE_DIR", str(ROOT))
sys.path.insert(0, str(ROOT / "src" / "scan_titan"))

import Main  # noqa: E402
from Main import ExternalTools  # noqa: E402


def _ext(present: set[str], *, skip_external: bool = False, enabled_over: dict | None = None):
    enabled = {
        "enable_nmap": True, "enable_nuclei": True, "enable_ffuf": True,
        "enable_whatweb": True, "enable_subfinder": True, "enable_wafw00f": True,
        "enable_katana": True, "enable_httpx": True, "enable_zap": True,
        "enable_browser": True,
    }
    enabled.update(enabled_over or {})
    e = ExternalTools.__new__(ExternalTools)
    e.config = SimpleNamespace(policy=SimpleNamespace(**enabled), skip_external=skip_external)
    # Sustituye la resolución real de binarios por un conjunto controlado.
    e._resolve_binary = lambda tool, default: (f"C:/fake/{tool}.exe" if tool in present else None)
    # playwright/impacket son dependencias python: fuerza su presencia por el set.
    e._tool_binary_source = lambda spec: (
        (f"C:/fake/{spec['tool']}.exe" if spec["tool"] in present else "")
        if spec["kind"] == "subprocess"
        else (spec["module"] if spec["tool"] in present else "")
    )
    return e


class BuildInventoryTests(unittest.TestCase):
    def test_present_tool_is_available_not_run(self) -> None:
        inv = {i["tool"]: i for i in _ext({"nmap"}).build_tool_inventory()}
        self.assertEqual(inv["nmap"]["status"], ExternalTools.STATUS_AVAILABLE)
        self.assertTrue(inv["nmap"]["available"])

    def test_absent_binary_is_skipped_missing_binary(self) -> None:
        inv = {i["tool"]: i for i in _ext(set()).build_tool_inventory()}
        self.assertEqual(inv["whatweb"]["status"], ExternalTools.STATUS_MISSING)
        self.assertEqual(inv["zap"]["status"], ExternalTools.STATUS_MISSING)

    def test_disabled_flag_is_disabled_by_policy(self) -> None:
        inv = {i["tool"]: i for i in _ext({"zap"}, enabled_over={"enable_zap": False}).build_tool_inventory()}
        self.assertEqual(inv["zap"]["status"], ExternalTools.STATUS_DISABLED)

    def test_skip_external_disables_subprocess_tools(self) -> None:
        inv = {i["tool"]: i for i in _ext({"nmap"}, skip_external=True).build_tool_inventory()}
        self.assertEqual(inv["nmap"]["status"], ExternalTools.STATUS_DISABLED)

    def test_every_integrated_tool_present_in_inventory(self) -> None:
        names = {i["tool"] for i in _ext(set()).build_tool_inventory()}
        for expected in ("nmap", "nuclei", "ffuf", "whatweb", "subfinder",
                         "wafw00f", "katana", "httpx", "zap", "playwright", "impacket"):
            self.assertIn(expected, names)


class ReconcileInventoryTests(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_reports = Main.REPORTS_DIR
        self.tmp = Path(self._mkdtemp())
        Main.REPORTS_DIR = self.tmp

    def tearDown(self) -> None:
        Main.REPORTS_DIR = self._orig_reports

    def _mkdtemp(self) -> str:
        import tempfile
        return tempfile.mkdtemp(prefix="titan_inv_")

    def _write_events(self, events: list[dict]) -> None:
        p = self.tmp / "external_tools_observability.jsonl"
        p.write_text("\n".join(json.dumps(e) for e in events), encoding="utf-8")

    def test_successful_run_marks_executed(self) -> None:
        self._write_events([{"tool": "nmap", "returncode": 0, "timed_out": False, "parsed_findings": 3}])
        ext = _ext({"nmap"})
        inv = {i["tool"]: i for i in ext._reconcile_inventory_with_observability(ext.build_tool_inventory())}
        self.assertEqual(inv["nmap"]["status"], ExternalTools.STATUS_EXECUTED)
        self.assertEqual(inv["nmap"]["useful_runs"], 1)

    def test_failed_run_marks_failed_with_error(self) -> None:
        self._write_events([{"tool": "ffuf", "returncode": 1, "timed_out": True,
                             "parsed_findings": 0, "empty_reason": "timeout"}])
        ext = _ext({"ffuf"})
        inv = {i["tool"]: i for i in ext._reconcile_inventory_with_observability(ext.build_tool_inventory())}
        self.assertEqual(inv["ffuf"]["status"], ExternalTools.STATUS_FAILED)
        self.assertEqual(inv["ffuf"]["failed_runs"], 1)

    def test_missing_tool_stays_missing_despite_no_events(self) -> None:
        self._write_events([])
        ext = _ext(set())
        inv = {i["tool"]: i for i in ext._reconcile_inventory_with_observability(ext.build_tool_inventory())}
        self.assertEqual(inv["whatweb"]["status"], ExternalTools.STATUS_MISSING)

    def test_mixed_runs_prefer_executed_when_any_ok(self) -> None:
        self._write_events([
            {"tool": "nuclei", "returncode": 1, "timed_out": False, "parsed_findings": 0},
            {"tool": "nuclei", "returncode": 0, "timed_out": False, "parsed_findings": 0},
        ])
        ext = _ext({"nuclei"})
        inv = {i["tool"]: i for i in ext._reconcile_inventory_with_observability(ext.build_tool_inventory())}
        self.assertEqual(inv["nuclei"]["status"], ExternalTools.STATUS_EXECUTED)


if __name__ == "__main__":
    unittest.main()
