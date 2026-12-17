"""F-09: checkpoint reanudable por objetivo."""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault("SCAN_TITAN_BASE_DIR", str(ROOT))
sys.path.insert(0, str(ROOT / "src" / "scan_titan"))

from Main import ScanTitan  # noqa: E402
from modules.common import Finding, Target  # noqa: E402


def _tgt(display: str) -> Target:
    return Target(raw=display, url=f"https://{display}/", host=display,
                  ip="192.0.2.1", scheme="https", port=443)


def _result(display: str) -> dict:
    # Forma real de scan_target: Target + Finding (dataclasses) + Path.
    return {
        "target": _tgt(display),
        "findings": [Finding(target=display, category="CORS", severity="Low",
                             title="CORS comodin", url=f"https://{display}/x")],
        "duration": 1.5,
        "report": Path("audit_reports") / f"{display}.html",
        "timestamp": "2026-12-16 00:00:00",
    }


class CheckpointTests(unittest.TestCase):
    def setUp(self) -> None:
        # Instancia sin __init__: solo se ejercitan los helpers de checkpoint.
        self.titan = ScanTitan.__new__(ScanTitan)
        self._tmp = tempfile.TemporaryDirectory()
        self.titan._checkpoint_override = Path(self._tmp.name) / "cp.json"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_append_and_load_roundtrip(self) -> None:
        targets = [_tgt("a.example"), _tgt("b.example")]
        self.titan._reset_checkpoint(targets)
        self.assertEqual(self.titan._load_checkpoint(targets), {})
        self.titan._append_checkpoint(targets[0], _result("a.example"))
        loaded = self.titan._load_checkpoint(targets)
        self.assertIn("a.example", loaded)
        self.assertNotIn("b.example", loaded)

    def test_result_objects_survive_roundtrip(self) -> None:
        # El bug F-09: Target/Path no serializaban y el checkpoint quedaba vacio.
        targets = [_tgt("a.example")]
        self.titan._reset_checkpoint(targets)
        self.titan._append_checkpoint(targets[0], _result("a.example"))
        loaded = self.titan._load_checkpoint(targets)["a.example"]
        self.assertIsInstance(loaded["target"], Target)
        self.assertEqual(loaded["target"].display, "a.example")
        self.assertEqual(len(loaded["findings"]), 1)
        self.assertIsInstance(loaded["findings"][0], Finding)
        self.assertEqual(loaded["findings"][0].title, "CORS comodin")
        self.assertIsInstance(loaded["report"], Path)

    def test_signature_mismatch_is_ignored(self) -> None:
        self.titan._reset_checkpoint([_tgt("a.example")])
        self.titan._append_checkpoint(_tgt("a.example"), _result("a.example"))
        # Otro conjunto de objetivos -> el checkpoint no se reutiliza.
        self.assertEqual(self.titan._load_checkpoint([_tgt("c.example")]), {})

    def test_missing_file_returns_empty(self) -> None:
        self.assertEqual(self.titan._load_checkpoint([_tgt("a.example")]), {})

    def test_append_ignores_empty_result(self) -> None:
        targets = [_tgt("a.example")]
        self.titan._reset_checkpoint(targets)
        self.titan._append_checkpoint(targets[0], None)
        self.assertEqual(self.titan._load_checkpoint(targets), {})


if __name__ == "__main__":
    unittest.main()
