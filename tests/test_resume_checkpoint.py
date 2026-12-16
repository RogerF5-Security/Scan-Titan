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


def _tgt(display: str) -> SimpleNamespace:
    return SimpleNamespace(display=display, host=display, ip="192.0.2.1")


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
        self.titan._append_checkpoint(targets[0], {"target": "a.example", "findings": []})
        loaded = self.titan._load_checkpoint(targets)
        self.assertIn("a.example", loaded)
        self.assertNotIn("b.example", loaded)

    def test_signature_mismatch_is_ignored(self) -> None:
        self.titan._reset_checkpoint([_tgt("a.example")])
        self.titan._append_checkpoint(_tgt("a.example"), {"target": "a.example"})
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
