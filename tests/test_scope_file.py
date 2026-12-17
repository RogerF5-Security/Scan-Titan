"""P3: carga de scope.txt en el guardia de alcance interno y su normalización."""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault("SCAN_TITAN_BASE_DIR", str(ROOT))
sys.path.insert(0, str(ROOT / "src" / "scan_titan"))

import Main  # noqa: E402
from scope_guard import ScopeGuard  # noqa: E402


class LoadScopeFileTests(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_base = Main.BASE_DIR
        self.tmp = Path(tempfile.mkdtemp(prefix="titan_scope_"))
        Main.BASE_DIR = self.tmp

    def tearDown(self) -> None:
        Main.BASE_DIR = self._orig_base

    def _write(self, text: str) -> None:
        (self.tmp / "scope.txt").write_text(text, encoding="utf-8")

    def test_no_file_means_no_restriction(self) -> None:
        pats, src = Main.load_scope_file_patterns()
        self.assertEqual(pats, [])
        self.assertIn("sin restriccion", src)

    def test_urls_and_ports_normalize_to_host(self) -> None:
        self._write(
            "# engagement\n"
            "https://app.example.com/login?x=1\n"
            "api.example.com:8443\n"
            "\n"
        )
        pats, src = Main.load_scope_file_patterns()
        self.assertIn("app.example.com", pats)
        self.assertIn("api.example.com", pats)
        self.assertIn("scope.txt", src)

    def test_cidr_and_range_keep_suffix(self) -> None:
        self._write("192.0.2.0/24\n198.51.100.10-40\n")
        pats, _ = Main.load_scope_file_patterns()
        self.assertIn("192.0.2.0/24", pats)
        self.assertIn("198.51.100.10-40", pats)

    def test_exclusion_prefix_preserved(self) -> None:
        self._write("example.com\n!admin.example.com\n")
        pats, _ = Main.load_scope_file_patterns()
        self.assertIn("!admin.example.com", pats)

    def test_loaded_scope_drives_guard_decisions(self) -> None:
        self._write("https://app.example.com/\n!secret.example.com\n")
        pats, _ = Main.load_scope_file_patterns()
        guard = ScopeGuard.from_patterns(pats)
        self.assertTrue(guard.active)
        self.assertTrue(guard.allows("app.example.com", None))
        self.assertTrue(guard.allows("sub.app.example.com", None))  # dominio cubre subdominios
        self.assertFalse(guard.allows("secret.example.com", None))  # exclusión
        self.assertFalse(guard.allows("evil.test", None))           # fuera de alcance


if __name__ == "__main__":
    unittest.main()
