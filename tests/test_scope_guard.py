"""F-07: guardia de alcance interno para los subprocesos externos."""
from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault("SCAN_TITAN_BASE_DIR", str(ROOT))
sys.path.insert(0, str(ROOT / "src" / "scan_titan"))

from scope_guard import ScopeGuard  # noqa: E402


class ScopeGuardTests(unittest.TestCase):
    def test_empty_allowlist_permits_everything(self) -> None:
        guard = ScopeGuard.from_patterns([])
        self.assertFalse(guard.active)
        self.assertTrue(guard.allows("cualquier.example", "8.8.8.8"))

    def test_domain_includes_subdomains_but_not_parent(self) -> None:
        guard = ScopeGuard.from_patterns(["fac.claro.com.gt"])
        self.assertTrue(guard.allows("fac.claro.com.gt"))
        self.assertTrue(guard.allows("api.fac.claro.com.gt"))
        self.assertFalse(guard.allows("claro.com.gt"))
        self.assertFalse(guard.allows("otro.example"))

    def test_cidr_and_range(self) -> None:
        guard = ScopeGuard.from_patterns(["192.0.2.0/24", "198.51.100.10-20"])
        self.assertTrue(guard.allows("host", "192.0.2.77"))
        self.assertFalse(guard.allows("host", "192.0.3.1"))
        self.assertTrue(guard.allows("host", "198.51.100.15"))
        self.assertFalse(guard.allows("host", "198.51.100.25"))

    def test_range_full_form(self) -> None:
        guard = ScopeGuard.from_patterns(["203.0.113.10-203.0.113.12"])
        self.assertTrue(guard.allows("h", "203.0.113.11"))
        self.assertFalse(guard.allows("h", "203.0.113.13"))

    def test_exclusion_wins(self) -> None:
        guard = ScopeGuard.from_patterns([".example.com", "!secret.example.com"])
        self.assertTrue(guard.allows("a.example.com"))
        self.assertFalse(guard.allows("secret.example.com"))

    def test_extra_excludes_argument(self) -> None:
        guard = ScopeGuard.from_patterns(["example.com"], extra_excludes=["interno.example.com"])
        self.assertTrue(guard.allows("www.example.com"))
        self.assertFalse(guard.allows("interno.example.com"))

    def test_invalid_patterns_are_ignored(self) -> None:
        guard = ScopeGuard.from_patterns(["", "   ", "# comentario", "no/una/cidr/mala/::"])
        # Ninguna inclusión válida -> guardia inactivo, permite todo.
        self.assertFalse(guard.active)


if __name__ == "__main__":
    unittest.main()
