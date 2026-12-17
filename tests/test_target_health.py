"""Robustez: chequeo de salud/arranque en frío del objetivo antes de escanear."""
from __future__ import annotations

import asyncio
import os
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault("SCAN_TITAN_BASE_DIR", str(ROOT))
sys.path.insert(0, str(ROOT / "src" / "scan_titan"))

from Main import ScanTitan  # noqa: E402


def _titan():
    t = ScanTitan.__new__(ScanTitan)
    t.config = SimpleNamespace(runtime_control=SimpleNamespace(finish_requested=False))
    t.HEALTH_BACKOFFS = (0.0, 0.0, 0.0, 0.0, 0.0)  # sin esperas reales en test
    return t


class FakeHttp:
    def __init__(self, sequence):
        # sequence: lista de status (int) o None por intento
        self.sequence = list(sequence)
        self.calls = 0

    async def request(self, method, url, **_kw):
        i = min(self.calls, len(self.sequence) - 1)
        self.calls += 1
        status = self.sequence[i]
        return None if status is None else SimpleNamespace(status=status)


class TargetHealthTests(unittest.IsolatedAsyncioTestCase):
    async def test_healthy_on_first_try(self) -> None:
        resp, h = await _titan()._probe_target_health(FakeHttp([200]), "http://x/")
        self.assertEqual(h["state"], "observed")
        self.assertEqual(h["attempts"], 1)
        self.assertFalse(h["warmed_up"])

    async def test_cold_start_recovers_and_flags_warmup(self) -> None:
        # Dyno dormido: 2 fallos y luego responde.
        resp, h = await _titan()._probe_target_health(FakeHttp([None, None, 200]), "http://x/")
        self.assertEqual(h["state"], "observed")
        self.assertEqual(h["attempts"], 3)
        self.assertTrue(h["warmed_up"])

    async def test_unreachable_after_all_retries(self) -> None:
        resp, h = await _titan()._probe_target_health(FakeHttp([None]), "http://x/")
        self.assertEqual(h["state"], "unreachable")
        self.assertIsNone(resp)
        self.assertEqual(h["attempts"], 5)

    async def test_persistent_5xx_is_degraded_not_observed(self) -> None:
        resp, h = await _titan()._probe_target_health(FakeHttp([503]), "http://x/")
        self.assertEqual(h["state"], "degraded")
        self.assertEqual(h["status"], 503)


if __name__ == "__main__":
    unittest.main()
