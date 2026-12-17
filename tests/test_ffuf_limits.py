"""P2/seguridad: ffuf acotado (sin wordlist ilimitada) y omitido en catch-all."""
from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault("SCAN_TITAN_BASE_DIR", str(ROOT))
sys.path.insert(0, str(ROOT / "src" / "scan_titan"))

from Main import ExternalTools, RuntimeConfig, build_argparser  # noqa: E402


class FfufWordlistCapTests(unittest.TestCase):
    def test_full_mode_is_bounded_not_unlimited(self) -> None:
        cfg = RuntimeConfig(build_argparser().parse_args(["--full"]))
        self.assertGreater(cfg.ffuf_max_words, 0, "ffuf NUNCA debe quedar ilimitado en --full")
        self.assertLessEqual(cfg.ffuf_max_words, RuntimeConfig.FFUF_FULL_MAX_WORDS)

    def test_default_mode_is_bounded(self) -> None:
        cfg = RuntimeConfig(build_argparser().parse_args([]))
        self.assertGreater(cfg.ffuf_max_words, 0)
        self.assertLessEqual(cfg.ffuf_max_words, RuntimeConfig.FFUF_FULL_MAX_WORDS)


class ModuleBudgetCeilingTests(unittest.TestCase):
    def test_injection_modules_capped_under_full(self) -> None:
        cfg = RuntimeConfig(build_argparser().parse_args(["--full"]))
        self.assertLessEqual(cfg.module_test_budget("injection"), 600)
        self.assertLessEqual(cfg.module_test_budget("waf_resilience"), 500)

    def test_primary_engines_not_capped(self) -> None:
        cfg = RuntimeConfig(build_argparser().parse_args(["--full"]))
        # sqli/xss/recon no deben verse limitados por el techo de inyección activa.
        self.assertGreater(cfg.module_test_budget("sqli"), 600)
        self.assertGreater(cfg.module_test_budget("recon_surface"), 600)


class FfufCatchAllSkipTests(unittest.TestCase):
    def setUp(self) -> None:
        self.et = ExternalTools.__new__(ExternalTools)

    def test_catch_all_2xx_identical_is_skipped(self) -> None:
        sig = {"status": 200, "size_min": 1000, "size_max": 1004, "size_tolerance": 20}
        self.assertTrue(self.et._ffuf_signature_is_catch_all(sig))

    def test_empty_signature_runs_ffuf(self) -> None:
        self.assertFalse(self.et._ffuf_signature_is_catch_all({}))

    def test_non_2xx_signature_runs_ffuf(self) -> None:
        self.assertFalse(self.et._ffuf_signature_is_catch_all(
            {"status": 403, "size_min": 10, "size_max": 10, "size_tolerance": 1}))

    def test_divergent_sizes_run_ffuf(self) -> None:
        self.assertFalse(self.et._ffuf_signature_is_catch_all(
            {"status": 200, "size_min": 100, "size_max": 9000, "size_tolerance": 5}))


if __name__ == "__main__":
    unittest.main()
