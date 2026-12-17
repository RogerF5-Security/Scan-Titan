"""Plazo blando por modulo: un modulo que agota su tiempo conserva lo encontrado."""
from __future__ import annotations

import asyncio
import time
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import test_external_tool_hotfixes  # noqa: F401  (añade el motor a sys.path)
from Main import RuntimeControl, ScanTitan
from modules.common import Finding, ScanContext, ScanLimits
from modules.paths import PathDiscoveryModule


def make_ctx(control: RuntimeControl | None = None) -> ScanContext:
    control = control or RuntimeControl()
    return ScanContext(
        target=SimpleNamespace(display="app.example.com", url="https://app.example.com/", ip=""),
        http=SimpleNamespace(circuit_open=False),
        wordlists={},
        limits=ScanLimits(max_tests_per_module=10, runtime_control=control),
        recon={},
        heartbeat=lambda *args: None,
    )


def make_scanner(control: RuntimeControl) -> ScanTitan:
    scanner = ScanTitan.__new__(ScanTitan)
    scanner.config = SimpleNamespace(
        runtime_control=control,
        include_pipeline_findings=False,
        apply_module_throttle=lambda name, limits: {
            "mode": "general", "jitter_min": 0, "jitter_max": 0, "batch_size": 1},
    )
    scanner.telemetry = MagicMock()
    scanner._emit_new_findings = MagicMock()
    return scanner


class SlowModule:
    """Encuentra algo pronto y sigue probando hasta que se le pide parar."""
    name = "slow_module"

    async def run(self, ctx: ScanContext) -> list[Finding]:
        findings = [Finding(target=ctx.target.display, category="Discovery", severity="Medium",
                            title="Directory listing enabled: /static/", url=ctx.target.url,
                            source=self.name)]
        while not ctx.should_stop():
            await asyncio.sleep(0.05)
        return findings


class ScanContextDeadlineTests(unittest.TestCase):
    def test_should_stop_after_deadline_only(self):
        ctx = make_ctx()
        self.assertFalse(ctx.should_stop())
        ctx.deadline = time.monotonic() + 60
        self.assertFalse(ctx.should_stop())
        ctx.deadline = time.monotonic() - 1
        self.assertTrue(ctx.budget_exhausted())
        self.assertTrue(ctx.should_stop())

    def test_grace_leaves_room_before_hard_timeout(self):
        self.assertEqual(ScanTitan._module_grace_seconds(900), 90.0)
        self.assertEqual(ScanTitan._module_grace_seconds(600), 60.0)
        self.assertEqual(ScanTitan._module_grace_seconds(3600), 120.0)
        self.assertEqual(ScanTitan._module_grace_seconds(2), 0.0)


class RunModuleBudgetTests(unittest.IsolatedAsyncioTestCase):
    async def test_partial_findings_survive_module_budget(self):
        control = RuntimeControl()
        scanner = make_scanner(control)
        ctx = make_ctx(control)
        ctx.injection_validator = SimpleNamespace(validate_all=AsyncMock())
        with patch.object(ScanTitan, "_module_pulse", new=AsyncMock(return_value=None)):
            findings = await scanner._run_module(SlowModule(), ctx, 3)
        self.assertEqual([f.title for f in findings], ["Directory listing enabled: /static/"])
        self.assertEqual(ctx.deadline, 0.0, "el plazo no debe quedar activo para el siguiente modulo")
        skip = ctx.recon["timeout_skips"][-1]
        self.assertEqual((skip["module"], skip["reason"], skip["partial_findings"]),
                         ("slow_module", "module_budget_reached", 1))
        self.assertNotIn("slow_module", ctx.recon.get("completed_modules", []),
                         "un modulo parcial no puede cerrar hallazgos historicos")
        status = scanner.telemetry.module_end.call_args.args[2]
        self.assertEqual(status, "timeout")


class PathDiscoveryOrderTests(unittest.IsolatedAsyncioTestCase):
    async def test_directory_listings_run_before_wordlist_sweep(self):
        order: list[str] = []
        ctx = make_ctx()
        listing = Finding(target="app.example.com", category="Discovery", severity="Medium",
                          title="Directory listing enabled: /static/", url="https://app.example.com/static/",
                          endpoint="/static/", source="path_discovery")

        async def fake_listings(self, ctx, oracle):
            order.append("listings")
            return [listing]

        async def fake_route(url):
            order.append("sweep")
            ctx.deadline = time.monotonic() - 1  # el plazo vence en mitad del barrido
            return None

        ctx.http = SimpleNamespace(circuit_open=False, request=AsyncMock(return_value=None),
                                   request_route=fake_route)
        ctx.wordlists = {"rutas": [f"ruta{i}" for i in range(50)]}
        oracle = SimpleNamespace(is_catch_all=AsyncMock(return_value=False), verdict=AsyncMock(return_value=""))
        with patch.object(PathDiscoveryModule, "_directory_listings", new=fake_listings), \
             patch("modules.paths.SoftNotFoundOracle.for_context", return_value=oracle):
            findings = await PathDiscoveryModule().run(ctx)
        self.assertEqual(order[0], "listings")
        self.assertIn("sweep", order)
        self.assertIn(listing, findings)
        self.assertIn("/static/ (200)", ctx.recon["discovered_paths"])


if __name__ == "__main__":
    unittest.main()
