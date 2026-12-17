"""P2: en origen catch-all, recon_surface prioriza rutas curadas y no la basura del wordlist."""
from __future__ import annotations

import asyncio
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault("SCAN_TITAN_BASE_DIR", str(ROOT))
sys.path.insert(0, str(ROOT / "src" / "scan_titan"))

from modules.recon_surface import ReconSurfaceModule  # noqa: E402
# Reutiliza los helpers de contexto/respuesta del suite de falsos positivos.
from test_false_positive_controls import SPA_SHELL, context, path_of, response  # noqa: E402


class ReconSurfaceCatchAllTests(unittest.IsolatedAsyncioTestCase):
    async def test_catch_all_keeps_curated_paths_not_wordlist_garbage(self) -> None:
        probed: list[str] = []

        def handler(url):
            path = path_of(url)
            if not path.startswith("/st404") and not path.startswith("/scan-titan-soft404"):
                probed.append(path)
            return response(url, 200, SPA_SHELL.format(path=path))

        # Wordlist grande de basura generada (como /%00.ext1.ext2) que NO debe dominar.
        garbage = [f"/%00.ext{i:04d}.bin" for i in range(600)]
        ctx = context(handler, garbage)
        await ReconSurfaceModule()._fuzz_paths(ctx)

        self.assertIn("recon_surface", ctx.recon.get("catch_all_origin", []))
        probed_set = set(probed)
        # Se probaron pocas rutas (tope absoluto), no las 600.
        self.assertLessEqual(len(probed_set), ReconSurfaceModule.CATCH_ALL_PATH_CAP)
        # Las rutas curadas de alto valor SÍ se probaron.
        self.assertTrue({"/.env", "/.git/config", "/admin"} <= probed_set)
        # La basura genérica del wordlist NO se probó.
        self.assertFalse(any(p.startswith("/%00.ext") for p in probed_set))

    async def test_sensitive_wordlist_entries_survive_trim(self) -> None:
        probed: list[str] = []

        def handler(url):
            path = path_of(url)
            if not path.startswith("/st404") and not path.startswith("/scan-titan-soft404"):
                probed.append(path)
            return response(url, 200, SPA_SHELL.format(path=path))

        # Entradas sensibles (dentro del presupuesto) entre basura: deben conservarse
        # por el marcador aunque el resto del wordlist se descarte en catch-all.
        wl = ["/app.config.backup", "/secret.env"] + [f"/noise-{i:04d}" for i in range(400)]
        ctx = context(handler, wl)
        await ReconSurfaceModule()._fuzz_paths(ctx)
        probed_set = set(probed)
        self.assertIn("/app.config.backup", probed_set)
        self.assertIn("/secret.env", probed_set)


if __name__ == "__main__":
    unittest.main()
