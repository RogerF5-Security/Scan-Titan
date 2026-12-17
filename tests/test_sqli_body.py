"""F-02: inyección SQL por error en cuerpos POST/JSON y firmas SQLite/Sequelize."""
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

from modules.common import AsyncHttpClient, Finding, HttpResult, ScanContext, ScanLimits, ScanPolicy  # noqa: E402
from modules.injection_validation import DB_ERRORS, InjectionValidator  # noqa: E402
from modules.sqli import SqliModule  # noqa: E402


def response(url: str, status: int, text: str) -> HttpResult:
    return HttpResult(url=url, final_url=url, status=status, headers={}, text=text,
                      body_len=len(text), elapsed=0.01, content_type="application/json")


def context(handler, policy: ScanPolicy, recon: dict) -> ScanContext:
    limits = ScanLimits(max_tests_per_module=40, jitter_min_seconds=0.0, jitter_max_seconds=0.0, policy=policy)
    client = AsyncHttpClient(None, asyncio.Semaphore(8), limits)

    async def request(method, url, *, data=None, **_kw):
        return handler(method, url, data)

    client.request = request
    return ScanContext(target=SimpleNamespace(display="127.0.0.1", url="http://127.0.0.1/", host="127.0.0.1",
                                              ip="127.0.0.1", scheme="http", port=80, is_ip=True),
                       http=client, wordlists={"rutas": []}, limits=limits, recon=recon,
                       heartbeat=lambda *a: None, policy=policy)


class DbErrorSignatureTests(unittest.TestCase):
    def test_sqlite_and_sequelize_match(self) -> None:
        for s in [
            'SQLITE_ERROR: near "x": syntax error',
            "SequelizeDatabaseError: SQLITE_ERROR",
            "unrecognized token: \"'\"",
            "no such column: foo",
            "SQLSTATE[42000]",
            "You have an error in your SQL syntax",
            "ORA-00933",
        ]:
            self.assertTrue(DB_ERRORS.search(s), s)

    def test_benign_strings_do_not_match(self) -> None:
        for s in ["welcome to the site", "invalid credentials", "page not found", "a syntax guide"]:
            self.assertFalse(DB_ERRORS.search(s), s)


class BodyProbeTests(unittest.IsolatedAsyncioTestCase):
    def _policy(self) -> ScanPolicy:
        pol = ScanPolicy()
        pol.api_json_body_tests = True
        return pol

    async def test_detects_json_login_sqli(self) -> None:
        import json as _json

        def handler(method, url, data):
            try:
                email = str(_json.loads(data or "{}").get("email", ""))
            except Exception:
                email = ""
            if "'" in email or '"' in email:
                return response(url, 500, '{"error":"SQLITE_ERROR: near x: syntax error"}')
            return response(url, 401, '{"error":"invalid credentials"}')

        recon = {"endpoints": [{"url": "http://127.0.0.1/rest/user/login", "params": []}],
                 "login_forms": ["http://127.0.0.1/rest/user/login"]}
        ctx = context(handler, self._policy(), recon)
        findings = await SqliModule()._body_error_probes(ctx, 0)
        self.assertEqual(len(findings), 1)  # dedupe: un hallazgo por endpoint
        self.assertEqual(findings[0].severity, "Critical")
        self.assertEqual(findings[0].method, "POST")

    async def test_no_false_positive_without_db_error(self) -> None:
        def handler(method, url, data):
            return response(url, 401, '{"error":"invalid credentials"}')

        recon = {"endpoints": [{"url": "http://127.0.0.1/rest/user/login", "params": []}], "login_forms": []}
        ctx = context(handler, self._policy(), recon)
        self.assertEqual(await SqliModule()._body_error_probes(ctx, 0), [])

    async def test_gated_off_by_policy(self) -> None:
        def handler(method, url, data):
            return response(url, 500, "SQLITE_ERROR")

        recon = {"endpoints": [{"url": "http://127.0.0.1/rest/user/login", "params": []}], "login_forms": []}
        ctx = context(handler, ScanPolicy(), recon)  # api_json_body_tests=False por defecto
        self.assertEqual(await SqliModule()._body_error_probes(ctx, 0), [])


class BodyReplayValidatorTests(unittest.IsolatedAsyncioTestCase):
    """F-02: el validador debe reproducir el cuerpo JSON (no sólo GET)."""

    def _ctx(self, handler) -> ScanContext:
        limits = ScanLimits(jitter_min_seconds=0.0, jitter_max_seconds=0.0)
        client = AsyncHttpClient(None, asyncio.Semaphore(8), limits)

        async def request(method, url, *, data=None, **_kw):
            return handler(method, url, data)

        client.request = request
        return ScanContext(target=SimpleNamespace(display="127.0.0.1", url="http://127.0.0.1/", host="127.0.0.1",
                                                  ip="127.0.0.1", scheme="http", port=80, is_ip=True),
                           http=client, wordlists={}, limits=limits, recon={},
                           heartbeat=lambda *a: None, policy=ScanPolicy())

    def _finding(self) -> Finding:
        return Finding(target="127.0.0.1", category="SQLi", severity="Critical",
                       title="SQL Injection error-based (cuerpo JSON): email",
                       url="http://127.0.0.1/rest/user/login", param="email", method="POST",
                       payload='{"email": "\'"}', source="sqli", confidence="high",
                       validation={"body_replay": {"url": "http://127.0.0.1/rest/user/login",
                                                    "method": "POST", "base_body": {"email": "a@b.c", "password": "x"},
                                                    "field": "email", "payload": "'",
                                                    "content_type": "application/json"}})

    async def test_confirmed_when_db_error_reproduced(self) -> None:
        import json as _json

        def handler(method, url, data):
            email = str(_json.loads(data or "{}").get("email", ""))
            if "'" in email:
                return response(url, 500, '{"error":"SQLITE_ERROR: near x: syntax error"}')
            return response(url, 401, '{"error":"invalid credentials"}')

        ctx = self._ctx(handler)
        f = self._finding()
        await InjectionValidator().validate_all(ctx, [f])
        self.assertEqual(f.validation["state"], "CONFIRMED")
        self.assertEqual(f.validation["reason"], "body_json_db_error")

    async def test_inconclusive_when_not_reproduced(self) -> None:
        def handler(method, url, data):
            return response(url, 401, '{"error":"invalid credentials"}')

        ctx = self._ctx(handler)
        f = self._finding()
        await InjectionValidator().validate_all(ctx, [f])
        self.assertNotEqual(f.validation["state"], "CONFIRMED")

    async def test_not_confirmed_when_baseline_errors(self) -> None:
        def handler(method, url, data):
            return response(url, 500, '{"error":"SQLITE_ERROR"}')  # el control ya erra

        ctx = self._ctx(handler)
        f = self._finding()
        await InjectionValidator().validate_all(ctx, [f])
        self.assertNotEqual(f.validation["state"], "CONFIRMED")
        self.assertEqual(f.validation["reason"], "baseline_db_error")


if __name__ == "__main__":
    unittest.main()
