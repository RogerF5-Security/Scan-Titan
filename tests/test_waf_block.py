"""Deteccion y aviso de bloqueo por WAF; cabecera de bypass coordinado."""
from __future__ import annotations

import asyncio
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock

import test_external_tool_hotfixes  # noqa: F401  (añade el motor a sys.path)
from Main import ScanTitan
from modules.adaptive_guard import AdaptiveResponseGuard
from modules.common import HttpResult


def result(status: int, *, headers=None, text: str = "", body_len: int | None = None) -> HttpResult:
    body = text or ""
    return HttpResult(
        url="https://t/", final_url="https://t/", status=status,
        headers=headers or {}, text=body,
        body_len=body_len if body_len is not None else len(body),
        elapsed=0.1, content_type="text/html",
    )


class SafeLineFingerprintTests(unittest.TestCase):
    def test_detected_by_session_cookie(self):
        r = result(403, headers={"Set-Cookie": "sl-session=abc==; Path=/; HttpOnly"})
        self.assertIn("SafeLine", AdaptiveResponseGuard.detect_waf_vendor(r))

    def test_detected_by_body_marker(self):
        r = result(403, text="<html>powered by SafeLine, Chaitin Tech</html>")
        self.assertIn("SafeLine", AdaptiveResponseGuard.detect_waf_vendor(r))

    def test_block_requires_block_code(self):
        blocked = result(403, headers={"Set-Cookie": "sl-session=x"}, text="safeline")
        allowed = result(200, text="pagina normal sin marcadores")
        self.assertTrue(AdaptiveResponseGuard.looks_blocked(blocked, "SafeLine (Chaitin)"))
        self.assertFalse(AdaptiveResponseGuard.looks_blocked(allowed))


class ProbeTargetHealthTests(unittest.IsolatedAsyncioTestCase):
    def _scanner(self):
        scanner = ScanTitan.__new__(ScanTitan)
        scanner.config = SimpleNamespace(runtime_control=SimpleNamespace(finish_requested=False))
        return scanner

    async def test_waf_block_flags_state_blocked(self):
        scanner = self._scanner()
        http = SimpleNamespace(request=AsyncMock(return_value=result(
            403, headers={"Set-Cookie": "sl-session=abc"}, text="safeline challenge")))
        resp, health = await scanner._probe_target_health(http, "https://t/")
        self.assertIsNotNone(resp, "la respuesta se conserva para que los modulos sigan")
        self.assertEqual(health["state"], "blocked")
        self.assertIn("SafeLine", health["waf_vendor"])

    async def test_redirect_to_login_is_not_blocked(self):
        scanner = self._scanner()
        http = SimpleNamespace(request=AsyncMock(return_value=result(
            302, headers={"Location": "/login/"})))
        _, health = await scanner._probe_target_health(http, "https://t/")
        self.assertEqual(health["state"], "observed")

    async def test_plain_200_is_observed(self):
        scanner = self._scanner()
        http = SimpleNamespace(request=AsyncMock(return_value=result(200, text="hola")))
        _, health = await scanner._probe_target_health(http, "https://t/")
        self.assertEqual(health["state"], "observed")


class EngagementHeaderConfigTests(unittest.TestCase):
    def test_header_parsed_when_name_and_value_present(self):
        cfg = {"engagement": {"authorization_header": {"name": "X-Audit", "value": "tok"}}}
        name_cfg = cfg["engagement"]["authorization_header"]
        name = str(name_cfg.get("name", "") or "").strip()
        value = str(name_cfg.get("value", "") or "").strip()
        headers = {name: value} if name and value else {}
        self.assertEqual(headers, {"X-Audit": "tok"})

    def test_empty_header_is_inert(self):
        name_cfg = {"name": "", "value": ""}
        name = str(name_cfg.get("name", "") or "").strip()
        value = str(name_cfg.get("value", "") or "").strip()
        headers = {name: value} if name and value else {}
        self.assertEqual(headers, {})


if __name__ == "__main__":
    unittest.main()
