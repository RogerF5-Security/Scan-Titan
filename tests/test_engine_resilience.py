"""Nmap/Nuclei/ZAP orchestration: no premature timeouts, profiles aimed at real services."""
from __future__ import annotations

import itertools
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from test_external_tool_hotfixes import external_tools, target
from Main import RuntimeControl

NMAP_XML = """<nmaprun><host><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.2p1"/></port>
<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx" version="1.18.0"/></port>
<port protocol="tcp" portid="4443"><state state="open"/><service name="http" tunnel="ssl" product="nginx"/></port>
<port protocol="tcp" portid="5001"><state state="open"/><service name="unknown"/></port>
<port protocol="tcp" portid="8443"><state state="closed"/><service name="https-alt"/></port>
<port protocol="udp" portid="161"><state state="open"/><service name="snmp" product="net-snmp"/></port>
</ports></host></nmaprun>"""


class NmapProfileTests(unittest.TestCase):
    def test_dedicated_profiles_follow_the_base_scan(self):
        tool = external_tools()
        services = tool._nmap_open_services(NMAP_XML)
        self.assertEqual([s["port"] for s in services], [22, 80, 4443, 5001])
        self.assertEqual(tool._nmap_profile_ports("ssl_tls_surface", services), "4443,5001")
        self.assertEqual(tool._nmap_profile_ports("vulners_cvss", services), "22,80,4443")

    def test_rebuilt_command_keeps_flags_and_adds_script_timeout(self):
        tool = external_tools()
        cmd = ["nmap", "-sV", "-Pn", "-p", "443,8443", "--script", "vulners", "-oX", "out.xml", "app.example.com"]
        rebuilt = tool._nmap_with_ports(cmd, "22,80")
        self.assertEqual(rebuilt[rebuilt.index("-p") + 1], "22,80")
        self.assertLess(rebuilt.index("--script-timeout"), rebuilt.index("-oX"))
        self.assertEqual(rebuilt[-1], "app.example.com")

    def test_invalid_xml_yields_no_services(self):
        self.assertEqual(external_tools()._nmap_open_services("not xml"), [])


class NucleiDastTests(unittest.TestCase):
    def test_follow_up_pass_only_fuzzes_new_inputs(self):
        tool = external_tools(nuclei_dast_max_urls=40)
        ctx = SimpleNamespace(target=target(), recon={
            "endpoints": [{"url": "https://app.example.com/search?q=1"}, {"url": "https://app.example.com/item?id=2"}],
            "_nuclei_dast_done": ["https://app.example.com/search?q=lamp"],
        })
        self.assertEqual(tool._nuclei_param_urls(ctx), ["https://app.example.com/item?id=2"])


class NucleiDastParseTests(unittest.TestCase):
    def test_fuzzing_result_gets_parameter_and_replayable_dast_command(self):
        import json
        import tempfile
        from pathlib import Path

        record = {"template-id": "reflection-ssti", "info": {"name": "Reflected SSTI", "severity": "high"},
                  "type": "http", "host": "https://app.example.com", "is_fuzzing_result": True,
                  "template-path": "/home/u/nuclei-templates/dast/vulnerabilities/ssti/reflection-ssti.yaml",
                  "url": "https://app.example.com/hello?name=guest",
                  "matched-at": "https://app.example.com/hello?name=guest{{4662*1058}}",
                  "fuzzing_method": "GET", "fuzzing_position": "query"}
        tool = external_tools()
        with tempfile.TemporaryDirectory() as tmp:
            export = Path(tmp) / "dast.jsonl"
            export.write_text(json.dumps(record) + "\n", encoding="utf-8")
            findings, _ = tool._parse_nuclei_with_status(SimpleNamespace(target=target(), recon={}), export, "")
        self.assertEqual(findings[0].param, "name")
        self.assertIn("-dast", findings[0].manual_command)
        self.assertIn('"https://app.example.com/hello?name=guest"', findings[0].manual_command)

    def test_family_aliases_merge_engine_wording(self):
        from modules.common import canonical_vulnerability_family as family

        self.assertEqual(family({"title": "Nuclei: Publicly accessible access-log file"}), "log-file-exposure")
        self.assertEqual(family({"title": 'ZAP: Server Leaks Version Information via "Server" HTTP Response Header Field'}),
                         "server-version-disclosure")


class ZapPollTests(unittest.IsolatedAsyncioTestCase):
    def tool(self, **overrides):
        values = dict(zap_progress_timeout=60, zap_active_max_timeout=600, runtime_control=RuntimeControl())
        values.update(overrides)
        return external_tools(**values)

    async def poll(self, tool, statuses, requests, timeout=30):
        status_iter, request_iter = iter(statuses), iter(requests)

        async def api(path, params=None, timeout=None):
            if path == "ascan/view/status":
                return {"status": str(next(status_iter))}
            if path == "ascan/view/scans":
                return {"scans": [{"id": "9", "reqCount": str(next(request_iter))}]}
            if path == "ascan/view/scanProgress":
                return {"scanProgress": ["app.example.com", {"HostProcess": [
                    {"Plugin": ["SQL Injection", "40018", "Release", "Running", "1", "10", "0"]},
                    {"Plugin": ["Path Traversal", "6", "Release", "Complete", "1", "10", "0"]}]}]}
            return {}

        tool._zap_api = AsyncMock(side_effect=api)
        tool._zap_checkpoint = AsyncMock(return_value=[])
        ctx = SimpleNamespace(target=target(), recon={}, heartbeat=lambda *args: None)
        clock = itertools.count(start=0, step=5)
        with patch("Main.time.monotonic", side_effect=lambda: float(next(clock))), \
                patch("Main.asyncio.sleep", new=AsyncMock()):
            result = await tool._zap_poll_scan(ctx, "ascan", "9", timeout)
        return result, ctx.recon["zap_stages"]["ascan"], tool

    async def test_scan_that_keeps_sending_requests_is_not_cut_at_the_soft_timeout(self):
        statuses = [70] * 15 + [100]
        requests = itertools.count(100, 25)
        (progress, reason), stage, _tool = await self.poll(self.tool(), statuses, requests, timeout=30)
        self.assertEqual((progress, reason), (100, "completed"))
        self.assertTrue(stage["extended"])

    async def test_scan_without_progress_or_requests_stops_as_stalled(self):
        (progress, reason), stage, tool = await self.poll(self.tool(), itertools.repeat(70), itertools.repeat(500))
        self.assertEqual((progress, reason), (70, "stalled"))
        self.assertIn("SQL Injection (Running)", stage["pending_rules"])
        self.assertNotIn("Path Traversal (Complete)", stage["pending_rules"])
        tool._zap_api.assert_any_await("ascan/action/stop", {"scanId": "9"}, timeout=5)

    async def test_hard_limit_still_bounds_a_scan_that_never_ends(self):
        (progress, reason), stage, _tool = await self.poll(
            self.tool(zap_active_max_timeout=200), itertools.repeat(70), itertools.count(1, 1), timeout=30)
        self.assertEqual(reason, "timeout")
        self.assertEqual(stage["hard_limit"], 200)

    async def test_active_scan_is_tuned_before_starting(self):
        tool = self.tool(zap_threads_per_host=4, zap_max_rule_minutes=8, zap_active_timeout=30)
        calls = []

        async def api(path, params=None, timeout=None):
            calls.append((path, params))
            return {"scan": "3"} if path == "ascan/action/scan" else {"messagesIds": []}

        tool._zap_api = api
        tool._zap_poll_scan = AsyncMock(return_value=(100, "completed"))
        await tool._zap_active_scan(SimpleNamespace(target=target(), recon={}), "https://app.example.com/")
        tuned = {path.rsplit("/", 1)[-1]: params["Integer"] for path, params in calls if "setOption" in path}
        self.assertEqual(tuned, {"setOptionThreadPerHost": "4", "setOptionMaxRuleDurationInMins": "8",
                                 "setOptionMaxScanDurationInMins": "0"})
        self.assertLess(calls.index(next(c for c in calls if c[0].endswith("setOptionThreadPerHost"))),
                        calls.index(next(c for c in calls if c[0] == "ascan/action/scan")))


class GetFormTests(unittest.TestCase):
    def test_get_form_fields_become_query_parameters(self):
        from bs4 import BeautifulSoup
        from modules.recon_surface import ReconSurfaceModule

        html = ('<form action="/search" method="get"><input name="q"><select name="cat"></select>'
                '<input type="submit" name="go"><input type="password" name="pw"></form>'
                '<form action="/login" method="post"><input name="user"></form>')
        endpoints = ReconSurfaceModule()._extract_endpoints("https://app.example.com/", BeautifulSoup(html, "html.parser"),
                                                            "app.example.com")
        by_path = {e["url"].split("?")[0]: e for e in endpoints}
        self.assertEqual(sorted(by_path["https://app.example.com/search"]["params"]), ["cat", "q"])
        self.assertEqual(by_path["https://app.example.com/login"]["params"], [])


if __name__ == "__main__":
    unittest.main()


class ConsoleStatusTests(unittest.TestCase):
    def test_pulse_shows_time_targets_and_vulnerabilities(self):
        import contextlib
        import io
        import re

        from Main import Console, ScanStatus

        ScanStatus.reset(3)
        ScanStatus.started -= 3725
        ScanStatus.target_start("app.example.com")
        for severity in ("High", "Medium", "Medium", "Info"):
            ScanStatus.add_finding(severity, "app.example.com")
        ScanStatus.target_done("app.example.com")
        ScanStatus.set_doing("https://api.example.com", "nuclei cve_scan")
        ScanStatus.set_progress("43% 1.874/4.300 req 35 req/s", target="https://api.example.com")
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            Console.pulse(33.0)
        line = re.sub(r"\x1b\[[0-9;]*m", "", buffer.getvalue())
        self.assertTrue(line.startswith("01:02:05"))
        self.assertIn("obj 1/3", line)
        self.assertIn("3 vulns", line)  # Info is not counted as a vulnerability
        self.assertIn("A1 M2", line)
        self.assertIn("api » nuclei cves 43% 1.874/4.300 req 35 req/s", line)
        self.assertIn("avance 33%", line)
        self.assertNotIn("CPU", line)  # resources live in the monitor, not in the CLI

    def test_tool_progress_is_parsed_from_their_own_output(self):
        from Main import tool_progress_from_nuclei, tool_progress_from_text

        self.assertEqual(tool_progress_from_text("Service scan Timing: About 43.21% done; ETC: 17:31 (0:01:23 remaining)"),
                         "service 43% ~01:23")
        self.assertEqual(tool_progress_from_text(":: Progress: [4210/10000] :: Job [1/1] :: 35 req/sec :: "
                                                 "Duration: [0:02:00] :: Errors: 0 ::"), "42% 4.2k/10.0k 35r/s ~02:45")
        self.assertEqual(tool_progress_from_text("x" * 70000), "")
        self.assertEqual(tool_progress_from_nuclei({"percent": "12", "requests": "120", "total": "1000", "rps": "23",
                                                    "matched": "1"}), "12% 120/1.0k req 23r/s | 1 match")

    def test_commands_are_hidden_unless_verbose(self):
        import contextlib
        import io

        from Main import Console

        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            Console.verbose = False
            Console.step('Nmap comando [ssl_tls_surface]: "nmap.exe" -sV')
            Console.step("Nmap perfil iniciado: ssl_tls_surface -> app.example.com")
        self.assertNotIn("comando", buffer.getvalue())
        self.assertIn("perfil iniciado", buffer.getvalue())
