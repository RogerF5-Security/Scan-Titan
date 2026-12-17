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

    def test_module_line_names_its_target_when_targets_run_in_parallel(self):
        import contextlib
        import io
        import re

        from Main import Console, ScanStatus

        ScanStatus.reset(2)
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            Console.phase("MODULE: recon_surface", target="app.example.com")
            Console.phase("MODULE: recon_surface", target="portal.example.com")
        lines = re.sub(r"\x1b\[[0-9;]*m", "", buffer.getvalue()).splitlines()
        self.assertTrue(lines[0].endswith("[>] app.example.com » modulo recon_surface"), lines[0])
        self.assertTrue(lines[1].endswith("[>] portal.example.com » modulo recon_surface"), lines[1])

    def test_monitor_module_events_name_their_target(self):
        from Main import RuntimeTelemetry

        telemetry = RuntimeTelemetry.__new__(RuntimeTelemetry)
        events = []
        telemetry.event = lambda level, message: events.append(message)
        telemetry.write = lambda: None
        telemetry.state = {"current_target": "otro.example.com"}
        telemetry._upsert_module = lambda *args, **kwargs: None
        telemetry._module_started_by_target = {}
        telemetry._active_module_by_target = {}
        telemetry.module_end("headers", [], target="app.example.com")
        self.assertEqual(events, ["app.example.com » headers finalizado con 0 hallazgo(s)"])


class NmapManualCommandTests(unittest.TestCase):
    def finding(self, source, evidence, title, endpoint):
        return SimpleNamespace(url="", target="app.example.com", endpoint=endpoint, method="", param="", payload="",
                               title=title, category="External/Nmap", source=source, evidence=evidence)

    def test_pseudo_source_is_never_passed_as_nse_script(self):
        from modules.common import build_manual_command

        command = build_manual_command(self.finding(
            "nmap:service-detection", "389/tcp open: ldap OpenLDAP 2.2.X - 2.3.X (method=probed, conf=10)",
            "Servicio de datos/administracion accesible desde el origen del escaneo: ldap (389/tcp) en 389/tcp", "389/tcp"))
        self.assertNotIn("service-detection", command)
        self.assertIn('-p 389 --script "ldap-rootdse"', command)

    def test_unknown_service_falls_back_to_version_detection_only(self):
        from modules.common import build_manual_command

        command = build_manual_command(self.finding("nmap:service-detection", "8161/tcp open: unknown",
                                                    "Servicio accesible: unknown (8161/tcp)", "8161/tcp"))
        self.assertEqual(command, 'nmap -sV -Pn -p 8161 "app.example.com"')

    def test_real_nse_script_is_still_replayed_exactly(self):
        from modules.common import build_manual_command

        command = build_manual_command(self.finding("nmap:redis-info", "", "Redis sin autenticacion on 6379/tcp", "6379/tcp"))
        self.assertIn('--script "redis-info"', command)

    def test_saved_broken_commands_are_rebuilt_on_load(self):
        import json
        import tempfile
        from pathlib import Path

        from Main import StateStore

        record = {"canonical_id": "STV-X", "target": "app.example.com", "asset": "app.example.com", "state": "ACTIVE",
                  "title": "Servicio de datos/administracion accesible desde el origen del escaneo: ldap (389/tcp) en 389/tcp",
                  "category": "External/Nmap", "source": "nmap:service-detection", "endpoint": "389/tcp",
                  "last_evidence": "389/tcp open: ldap OpenLDAP 2.2.X - 2.3.X",
                  "manual_command": 'nmap -sV -Pn -p 389 --script "service-detection" --script-timeout 120s "app.example.com"'}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.json"
            path.write_text(json.dumps({"findings": {"x": record}}), encoding="utf-8")
            loaded = next(iter(StateStore(path).data["findings"].values()))
        self.assertIn('--script "ldap-rootdse"', loaded["manual_command"])


class LdapRootDseTests(unittest.TestCase):
    ROOTDSE = ("LDAP Results\n  <ROOT>\n      namingContexts: dc=nodomain\n"
               "      supportedExtension: 1.3.6.1.4.1.4203.1.11.1\n      supportedLDAPVersion: 3\n"
               "      supportedSASLMechanisms: SCRAM-SHA-256\n      supportedSASLMechanisms: DIGEST-MD5\n")

    def test_anonymous_rootdse_and_missing_starttls_are_reported(self):
        from service_exposure import classify_script_all

        titles = [meta["title"] for meta in classify_script_all("ldap-rootdse", self.ROOTDSE)]
        self.assertEqual(titles, ["LDAP acepta consultas anonimas (RootDSE sin credenciales)",
                                  "LDAP sin cifrado: StartTLS no anunciado"])

    def test_starttls_or_failed_script_produce_no_false_claim(self):
        from service_exposure import classify_script_all

        with_starttls = self.ROOTDSE + "      supportedExtension: 1.3.6.1.4.1.1466.20037\n"
        self.assertEqual(len(classify_script_all("ldap-rootdse", with_starttls)), 1)
        self.assertEqual(classify_script_all("ldap-rootdse", "ERROR: Script execution failed"), [])
        # No extension list at all: StartTLS support cannot be judged, so it is not claimed missing.
        hidden = "LDAP Results\n  <ROOT>\n      namingContexts: dc=corp\n"
        self.assertEqual(len(classify_script_all("ldap-rootdse", hidden)), 1)

    def test_nuclei_and_nmap_share_identity_and_verification(self):
        from modules.common import build_manual_command, canonical_vulnerability_id

        common = dict(method="", param="", payload="", target="ldap.example.com", evidence="")
        nuclei = SimpleNamespace(title="Nuclei: LDAP Anonymous Login - Detect", url="ldap.example.com:389",
                                 endpoint="ldap-anonymous-login-detect", source="nuclei:ldap-anonymous-login-detect",
                                 category="External", **common)
        nmap = SimpleNamespace(title="LDAP acepta consultas anonimas (RootDSE sin credenciales) en 389/tcp", url="",
                               endpoint="389/tcp", source="nmap:ldap-rootdse", category="External/Nmap", **common)
        self.assertEqual(canonical_vulnerability_id(nuclei), canonical_vulnerability_id(nmap))
        self.assertEqual(build_manual_command(nuclei),
                         'nmap -sV -Pn -p 389 --script "ldap-rootdse" --script-timeout 120s "ldap.example.com"')


class VerificationCatalogTests(unittest.TestCase):
    def build(self, title, category="Headers", url="https://app.example.com/login", **extra):
        from modules.common import build_manual_command

        values = dict(url=url, target="https://app.example.com", endpoint="/login", method="GET", param="",
                      payload="", title=title, category=category, source="headers", evidence="")
        values.update(extra)
        return build_manual_command(SimpleNamespace(**values))

    def test_header_families_print_an_explicit_verdict(self):
        command = self.build("HSTS ausente")
        self.assertIn(r"'^Strict\-Transport\-Security:'", command)
        self.assertIn("'AUSENTE: Strict-Transport-Security | '", command)
        self.assertIn("'PRESENTE: '", command)

    def test_weak_and_expected_values_are_judged(self):
        self.assertIn("DEBIL", self.build("ZAP: CSP: Wildcard Directive"))
        self.assertIn("DEBIL (sin nosniff)", self.build("X-Content-Type-Options ausente"))

    def test_cookie_command_names_missing_attributes(self):
        command = self.build("Cookie missing security flags: sessionid", category="Cookies", param="sessionid")
        self.assertIn("Set-Cookie:", command)
        self.assertIn("sessionid=", command)
        self.assertIn("'FALTA '", command)
        self.assertIn("SIN COOKIE", command)

    def test_tls_findings_use_the_targeted_nse_script(self):
        command = self.build("Validacion de certificado TLS fallida", category="TLS", url="https://app.example.com:9443/",
                             endpoint="", source="crypto_tls")
        self.assertEqual(command, 'nmap -sV -Pn -p 9443 --script "ssl-cert" --script-timeout 120s "app.example.com"')

    def test_injection_with_payload_keeps_its_own_replay(self):
        command = self.build("Reflected XSS: q", category="XSS", url="https://app.example.com/search?q=1",
                             param="q", payload="<svg onload=1>", source="xss")
        self.assertNotIn("AUSENTE", command)


class FindingGuidanceTests(unittest.TestCase):
    def scored(self, title, source, cwe, remediation, category="External"):
        from Main import FindingScorer
        from modules.common import Finding

        finding = Finding(target="t", category=category, severity="Medium", title=title, source=source, cwe=cwe,
                          remediation=remediation, url="https://app.example.com/")
        FindingScorer().apply([finding])
        return finding

    def test_family_overrides_generic_cwe_text(self):
        cert = self.scored("Nuclei: Certificado SSL autofirmado", "nuclei:self-signed-ssl", "CWE-326", "Permitir TLS 1.2")
        self.assertEqual(cert.cwe, "CWE-295")
        self.assertIn("CA", cert.remediation)
        debug = self.scored("Nuclei: Django Debug Configuration Enabled", "nuclei:django-debug-config-enabled",
                            "CWE-1035", "Validar version afectada")
        self.assertEqual((debug.cwe, debug.owasp[:3]), ("CWE-489", "A02"))
        self.assertIn("DEBUG=False", debug.remediation)

    def test_english_engine_remediation_is_replaced(self):
        cookie = self.scored("ZAP: Cookie No HttpOnly Flag", "zap", "CWE-1004",
                             "Ensure that the HttpOnly flag is set for all cookies.", category="Cookies")
        self.assertTrue(cookie.remediation.startswith("Marcar con HttpOnly"))

    def test_nuclei_template_classification_is_used_when_family_is_unknown(self):
        import json
        import tempfile
        from pathlib import Path

        record = {"template-id": "acme-panel-exposure", "type": "http", "host": "https://app.example.com",
                  "matched-at": "https://app.example.com/acme", "info": {
                      "name": "Acme Panel Exposure", "severity": "high", "tags": ["exposure", "kev"],
                      "description": "Acme admin panel is exposed.", "remediation": "Restrict the panel.",
                      "reference": ["https://example.org/advisory"],
                      "classification": {"cwe-id": ["cwe-200"], "cvss-score": 7.5, "cve-id": ["CVE-2099-1234"]}}}
        with tempfile.TemporaryDirectory() as tmp:
            export = Path(tmp) / "n.jsonl"
            export.write_text(json.dumps(record) + "\n", encoding="utf-8")
            findings, _ = external_tools()._parse_nuclei_with_status(SimpleNamespace(target=target(), recon={}), export, "")
        finding = findings[0]
        self.assertEqual((finding.cwe, finding.cvss, finding.remediation), ("CWE-200", "7.5", "Restrict the panel."))
        self.assertIn("CVE=CVE-2099-1234", finding.evidence)
        self.assertIn("CISA KEV", finding.evidence)

    def test_exposure_command_reports_signature_and_control(self):
        from modules.common import build_manual_command

        command = build_manual_command(SimpleNamespace(
            url="https://app.example.com/.env", target="https://app.example.com", endpoint="/.env", method="GET",
            param="", payload="", title="Exposed or restricted path: /.env", category="Exposure",
            source="path_discovery", evidence=""))
        self.assertIn("'EXPUESTO: '", command)
        self.assertIn("/scan-titan-404-control", command)
        self.assertIn("(?==)", command)  # only the variable name is printed, never the secret value


class RetentionTests(unittest.TestCase):
    def test_old_raw_outputs_go_history_and_referenced_evidence_stay(self):
        import json
        import os
        import tempfile
        import time
        from pathlib import Path

        from retention import plan_cleanup, run_cleanup, trim_jsonl

        with tempfile.TemporaryDirectory() as tmp:
            reports = Path(tmp) / "audit_reports"
            external = reports / "external reports"
            for folder in (external / "zap_runtime" / "session", external / "zap_runtime" / "plugin",
                           reports / "evidence_screenshots"):
                folder.mkdir(parents=True)
            old = time.time() - 3 * 86400
            files = {
                "history": reports / "app.example.com_2026-11-30.json",
                "state": reports / "scan_titan_state.json",
                "intel": reports / "recon_intelligence_app.example.com.json",
                "ffuf": reports / "ffuf_out_app.example.com_20261130_101010.json",
                "coverage": reports / "coverage_app.example.com_20261130_101010.json",
                "nmap": external / "nmap_out_app.example.com_base_20261130.xml",
                "session": external / "zap_runtime" / "session" / "untitled1.data",
                "addon": external / "zap_runtime" / "plugin" / "ascanrules.zap",
                "kept_shot": reports / "evidence_screenshots" / "High_app_1.png",
                "orphan_shot": reports / "evidence_screenshots" / "Low_app_2.png",
                "today_ffuf": reports / "ffuf_out_app.example.com_20261203_090000.json",
            }
            for name, path in files.items():
                path.write_text("{}" if name != "state" else json.dumps({"findings": {"x": {
                    "evidence_artifact": str(files["kept_shot"])}}}), encoding="utf-8")
                if name != "today_ffuf":
                    os.utime(path, (old, old))
            planned = {path.name for path in plan_cleanup(reports, external, files["state"])}
            self.assertEqual(planned, {files[n].name for n in ("ffuf", "coverage", "nmap", "session", "orphan_shot")})
            summary = run_cleanup(reports, external, files["state"], {})
            self.assertEqual(summary["files"], 5)
            for kept in ("history", "state", "intel", "addon", "kept_shot", "today_ffuf"):
                self.assertTrue(files[kept].exists(), kept)

            log = reports / "external_tools_observability.jsonl"
            log.write_text('{"timestamp": "2020-01-01 10:00:00"}\n{"timestamp": "2099-01-01 10:00:00"}\n', encoding="utf-8")
            self.assertEqual(trim_jsonl(log, 30), 1)
            self.assertIn("2099", log.read_text(encoding="utf-8"))

    def test_external_dir_of_another_project_is_never_cleaned(self):
        import os
        import tempfile
        import time
        from pathlib import Path

        from retention import run_cleanup

        with tempfile.TemporaryDirectory() as tmp:
            reports = Path(tmp) / "audit_A" / "audit_reports"
            foreign = Path(tmp) / "audit_B" / "audit_reports" / "external reports"
            reports.mkdir(parents=True)
            foreign.mkdir(parents=True)
            other = foreign / "nmap_out_client_b.xml"
            other.write_text("<nmaprun/>", encoding="utf-8")
            old = time.time() - 5 * 86400
            os.utime(other, (old, old))
            summary = run_cleanup(reports, foreign, reports / "scan_titan_state.json", {})
            self.assertTrue(other.exists())
            self.assertEqual(summary["external_skipped"], str(foreign))


class ZapBrowserDownloadTests(unittest.IsolatedAsyncioTestCase):
    """ZAP's DOM XSS browser must not leave target fonts/favicons in Downloads."""

    def test_static_asset_regex_covers_fonts_and_icons_only_for_the_target(self):
        import re as _re
        from download_guard import static_asset_regex

        pattern = _re.compile(static_asset_regex("https://app.example.com"))
        dom_xss = 'https://app.example.com/site_media/css/fonts/Lato-Regular.ttf?name=abc#<img src="random.gif">'
        for url in (dom_xss, "https://app.example.com/favicon.ico", "https://app.example.com/a/b.WOFF2",
                    "https://app.example.com/docs/manual.pdf?v=2"):
            self.assertIsNotNone(pattern.fullmatch(url), url)
        for url in ("https://app.example.com/", "https://app.example.com/app.js", "https://app.example.com/login",
                    "https://app.example.com/search?q=x.ttf", "https://other.example.com/favicon.ico"):
            self.assertIsNone(pattern.fullmatch(url), url)

    async def test_exclusion_is_added_before_scan_and_previous_list_restored(self):
        tool = external_tools(zap_threads_per_host=4, zap_max_rule_minutes=8, zap_active_timeout=30)
        calls = []

        async def api(path, params=None, timeout=None):
            calls.append((path, params))
            if path == "ascan/view/excludedFromScan":
                return {"excludedFromScan": ["user-own-regex"]}
            return {"scan": "3"} if path == "ascan/action/scan" else {"messagesIds": []}

        tool._zap_api = api
        tool._zap_poll_scan = AsyncMock(return_value=(100, "completed"))
        ctx = SimpleNamespace(target=target(), recon={})
        await tool._zap_active_scan(ctx, "https://app.example.com/")
        paths = [path for path, _ in calls]
        self.assertLess(paths.index("ascan/action/excludeFromScan"), paths.index("ascan/action/scan"))
        await tool._zap_restore_scan_exclusions(ctx)
        paths = [path for path, _ in calls]
        restored = [params["regex"] for path, params in calls[paths.index("ascan/action/clearExcludedFromScan"):]
                    if path == "ascan/action/excludeFromScan"]
        self.assertEqual(restored, ["user-own-regex"])

    @unittest.skipUnless(__import__("sys").platform == "win32", "Zone.Identifier es NTFS")
    def test_guard_moves_only_new_downloads_marked_from_the_target(self):
        import tempfile
        from pathlib import Path
        from download_guard import DownloadGuard

        def download(folder, name, host_url=None):
            path = folder / name
            path.write_bytes(b"x")
            if host_url:
                with open(f"{path}:Zone.Identifier", "w", encoding="utf-8") as handle:
                    handle.write(f"[ZoneTransfer]\nZoneId=3\nHostUrl={host_url}\n")
            return path

        with tempfile.TemporaryDirectory() as tmp:
            downloads, quarantine = Path(tmp) / "Downloads", Path(tmp) / "quarantine"
            downloads.mkdir()
            old = download(downloads, "Lato-Regular.ttf", "https://app.example.com/fonts/Lato-Regular.ttf")
            guard = DownloadGuard({"app.example.com"}, folder=downloads)
            font = download(downloads, "Lato-Regular(1).ttf",
                            "https://app.example.com/fonts/Lato-Regular.ttf?name=abc#%3Cimg%3E")
            other = download(downloads, "factura.pdf", "https://bank.example.org/factura.pdf")
            unmarked = download(downloads, "notas.txt")
            moved = guard.quarantine(quarantine)
            self.assertEqual([item["file"] for item in moved], ["Lato-Regular(1).ttf"])
            self.assertFalse(font.exists())
            self.assertTrue((quarantine / "Lato-Regular(1).ttf").exists())
            for kept in (old, other, unmarked):
                self.assertTrue(kept.exists(), kept.name)


class ToolInventoryZapTests(unittest.TestCase):
    def test_inventory_finds_zap_in_the_windows_install_path_like_the_scan(self):
        tool = external_tools()
        spec = next(item for item in tool.INTEGRATED_TOOLS if item["tool"] == "zap")
        install = r"C:\Program Files\ZAP\Zed Attack Proxy\zap.bat"
        with patch.object(type(tool), "_resolve_zap_binary", return_value=install), \
                patch.object(type(tool), "_resolve_binary", return_value=None), \
                patch("Main.shutil.which", return_value=None):
            self.assertEqual(tool._tool_binary_source(spec), install)
