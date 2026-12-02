"""Regression tests: target-controlled data must never escape the analyst's replay
commands, the Daily viewer or the auxiliary HTML reports."""
from __future__ import annotations

import sys
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src' / 'scan_titan'))
from daily_server import create_server
from modules.common import (Finding, build_manual_command, posix_quote, powershell_literal, powershell_quote,
                            safe_http_method, version_replay)
from modules.injection_validation import replay_command

SMART_DOUBLE = ('\u201c', '\u201d', '\u201e')
SMART_SINGLE = ('\u2018', '\u2019', '\u201a', '\u201b')


def ps_double_breaks_out(quoted: str) -> bool:
    """True if any unescaped double-quote variant closes the string early."""
    body = quoted[1:-1]
    i = 0
    while i < len(body):
        if body[i] == '`':
            i += 2
            continue
        if body[i] in ('"',) + SMART_DOUBLE or body[i] == '$':
            return True
        i += 1
    return False


def ps_single_breaks_out(quoted: str) -> bool:
    body = quoted[1:-1]
    i = 0
    quotes = ("'",) + SMART_SINGLE
    while i < len(body):
        if body[i] in quotes:
            if i + 1 < len(body) and body[i + 1] in quotes:
                i += 2
                continue
            return True
        i += 1
    return False


HOSTILE = [
    'https://t.example/a\u201d;calc.exe;\u201c',
    'https://t.example/a\u201e;calc.exe',
    'https://t.example/$(calc.exe)',
    'https://t.example/a";calc.exe;"',
    'https://t.example/`$x',
    "https://t.example/a\u2019;calc.exe;\u2018",
    "https://t.example/a';calc.exe;'",
    'https://t.example/a\r\ncalc.exe',
]


class PowerShellQuotingTests(unittest.TestCase):
    def test_double_quoted_strings_cannot_be_closed_or_expanded(self):
        for value in HOSTILE:
            with self.subTest(value=value):
                quoted = powershell_quote(value)
                self.assertFalse(ps_double_breaks_out(quoted), quoted)
                self.assertNotIn('\n', quoted)
                self.assertNotIn('\r', quoted)

    def test_literal_strings_cannot_be_closed(self):
        for value in HOSTILE:
            with self.subTest(value=value):
                quoted = powershell_literal(value)
                self.assertFalse(ps_single_breaks_out(quoted), quoted)
                self.assertNotIn('\n', quoted)

    def test_plain_values_are_unchanged(self):
        self.assertEqual(powershell_quote('https://app.example/a?b=1'), '"https://app.example/a?b=1"')
        self.assertEqual(powershell_literal('https://app.example/a?b=1'), "'https://app.example/a?b=1'")

    def test_http_method_is_whitelisted(self):
        self.assertEqual(safe_http_method('post'), 'POST')
        self.assertEqual(safe_http_method('GET;calc.exe'), 'GET')
        self.assertEqual(safe_http_method('PUT "x"'), 'GET')

    def test_posix_quote_is_shell_safe(self):
        self.assertEqual(posix_quote("https://t.example/$(id)"), "'https://t.example/$(id)'")


class ManualCommandTests(unittest.TestCase):
    def finding(self, **kw):
        base = dict(target='app.example', category='Inyección', severity='High', title='Generic issue',
                    url='https://app.example/form', method='POST', param='q', payload='x')
        base.update(kw)
        return Finding(**base)

    def test_hostile_url_does_not_escape_replay(self):
        for value in HOSTILE:
            with self.subTest(value=value):
                cmd = build_manual_command(self.finding(url=value, method='GET', payload=''))
                for token in cmd.split(' '):
                    if token.startswith('"'):
                        self.assertFalse(ps_double_breaks_out(token), cmd)

    def test_injected_method_is_not_emitted(self):
        cmd = build_manual_command(self.finding(method='POST;calc.exe'))
        self.assertNotIn('calc.exe', cmd)

    def test_form_body_is_sent_as_raw_urlencoded(self):
        cmd = build_manual_command(self.finding(param='a@C:/Users/roger/.ssh/id_rsa', payload='@C:/secret.txt'))
        self.assertNotIn('--data-urlencode', cmd)
        self.assertNotIn('--data ', cmd)
        self.assertIn('--data-raw', cmd)
        self.assertIn('a%40C%3A%2FUsers', cmd)

    def test_raw_body_never_reads_local_files(self):
        cmd = build_manual_command(self.finding(param='', payload='@C:/secret.txt'))
        self.assertIn('--data-raw', cmd)
        self.assertNotIn('--data ', cmd)

    def test_injection_replay_uses_safe_literals(self):
        script = replay_command({'probe_url': "https://t.example/?q=a\u2019;calc.exe;\u2018"}, 'xss',
                                proof="x\u2019;calc.exe")
        for line in script.splitlines()[1:]:
            for chunk in line.split(' -- ')[1:]:
                self.assertFalse(ps_single_breaks_out(chunk.split(' 2>&1')[0]), line)

    def test_version_replay_quotes_component_url(self):
        with patch('modules.common.os.name', 'nt'):
            cmd = version_replay('https://t.example/js/lib.js?$(calc.exe)')
        self.assertIn('"https://t.example/js/lib.js?`$(calc.exe)"', cmd)
        self.assertIn(' -- ', cmd)
        with patch('modules.common.os.name', 'posix'):
            self.assertIn("'https://t.example/x?$(id)'", version_replay('https://t.example/x?$(id)', '-I'))


class DailyServerSandboxTests(unittest.TestCase):
    def test_auxiliary_html_is_sandboxed(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            report = root / 'Daily_vulns_report.html'
            report.write_text('<html><head></head><body>daily</body></html>', encoding='utf-8')
            (root / 'evidence.html').write_text('<script>fetch("/")</script>', encoding='utf-8')
            server = create_server(report, root / 'triage.json')
            thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .1}, daemon=True)
            thread.start()
            try:
                port = server.server_port
                with urllib.request.urlopen(f'http://127.0.0.1:{port}/evidence.html') as response:
                    csp = response.headers.get('Content-Security-Policy', '')
                self.assertTrue(csp.startswith('sandbox'), csp)
                with urllib.request.urlopen(f'http://127.0.0.1:{port}/') as response:
                    self.assertNotIn('sandbox', response.headers.get('Content-Security-Policy', '') or '')
                    self.assertIn('SCAN_TITAN_TRIAGE_TOKEN', response.read().decode('utf-8'))
            finally:
                server.shutdown()
                server.server_close()


class VersionCheckCommandTests(unittest.TestCase):
    """History-only: version_check_command (versions v2) replaces version_replay."""

    HOSTILE = ('https://t.example/a”;New-Item PWN1;“',
               "https://t.example/a’;New-Item PWN2;‘",
               'https://t.example/lib.js?$(New-Item PWN3)',
               "https://t.example/a';touch PWN4;'")
    SOURCES = ('header', 'javascript_hash', 'javascript_content')

    def test_url_is_quoted_on_windows(self):
        from version_intelligence import version_check_command
        with patch('version_intelligence.os.name', 'nt'), patch('modules.common.os.name', 'nt'):
            for url in self.HOSTILE:
                for source in self.SOURCES:
                    with self.subTest(url=url, source=source):
                        cmd = version_check_command(url, '1.2.3', source)
                        self.assertIn('-- ' + powershell_quote(url), cmd)
                        self.assertNotIn(f"'{url}'", cmd)

    def test_url_and_pattern_are_quoted_on_posix(self):
        from version_intelligence import version_check_command
        with patch('version_intelligence.os.name', 'posix'), patch('modules.common.os.name', 'posix'):
            for url in self.HOSTILE:
                for source in self.SOURCES:
                    with self.subTest(url=url, source=source):
                        self.assertIn('-- ' + posix_quote(url), version_check_command(url, "1.2.3'", source))
            cmd = version_check_command('https://t.example/a.js', "1.2.3';id;'", 'javascript_content')
            self.assertIn(posix_quote(".{0,70}1\\.2\\.3';id;'.{0,30}"), cmd)

    def test_version_pattern_is_a_powershell_literal(self):
        from version_intelligence import version_check_command
        with patch('version_intelligence.os.name', 'nt'), patch('modules.common.os.name', 'nt'):
            cmd = version_check_command('https://t.example/a.js', "1.2.3’;calc;‘", 'javascript_content')
        self.assertIn(powershell_literal(".{0,70}1\\.2\\.3’;calc;‘.{0,30}"), cmd)


class ToolInventoryEscapingTests(unittest.TestCase):
    def test_inventory_source_is_escaped(self):
        source = (Path(__file__).resolve().parents[1] / 'src' / 'scan_titan' / 'Main.py').read_text(encoding='utf-8')
        self.assertIn("html.escape(str(item['source']))", source)
        self.assertNotIn("f\"<td>{item['notes']}</td>\"", source)


if __name__ == '__main__':
    unittest.main()
