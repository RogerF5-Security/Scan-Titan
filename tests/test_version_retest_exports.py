"""Version intelligence v2, retest verdicts and SARIF/DefectDojo/Excel exports."""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault("SCAN_TITAN_BASE_DIR", str(ROOT))
sys.path.insert(0, str(ROOT / "src" / "scan_titan"))

from modules.common import HttpResult  # noqa: E402
import exports  # noqa: E402
import retest  # noqa: E402
import version_intelligence as vi  # noqa: E402

JQUERY_FILE = "/*! jQuery v3.4.1 | (c) OpenJS Foundation */ (function(){})();"
RETIRE = {
    "nextjs": {
        "npmname": "next",
        "extractors": {"filecontent": [
            'document\\.getElementById\\("__NEXT_DATA__"\\)\\.textContent\\);window\\.__NEXT_DATA__=.;.\\.version="(§§version§§)"']},
        "vulnerabilities": [{"below": "13.5.0", "severity": "high",
                             "identifiers": {"CVE": ["CVE-2099-0001"], "summary": "test advisory"}, "info": ["https://example.org/a"]}],
    },
    "jquery": {
        "npmname": "jquery",
        "extractors": {"filecontent": ["/\\*!? jQuery v(§§version§§)"],
                       "filename": ["jquery-(§§version§§)(\\.min)?\\.js"],
                       "hashes": {hashlib.sha1(JQUERY_FILE.encode()).hexdigest(): "3.4.1"}},
        "vulnerabilities": [{"below": "3.5.0", "severity": "medium",
                             "identifiers": {"CVE": ["CVE-2099-0002"]}, "info": ["https://example.org/b"]}],
    },
}
NEXT_CHUNK = 'var n=JSON.parse(document.getElementById("__NEXT_DATA__").textContent);window.__NEXT_DATA__=n;t.version="13.4.1"'


def result(url, status=200, text="", headers=None, ctype="text/html", raw=None):
    return HttpResult(url=url, final_url=url, status=status, headers=headers or {}, text=text, body_len=len(text),
                      elapsed=0.01, content_type=ctype, raw_headers=raw or {})


class FakeHttp:
    def __init__(self, handler):
        self.handler = handler

    async def request(self, method, url, **kwargs):
        return self.handler(url, kwargs)


class FingerprintTests(unittest.TestCase):
    def setUp(self):
        self.fp = vi.Fingerprints(RETIRE)

    def test_content_pattern_finds_bundled_framework_version(self):
        found = self.fp.scan_text(NEXT_CHUNK, "https://app.example.com/_next/static/chunks/main.js", "javascript_content")
        self.assertEqual([(f["product"], f["version"]) for f in found], [("nextjs", "13.4.1")])
        self.assertIn('version="13.4.1"', found[0]["evidence"])

    def test_exact_hash_identifies_file(self):
        found = {f["source"]: f for f in self.fp.scan_text(JQUERY_FILE, "https://app.example.com/j.js", "javascript_content")}
        self.assertEqual(found["javascript_hash"]["version"], "3.4.1")

    def test_application_constant_is_not_a_library_version(self):
        self.assertEqual(self.fp.scan_text('var config={version:"1.2.3"}', "https://app.example.com/u.js", "x"), [])

    def test_file_name_is_only_a_hint(self):
        hints = self.fp.name_hints("https://app.example.com/js/jquery-3.4.1.min.js")
        self.assertEqual(hints[0]["state"], "HINT_NOT_EVIDENCE")
        self.assertEqual(hints[0]["version"], "3.4.1")

    def test_versions_are_normalized_without_inventing_numbers(self):
        self.assertEqual(vi.normalize_version("3.4.1.min"), "3.4.1")
        self.assertEqual(vi.normalize_version("14.0.0-canary.5"), "14.0.0-canary.5")
        self.assertEqual(vi.normalize_version("latest"), "")

    def test_source_map_store_paths_and_embedded_sources(self):
        source_map = {"version": 3, "sources": ["webpack://_N_E/./node_modules/.pnpm/next@13.4.1_react@18.2.0/node_modules/next/dist/client/index.js"],
                      "sourcesContent": [JQUERY_FILE]}
        found = {(f["product"], f["version"]) for f in vi.fingerprint_source_map(source_map, "https://app.example.com/m.js.map", self.fp)}
        self.assertEqual(found, {("nextjs", "13.4.1"), ("jquery", "3.4.1")})

    def test_lockfile_skips_dev_and_rejects_non_lockfiles(self):
        lock = json.dumps({"lockfileVersion": 3, "packages": {"node_modules/next": {"version": "13.4.1"},
                                                              "node_modules/jquery": {"version": "3.4.1", "dev": True}}})
        found = vi.lockfile_observations("package-lock.json", lock, "https://app.example.com/package-lock.json", self.fp)
        self.assertEqual([(f["product"], f["version"]) for f in found], [("nextjs", "13.4.1")])
        self.assertEqual(vi.lockfile_observations("package-lock.json", "<html>404</html>", "u", self.fp), [])

    def test_yarn_lock_requires_runtime_dependency_in_package_json(self):
        yarn = '# yarn lockfile v1\n\n"jquery@^3.4.0":\n  version "3.4.1"\n  resolved "x"\n'
        self.assertEqual(vi.lockfile_observations("yarn.lock", yarn, "u", self.fp, None), [])
        dev_only = vi.lockfile_observations("yarn.lock", yarn, "u", self.fp, {"dependencies": {}, "devDependencies": {"jquery": "^3"}})
        self.assertEqual(dev_only, [])
        runtime = vi.lockfile_observations("yarn.lock", yarn, "u", self.fp, {"dependencies": {"jquery": "^3.4.0"}})
        self.assertEqual([(f["product"], f["version"]) for f in runtime], [("jquery", "3.4.1")])


class AdvisorySummaryTests(unittest.TestCase):
    def catalog(self, kev=None):
        catalog = vi.VersionCatalog(Path(tempfile.gettempdir()) / "missing-scan-titan-catalog.json")
        catalog.data = {"schema": 1, "sources": {"retirejs": {"data": RETIRE}}}
        if kev:
            catalog.data["sources"]["cisa_kev"] = {"data": {"vulnerabilities": [{"cveID": kev}]}}
        return catalog

    def summary(self, catalog):
        auditor = vi.VersionAuditor(catalog)
        ctx = SimpleNamespace(target=SimpleNamespace(display="https://app.example.com"))
        items = [{"product": "nextjs", "version": "13.4.1", "url": "https://app.example.com/main.js",
                  "source": "javascript_content", "evidence": 'version="13.4.1"'}]
        return auditor._advisory_summary(ctx, "nextjs", "13.4.1", items, catalog.issues("nextjs", "13.4.1"))

    def test_version_match_is_capped_and_command_prints_evidence(self):
        finding = self.summary(self.catalog())
        self.assertEqual(finding.severity, "Medium")
        self.assertIn("13\\.4\\.1", finding.manual_command)
        self.assertNotIn("CISA KEV", finding.evidence)

    def test_known_exploited_raises_priority_but_not_to_critical(self):
        finding = self.summary(self.catalog(kev="CVE-2099-0001"))
        self.assertEqual(finding.severity, "High")
        self.assertIn("CISA KEV", finding.evidence)
        self.assertIn("CVE-2099-0001", finding.remediation)


class RetestTests(unittest.TestCase):
    def run_check(self, record, handler):
        tester = retest.Retester(FakeHttp(handler))
        return asyncio.run(tester.run(record))

    def test_header_fixed_persists_and_redirect_is_inconclusive(self):
        record = {"title": "CSP ausente", "category": "Headers", "last_url": "https://app.example.com/",
                  "source": "headers"}
        fixed = self.run_check(record, lambda u, k: result(u, headers={"Content-Security-Policy": "default-src 'self'"}))
        self.assertEqual(fixed["verdict"], retest.FIXED)
        persists = self.run_check(record, lambda u, k: result(u))
        self.assertEqual(persists["verdict"], retest.PERSISTS)
        moved = self.run_check(record, lambda u, k: result(u, status=302))
        self.assertEqual(moved["verdict"], retest.INCONCLUSIVE)
        down = self.run_check(record, lambda u, k: None)
        self.assertEqual(down["verdict"], retest.UNREACHABLE)

    def test_cookie_not_emitted_is_inconclusive_not_fixed(self):
        record = {"title": "Cookie sin atributos de seguridad: sessionid", "param": "sessionid", "category": "Cookies",
                  "last_url": "https://app.example.com/", "source": "auth_session"}
        absent = self.run_check(record, lambda u, k: result(u))
        self.assertEqual(absent["verdict"], retest.INCONCLUSIVE)
        weak = self.run_check(record, lambda u, k: result(u, raw={"Set-Cookie": ["sessionid=1; Path=/"]}))
        self.assertEqual(weak["verdict"], retest.PERSISTS)
        good = self.run_check(record, lambda u, k: result(u, raw={"Set-Cookie": ["sessionid=1; Path=/; Secure; HttpOnly; SameSite=Lax"]}))
        self.assertEqual(good["verdict"], retest.FIXED)

    def test_exposed_file_closes_only_on_conclusive_answer(self):
        record = {"title": "Exposed environment file: /.env", "category": "Exposure", "last_url": "https://app.example.com/.env",
                  "source": "path_discovery"}
        gone = self.run_check(record, lambda u, k: result(u, status=404))
        self.assertEqual(gone["verdict"], retest.FIXED)
        still = self.run_check(record, lambda u, k: result(u, text="APP_KEY=x\nDB_PASSWORD=y", ctype="text/plain")
                               if u.endswith("/.env") else result(u, status=404))
        self.assertEqual(still["verdict"], retest.PERSISTS)
        other = self.run_check(record, lambda u, k: result(u, text="maintenance page") if u.endswith("/.env")
                               else result(u, status=404))
        self.assertEqual(other["verdict"], retest.INCONCLUSIVE)
        spa = self.run_check(record, lambda u, k: result(u, text="<html>shell app</html>"))
        self.assertEqual(spa["verdict"], retest.FIXED)

    def test_cors_uses_new_origin(self):
        record = {"title": "CORS reflects arbitrary origin", "category": "CORS", "last_url": "https://app.example.com/api/profile",
                  "source": "cors"}
        reflect = self.run_check(record, lambda u, k: result(u, headers={"Access-Control-Allow-Origin": k["headers"]["Origin"]}))
        self.assertEqual(reflect["verdict"], retest.PERSISTS)
        closed = self.run_check(record, lambda u, k: result(u))
        self.assertEqual(closed["verdict"], retest.FIXED)

    def test_hidden_version_does_not_count_as_upgrade(self):
        record = {"title": "Componente con avisos de seguridad publicados: jquery 3.4.1", "source": "version_intelligence",
                  "correlated_sources": ["version_intelligence"], "category": "Componentes/Versiones",
                  "endpoint": "jquery:3.4.1", "last_url": "https://app.example.com/j.js",
                  "last_evidence": "Componente=jquery; version observada=3.4.1; avisos"}
        same = self.run_check(record, lambda u, k: result(u, text=JQUERY_FILE, ctype="application/javascript"))
        self.assertEqual(same["verdict"], retest.PERSISTS)
        upgraded = self.run_check(record, lambda u, k: result(u, text="/*! jQuery v3.7.1 */", ctype="application/javascript"))
        self.assertEqual(upgraded["verdict"], retest.FIXED)
        hidden = self.run_check(record, lambda u, k: result(u, text="(function(){})()", ctype="application/javascript"))
        self.assertEqual(hidden["verdict"], retest.INCONCLUSIVE)

    def test_family_without_deterministic_check_is_never_closed(self):
        record = {"title": "SQL Injection", "category": "Injection", "last_url": "https://app.example.com/item?id=1",
                  "source": "zap"}
        verdict = self.run_check(record, lambda u, k: result(u, status=404))
        self.assertEqual(verdict["verdict"], retest.INCONCLUSIVE)

    def test_state_transitions(self):
        record = {"state": "ACTIVE", "canonical_id": "STV-1"}
        retest.apply_verdict(record, {"verdict": retest.INCONCLUSIVE, "detail": "x"}, "2026-11-24 10:00:00")
        self.assertEqual(record["state"], "ACTIVE")
        retest.apply_verdict(record, {"verdict": retest.FIXED, "detail": "x"}, "2026-11-24 10:00:00")
        self.assertEqual((record["state"], record["retired_by"]), ("NOT_SEEN", "retest"))
        retest.apply_verdict(record, {"verdict": retest.PERSISTS, "detail": "x"}, "2026-11-25 10:00:00")
        self.assertEqual((record["state"], record["regression_count"]), ("ACTIVE", 1))


def state_fixture():
    return {"findings": {
        "a": {"canonical_id": "STV-A", "state": "ACTIVE", "severity": "High", "title": "CORS reflects arbitrary origin",
              "category": "CORS", "target": "https://app.example.com", "last_url": "https://app.example.com/api",
              "cwe": "CWE-942", "cvss": "7.4", "source": "cors", "first_seen": "2026-11-01 10:00:00",
              "manual_command": "curl.exe -k -i https://app.example.com/api", "last_evidence": "Origin reflected"},
        "b": {"canonical_id": "STV-B", "state": "ACTIVE", "severity": "High", "title": "Nmap vulners: CVE-2099-1",
              "category": "Network", "target": "https://app.example.com", "source": "nmap:vulners",
              "correlated_sources": ["nmap:vulners"], "last_url": "https://app.example.com:443"},
        "c": {"canonical_id": "STV-C", "state": "NOT_SEEN", "severity": "Medium", "title": "Old", "target": "https://app.example.com"},
    }}


class ExportTests(unittest.TestCase):
    def test_only_proven_findings_reach_sarif_and_defectdojo(self):
        proven, pending = exports.split_records(state_fixture())
        self.assertEqual([r["canonical_id"] for r in proven], ["STV-A"])
        self.assertEqual([r["canonical_id"] for r in pending], ["STV-B"])
        sarif = exports.sarif(proven, "22.6.0")
        self.assertEqual(sarif["version"], "2.1.0")
        result_ = sarif["runs"][0]["results"][0]
        self.assertEqual((result_["level"], result_["partialFingerprints"]["scanTitanId"]), ("error", "STV-A"))
        dojo = exports.defectdojo(proven)["findings"][0]
        self.assertEqual((dojo["severity"], dojo["cwe"], dojo["unique_id_from_tool"]), ("High", 942, "STV-A"))
        self.assertEqual(dojo["endpoints"][0]["host"], "app.example.com")

    def test_write_all_creates_three_files_with_pending_sheet(self):
        from openpyxl import load_workbook

        with tempfile.TemporaryDirectory() as tmp:
            os.environ["SCAN_TITAN_REPORTS_DIR"] = tmp
            state = Path(tmp) / "scan_titan_state.json"
            state.write_text(json.dumps(state_fixture()), encoding="utf-8")
            written = exports.write_all(state, Path(tmp), "22.6.0")
            self.assertEqual((written["vulnerabilities"], written["pending"]), (1, 1))
            book = load_workbook(written["excel"])
            self.assertEqual(book.sheetnames, ["Resumen", "Hallazgos", "Por validar"])
            self.assertEqual(book["Hallazgos"]["C2"].value, "CORS reflects arbitrary origin")
            self.assertTrue(Path(written["sarif"]).is_file() and Path(written["defectdojo"]).is_file())


if __name__ == "__main__":
    unittest.main()
