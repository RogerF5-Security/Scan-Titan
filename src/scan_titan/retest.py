"""Retest of recorded findings, black box and without credentials.

``python main.py --retest STV-XXXX[,STV-YYYY]`` (or ``all``, or ``target=<texto>``)
re-checks only the selected findings with the same evidence that created them
and updates their state:

* PERSISTE       the proof was reproduced now (stays ACTIVE, last_seen updated).
* CORREGIDO      a conclusive negative: the target answered and the proof is
                 gone (moves to NOT_SEEN with ``retired_by=retest``).
* INCONCLUSO     the check cannot decide (different response, cookie not set,
                 family that needs the original engine). The state is not touched.
* SIN_RESPUESTA  the target did not answer. The state is not touched.

A finding is never closed because of a timeout, a WAF block or a missing
response: only an answered request without the proof counts as fixed.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import re
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

import aiohttp

from finding_triage import is_discarded
from modules.advanced_logic import AdvancedLogicModule
from modules.common import AsyncHttpClient, HttpResult, ScanLimits, canonical_vulnerability_family
from modules.injection_validation import similarity, unsafe_reflection
from modules.paths import PathDiscoveryModule
from quality_rules import finding_quality_exclusion

PERSISTS, FIXED, INCONCLUSIVE, UNREACHABLE = "PERSISTE", "CORREGIDO", "INCONCLUSO", "SIN_RESPUESTA"
HEADER_RULES = {
    "hsts-missing": ("strict-transport-security", None),
    "csp-missing": ("content-security-policy", None),
    "x-content-type-options-missing": ("x-content-type-options", "nosniff"),
    "referrer-policy-missing": ("referrer-policy", None),
    "permissions-policy-missing": ("permissions-policy", None),
}
COOKIE_RULES = {"cookie-samesite-weak", "cookie-secure-missing", "cookie-httponly-missing", "cookie-security-flags-missing"}
CONTENT_RULES = {"git-exposure", "environment-file-exposure", "backup-file-exposure", "log-file-exposure", "directory-listing"}
Verdict = dict[str, str]


def _verdict(state: str, detail: str, **extra: str) -> Verdict:
    return {"verdict": state, "detail": detail[:600], **extra}


def _url(record: dict[str, Any]) -> str:
    return str(record.get("last_url") or record.get("url") or record.get("target") or "")


def _cookie_name(record: dict[str, Any]) -> str:
    name = str(record.get("param") or "").strip()
    if name:
        return name
    match = re.search(r"cookie[^:]*:\s*([A-Za-z0-9_.-]+)", str(record.get("title") or ""), re.I)
    return match.group(1) if match else ""


def _set_cookies(result: HttpResult) -> list[str]:
    values = []
    for key, items in (result.raw_headers or {}).items():
        if key.lower() == "set-cookie":
            values.extend(items if isinstance(items, list) else [items])
    if not values:
        values = [value for key, value in result.headers.items() if key.lower() == "set-cookie"]
    return [str(value) for value in values]


class Retester:
    def __init__(self, http: AsyncHttpClient) -> None:
        self.http = http
        self.checks: dict[str, Callable[[dict[str, Any]], Awaitable[Verdict]]] = {
            **{family: self.header for family in HEADER_RULES},
            "clickjacking-protection-missing": self.clickjacking,
            **{family: self.cookie for family in COOKIE_RULES},
            "cors-arbitrary-origin": self.cors,
            "open-redirect": self.open_redirect,
            "cross-site-scripting": self.xss,
            **{family: self.content for family in CONTENT_RULES},
            "component-advisories": self.component,
        }

    async def get(self, url: str, **kwargs: Any) -> HttpResult | None:
        return await self.http.request("GET", url, allow_redirects=False, **kwargs)

    async def page(self, url: str) -> HttpResult | None:
        """Rendered page: hardening headers are judged where the browser lands."""
        return await self.http.request("GET", url, allow_redirects=True)

    async def run(self, record: dict[str, Any]) -> Verdict:
        family = canonical_vulnerability_family({**record, "url": _url(record)})
        check = self.checks.get(family)
        if family.startswith("eol:") or str(record.get("title", "")).startswith("Software sin soporte de seguridad"):
            check = self.component
        if not check:
            return _verdict(INCONCLUSIVE, f"Familia '{family}' sin reprueba determinista: requiere el motor original "
                                          "(escaneo completo) o el comando manual del hallazgo.", family=family)
        if not _url(record).startswith(("http://", "https://")):
            return _verdict(INCONCLUSIVE, "El hallazgo no tiene una URL HTTP reproducible.", family=family)
        try:
            return {**await check(record), "family": family}
        except Exception as exc:  # a retest must never crash the batch
            return _verdict(INCONCLUSIVE, f"Error durante la reprueba: {str(exc)[:200]}", family=family)

    async def header(self, record: dict[str, Any]) -> Verdict:
        family = canonical_vulnerability_family({**record, "url": _url(record)})
        name, expected = HEADER_RULES[family]
        result = await self.page(_url(record))
        if not result:
            return _verdict(UNREACHABLE, "Sin respuesta HTTP.")
        if not 200 <= result.status < 300:
            return _verdict(INCONCLUSIVE, f"HTTP {result.status}: no es la pagina evaluada originalmente.")
        value = next((v for k, v in result.headers.items() if k.lower() == name), "")
        present = bool(value) and (expected is None or expected in value.lower())
        if present:
            return _verdict(FIXED, f"HTTP {result.status}: {name}: {value[:160]}")
        return _verdict(PERSISTS, f"HTTP {result.status}: cabecera {name} ausente o invalida ({value[:80] or '-'})")

    async def clickjacking(self, record: dict[str, Any]) -> Verdict:
        result = await self.page(_url(record))
        if not result:
            return _verdict(UNREACHABLE, "Sin respuesta HTTP.")
        if not 200 <= result.status < 300:
            return _verdict(INCONCLUSIVE, f"HTTP {result.status}: no es la pagina evaluada originalmente.")
        headers = {k.lower(): v for k, v in result.headers.items()}
        xfo = headers.get("x-frame-options", "")
        ancestors = "frame-ancestors" in headers.get("content-security-policy", "").lower()
        if xfo.lower() in {"deny", "sameorigin"} or ancestors:
            return _verdict(FIXED, f"HTTP {result.status}: X-Frame-Options={xfo or '-'}; frame-ancestors={'si' if ancestors else 'no'}")
        return _verdict(PERSISTS, f"HTTP {result.status}: sin X-Frame-Options valido ni CSP frame-ancestors")

    async def cookie(self, record: dict[str, Any]) -> Verdict:
        name = _cookie_name(record)
        result = await self.get(_url(record))
        if not result:
            return _verdict(UNREACHABLE, "Sin respuesta HTTP.")
        cookies = [c for c in _set_cookies(result) if name and c.split("=", 1)[0].strip().lower() == name.lower()]
        if not name or not cookies:
            return _verdict(INCONCLUSIVE, f"La respuesta no emite la cookie '{name or '?'}'; puede requerir otra ruta o un flujo de sesion.")
        attributes = {part.strip().split("=", 1)[0].lower(): part.strip() for part in cookies[0].split(";")[1:]}
        samesite = attributes.get("samesite", "").split("=", 1)[-1].strip().lower() if "samesite" in attributes else ""
        family = canonical_vulnerability_family({**record, "url": _url(record)})
        missing = {
            "cookie-secure-missing": [] if "secure" in attributes else ["Secure"],
            "cookie-httponly-missing": [] if "httponly" in attributes else ["HttpOnly"],
            "cookie-samesite-weak": [] if samesite in {"lax", "strict"} else [f"SameSite={samesite or 'ausente'}"],
        }.get(family) or [flag for flag in ("secure", "httponly", "samesite") if flag not in attributes]
        shown = cookies[0].split(";", 1)[-1].strip()[:160]
        if missing:
            return _verdict(PERSISTS, f"Set-Cookie {name}: atributos ({shown}); falta {', '.join(missing)}")
        return _verdict(FIXED, f"Set-Cookie {name}: atributos correctos ({shown})")

    async def cors(self, record: dict[str, Any]) -> Verdict:
        origin = f"https://st-retest-{secrets.token_hex(4)}.example"
        result = await self.get(_url(record), headers={"Origin": origin})
        if not result:
            return _verdict(UNREACHABLE, "Sin respuesta HTTP.")
        headers = {k.lower(): v for k, v in result.headers.items()}
        acao = headers.get("access-control-allow-origin", "")
        if acao == origin:
            return _verdict(PERSISTS, f"Origin={origin} reflejado; Allow-Credentials={headers.get('access-control-allow-credentials', '-')}")
        if result.status >= 500:
            return _verdict(INCONCLUSIVE, f"HTTP {result.status}.")
        return _verdict(FIXED, f"HTTP {result.status}: Origin={origin} no reflejado (Access-Control-Allow-Origin={acao or '-'})")

    async def open_redirect(self, record: dict[str, Any]) -> Verdict:
        url, param = _url(record), str(record.get("param") or "")
        query = parse_qsl(urlsplit(url).query, keep_blank_values=True)
        if not param and len(query) == 1:
            param = query[0][0]
        if not param:
            return _verdict(INCONCLUSIVE, "Sin parametro identificado para la redireccion.")
        host = f"st-retest-{secrets.token_hex(4)}.example"
        parts = urlsplit(url)
        query = [(k, v) for k, v in query if k != param] + [(param, f"https://{host}/")]
        result = await self.get(urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), "")))
        if not result:
            return _verdict(UNREACHABLE, "Sin respuesta HTTP.")
        location = next((v for k, v in result.headers.items() if k.lower() in {"location", "refresh"}), "")
        meta = re.search(r'http-equiv=["\']?refresh[^>]+url=([^"\'>\s]+)', result.text[:20000], re.I)
        target = urljoin(url, location.split("url=", 1)[-1].strip() if location else (meta.group(1) if meta else ""))
        if urlsplit(target).hostname == host:
            return _verdict(PERSISTS, f"HTTP {result.status}: redirige a {target}")
        if result.status >= 500:
            return _verdict(INCONCLUSIVE, f"HTTP {result.status}.")
        return _verdict(FIXED, f"HTTP {result.status}: no redirige al host externo de control ({location[:120] or 'sin Location'})")

    async def xss(self, record: dict[str, Any]) -> Verdict:
        validation = record.get("validation") or {}
        payload = str(validation.get("payload") or record.get("payload") or "")
        probe = str(validation.get("probe_url") or _url(record))
        if not payload or validation.get("state") != "CONFIRMED":
            return _verdict(INCONCLUSIVE, "No hay un payload confirmado por validacion diferencial que reprobar.")
        result = await self.get(probe)
        if not result:
            return _verdict(UNREACHABLE, "Sin respuesta HTTP.")
        proof = unsafe_reflection(result, payload)
        if proof:
            return _verdict(PERSISTS, f"HTTP {result.status}: {proof}; payload {payload[:80]}")
        if result.status >= 500 or result.status in {403, 406, 429}:
            return _verdict(INCONCLUSIVE, f"HTTP {result.status}: respuesta de bloqueo o error; no demuestra correccion.")
        return _verdict(FIXED, f"HTTP {result.status}: el payload ya no se refleja como marcado ejecutable")

    async def content(self, record: dict[str, Any]) -> Verdict:
        url = _url(record)
        result = await self.get(url)
        if not result:
            return _verdict(UNREACHABLE, "Sin respuesta HTTP.")
        if result.status in {404, 410}:
            return _verdict(FIXED, f"HTTP {result.status}: el recurso ya no se sirve")
        if result.status in {401, 403}:
            return _verdict(FIXED, f"HTTP {result.status}: el recurso ya no es accesible sin autenticacion")
        if result.status != 200:
            return _verdict(INCONCLUSIVE, f"HTTP {result.status}.")
        parts = urlsplit(url)
        stem = parts.path.rsplit("/", 1)[0]
        control_url = urlunsplit((parts.scheme, parts.netloc, f"{stem}/scan-titan-404-control-{secrets.token_hex(4)}", "", ""))
        control = await self.get(control_url)
        text = result.text[:200000]
        markers = [m for m in PathDiscoveryModule.SENSITIVE_CONTENT if m.lower() in text.lower()]
        listing = bool(PathDiscoveryModule.LISTING_SIGNATURES.search(text[:20000]))
        log = AdvancedLogicModule.log_proof(text, result.content_type)
        same_as_control = bool(control and control.status == 200 and similarity(control.text[:60000], text[:60000]) >= 0.90)
        if (markers or listing or log) and not same_as_control:
            proof = log.get("detail") if log else ("listado de directorio" if listing else ", ".join(markers[:3]))
            return _verdict(PERSISTS, f"HTTP 200 con contenido probatorio ({proof}); control {control.status if control else '-'}")
        if same_as_control:
            return _verdict(FIXED, "HTTP 200 identico a una ruta inexistente (pagina comodin): el contenido ya no se expone")
        return _verdict(INCONCLUSIVE, "HTTP 200 sin el contenido probatorio original pero distinto de una ruta inexistente; revisar manualmente")

    async def component(self, record: dict[str, Any]) -> Verdict:
        from version_intelligence import extract_components, load_fingerprints

        endpoint = str(record.get("endpoint") or "")
        product = endpoint.split(":", 1)[0]
        match = re.search(r"version observada=([^;]+);", str(record.get("last_evidence") or ""))
        version = (match.group(1).strip() if match else endpoint.split(":", 1)[-1]).strip()
        url = _url(record).split("#", 1)[0]
        result = await self.get(url)
        if not result:
            return _verdict(UNREACHABLE, "Sin respuesta HTTP.")
        if result.status != 200:
            return _verdict(INCONCLUSIVE, f"HTTP {result.status}: la evidencia original no esta disponible; no demuestra actualizacion.")
        header_text = " ".join(f"{k}: {v}" for k, v in result.headers.items())
        observed = extract_components(header_text, url, "header") + extract_components(result.text, url, "content")
        observed += load_fingerprints().scan_text(result.text, url, "content")
        versions = sorted({item["version"] for item in observed if item["product"].lower() == product.lower()})
        if version in versions:
            return _verdict(PERSISTS, f"{product} {version} sigue expuesto en {url}")
        if versions:
            return _verdict(FIXED, f"{product} ahora expone version {', '.join(versions)} (antes {version})")
        return _verdict(INCONCLUSIVE, f"{product} no expone version en {url}; ocultar la version no demuestra actualizacion.")


def select_records(state: dict[str, Any], selector: str) -> list[tuple[str, dict[str, Any]]]:
    records = [(key, record) for key, record in (state.get("findings") or {}).items() if isinstance(record, dict)]
    selector = selector.strip()
    if selector.lower() == "all":
        return [(k, r) for k, r in records if r.get("state") == "ACTIVE" and not finding_quality_exclusion(r) and not is_discarded(r)]
    if selector.lower().startswith("target="):
        needle = selector.split("=", 1)[1].lower()
        return [(k, r) for k, r in records if r.get("state") == "ACTIVE" and needle in str(r.get("target", "")).lower()
                and not finding_quality_exclusion(r) and not is_discarded(r)]
    wanted = {item.strip().upper() for item in selector.split(",") if item.strip()}
    return [(k, r) for k, r in records
            if str(r.get("canonical_id", "")).upper() in wanted or k.upper() in wanted
            or wanted & {str(x).upper() for x in r.get("legacy_ids") or []}]


def apply_verdict(record: dict[str, Any], verdict: Verdict, now: str) -> None:
    record["last_retest"] = {"at": now, **verdict}
    if verdict["verdict"] == PERSISTS:
        record["last_seen"] = now
        if record.get("state") != "ACTIVE":
            record.update(previous_state=record.get("state", ""), state="ACTIVE", state_changed_at=now,
                          reappeared_at=now, regression_count=int(record.get("regression_count") or 0) + 1)
    elif verdict["verdict"] == FIXED and record.get("state") == "ACTIVE":
        record.update(previous_state="ACTIVE", state="NOT_SEEN", state_changed_at=now, retired_by="retest")


async def retest(state_path: Path, selector: str, reports_dir: Path, *, verify_tls: bool = False,
                 dry_run: bool = False) -> dict[str, Any]:
    state = json.loads(state_path.read_text(encoding="utf-8"))
    selected = select_records(state, selector)
    now = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S")
    connector = aiohttp.TCPConnector(ssl=None if verify_tls else False, limit=8)
    results = []
    async with aiohttp.ClientSession(connector=connector, headers={"User-Agent": "Mozilla/5.0 Scan-Titan-Retest"}) as session:
        tester = Retester(AsyncHttpClient(session, asyncio.Semaphore(4), ScanLimits(timeout=15), verify_tls=verify_tls))
        for key, record in selected:
            verdict = await tester.run(record)
            results.append({"id": record.get("canonical_id", key), "target": record.get("target", ""),
                            "title": record.get("title", ""), "severity": record.get("severity", ""),
                            "url": _url(record), "state_before": record.get("state", ""), **verdict})
            if not dry_run:
                apply_verdict(record, verdict, now)
    if not dry_run and selected:
        tmp = state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(state_path)
    summary = {state_name: sum(1 for item in results if item["verdict"] == state_name)
               for state_name in (PERSISTS, FIXED, INCONCLUSIVE, UNREACHABLE)}
    report = {"schema": "scan_titan_retest_v1", "date": now, "selector": selector, "dry_run": dry_run,
              "summary": summary, "results": results}
    reports_dir.mkdir(parents=True, exist_ok=True)
    out = reports_dir / f"retest_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    report["report_file"] = str(out)
    return report


def main(argv: list[str], state_path: Path, reports_dir: Path) -> int:
    parser = argparse.ArgumentParser(prog="python main.py --retest",
                                     description="Reprueba hallazgos registrados sin credenciales.")
    parser.add_argument("selector", help="IDs STV separados por coma, 'all' o 'target=<texto>'")
    parser.add_argument("--dry-run", action="store_true", help="No modificar el estado; solo informar")
    parser.add_argument("--verify-tls", action="store_true", help="Verificar certificados TLS")
    args = parser.parse_args(argv)
    if not state_path.is_file():
        print(f"[-] No existe el estado {state_path}")
        return 2
    report = asyncio.run(retest(state_path, args.selector, reports_dir, verify_tls=args.verify_tls, dry_run=args.dry_run))
    if not report["results"]:
        print(f"[-] Ningun hallazgo coincide con '{args.selector}'.")
        return 1
    for item in report["results"]:
        print(f"[{item['verdict']:<13}] {item['id']} | {item['severity']:<8} | {item['title'][:70]} | {item['detail'][:140]}")
    print("[+] Resumen: " + ", ".join(f"{k}={v}" for k, v in report["summary"].items())
          + f" | reporte: {report['report_file']}" + (" | sin cambios de estado (--dry-run)" if args.dry_run else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], Path("audit_reports/scan_titan_state.json"), Path("audit_reports")))
