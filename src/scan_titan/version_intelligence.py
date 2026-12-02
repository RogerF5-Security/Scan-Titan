"""Offline-first, source-attributed component version and support checks."""
from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import aiohttp
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version


RETIRE_URL = 'https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v4.json'
PHP_URL = 'https://api.github.com/repos/php/php-src/security-advisories?per_page=100'
APACHE_URL = 'https://httpd.apache.org/security/vulnerabilities-httpd.json'
LIFECYCLE_PRODUCTS = ('php', 'python', 'django', 'nodejs', 'openssl',
                      'apache-http-server', 'nginx', 'tomcat', 'jquery', 'dotnet')
ALIASES = {
    'php': 'php', 'apache': 'apache-http-server', 'apache httpd': 'apache-http-server',
    'nginx': 'nginx', 'openssl': 'openssl', 'python': 'python', 'django': 'django',
    'node.js': 'nodejs', 'nodejs': 'nodejs', 'apache tomcat': 'tomcat', 'tomcat': 'tomcat',
    'jquery': 'jquery', 'jquery ui': 'jquery-ui', 'jquery-ui': 'jquery-ui',
    'bootstrap': 'bootstrap', 'angularjs': 'angularjs', 'angular.js': 'angularjs',
    'lodash': 'lodash', 'moment': 'moment.js', 'moment.js': 'moment.js',
    'handlebars': 'handlebars', 'dompurify': 'dompurify', 'axios': 'axios',
    'vue': 'vue', 'react': 'react', 'dotnet': 'dotnet', '.net': 'dotnet',
}
for _library in ('jquery-migrate', 'jquery-validation', 'jquery-mobile', 'knockout',
                 'tinyMCE', 'YUI', 'prototypejs', 'ember', 'dojo', '@angular/core',
                 'backbone.js', 'mustache.js', 'plupload', 'react-dom', 'ckeditor',
                 'ckeditor5', 'ExtJS', 'svelte', 'markdown-it', 'jszip', 'chart.js',
                 'highcharts', 'select2', 'ua-parser-js', 'pdf.js', 'threejs',
                 'highlightjs', 'marked', 'alpinejs', 'd3', 'video.js', 'quill', 'swiper'):
    ALIASES[_library.lower()] = _library
_NAMES = '|'.join(re.escape(name) for name in sorted(ALIASES, key=len, reverse=True))
_COMPONENT_PATTERN = re.compile(
    rf'(?<![\w-])(?P<name>{_NAMES})(?:\.min)?(?:\.js)?[\s/@:_=-]+v?'
    r'(?P<version>\d+(?:\.\d+){1,3}(?:[-+~][A-Za-z0-9._+~-]+)?)', re.I,
)


def extract_components(text: str, url: str, source: str) -> list[dict[str, str]]:
    """Read explicit product/version markers, never guess from age or filenames alone."""
    return [dict(product=ALIASES[m['name'].lower()], version=m['version'], url=url,
                 source=source, evidence=m.group(0)[:180])
            for m in list(_COMPONENT_PATTERN.finditer(text[:65536]))[:30]]


KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
RETIRE_VERSION = r'[0-9][0-9.a-z_\-]+'
_NUMERIC_VERSION = re.compile(r'(\d+(?:\.\d+){1,3})(.*)')
# Suffixes that belong to a file name, not to the version (jquery-3.4.1.min.js).
_FILE_SUFFIXES = {'', '.min', '.slim', '.slim.min', '.js', '.min.js'}
CATALOG_PATH = Path(__file__).resolve().parents[2] / 'data' / 'version_catalog.json'


def normalize_version(raw: str) -> str:
    """Exact numeric version, or the raw text when it is a pre-release/build.

    Non-numeric results never reach the advisory ranges (issues() requires a
    numeric version), so a beta or vendor build cannot produce a false match.
    """
    match = _NUMERIC_VERSION.fullmatch(str(raw or '').strip())
    if not match:
        return ''
    return match.group(1) if match.group(2).lower() in _FILE_SUFFIXES else str(raw).strip()


def _retire_regex(pattern: str) -> re.Pattern[str] | None:
    """RetireJS ships JavaScript regexes with a §§version§§ placeholder."""
    source = pattern.replace('§§version§§', f'({RETIRE_VERSION})')
    source = re.sub(r'\(\?<(?![=!])', '(?P<', source)
    try:
        return re.compile(source)
    except re.error:
        return None


class Fingerprints:
    """Version extractors from the local RetireJS catalog.

    Only evidence inside the served file counts toward findings: content
    patterns and exact file hashes. URL/file-name patterns are kept as hints
    in reconnaissance because a renamed or patched file would mislead them.
    """

    MAX_TEXT = 1_500_000

    def __init__(self, retire: dict[str, Any]) -> None:
        self.content: list[tuple[str, re.Pattern[str]]] = []
        self.names: list[tuple[str, re.Pattern[str]]] = []
        self.hashes: dict[str, tuple[str, str]] = {}
        self.npm: dict[str, str] = {}
        self.products: set[str] = set()
        for product, entry in (retire or {}).items():
            if not isinstance(entry, dict) or product == 'retire-example':
                continue
            self.products.add(product)
            extractors = entry.get('extractors') or {}
            for pattern in extractors.get('filecontent', []) or []:
                compiled = _retire_regex(pattern)
                if compiled:
                    self.content.append((product, compiled))
            for pattern in [*(extractors.get('uri') or []), *(extractors.get('filename') or [])]:
                compiled = _retire_regex(pattern)
                if compiled:
                    self.names.append((product, compiled))
            for digest, version in (extractors.get('hashes') or {}).items():
                self.hashes[str(digest).lower()] = (product, str(version))
            npm = str(entry.get('npmname') or '').lower()
            if npm:
                self.npm.setdefault(npm, product)
            self.npm.setdefault(product.lower(), product)

    def scan_text(self, text: str, url: str, source: str) -> list[dict[str, str]]:
        text = text[:self.MAX_TEXT]
        found: dict[tuple[str, str], dict[str, str]] = {}
        for product, pattern in self.content:
            match = pattern.search(text)
            if not match:
                continue
            version = normalize_version(match.group(1))
            if not version or (product, version) in found:
                continue
            start, end = match.span(1)
            snippet = text[max(0, start - 70):end + 30].replace('\n', ' ')
            found[(product, version)] = dict(product=product, version=version, url=url, source=source,
                                             evidence=f'contenido: ...{snippet}...', marker=match.group(1))
        digest = hashlib.sha1(text.encode('utf-8', 'surrogatepass')).hexdigest()
        if digest in self.hashes:
            product, raw = self.hashes[digest]
            version = normalize_version(raw)
            if version:
                found[(product, version)] = dict(product=product, version=version, url=url, source='javascript_hash',
                                                 evidence=f'SHA-1 exacto del archivo={digest} (RetireJS)', sha1=digest)
        return list(found.values())

    def name_hints(self, url: str) -> list[dict[str, str]]:
        hints = []
        for product, pattern in self.names:
            match = pattern.search(url)
            if match and normalize_version(match.group(1)):
                hints.append(dict(product=product, version=normalize_version(match.group(1)), url=url,
                                  source='nombre_de_archivo', state='HINT_NOT_EVIDENCE'))
        return hints[:5]

    def npm_product(self, package: str) -> str:
        return self.npm.get(str(package or '').lower(), '')


_FP_CACHE: dict[str, Any] = {}


def load_fingerprints(path: Path | None = None) -> Fingerprints:
    path = Path(path or CATALOG_PATH)
    try:
        key = f'{path}|{path.stat().st_mtime}'
    except OSError:
        return Fingerprints({})
    if _FP_CACHE.get('key') != key:
        _FP_CACHE.update(key=key, value=Fingerprints(VersionCatalog(path).source('retirejs')))
    return _FP_CACHE['value']


_PNPM_PATH = re.compile(r'node_modules/\.pnpm/(@[^/@+]+\+[^/@]+|[^/@]+)@(\d+\.\d+\.\d+)(?=[_/])')
_YARN_CACHE_PATH = re.compile(r'\.yarn/(?:cache|unplugged)/([a-z0-9][a-z0-9._-]*?)-npm-(\d+\.\d+\.\d+)-')


def fingerprint_source_map(source_map: dict[str, Any], map_url: str, fingerprints: Fingerprints) -> list[dict[str, str]]:
    """Exact versions from a source map: pnpm/yarn store paths and embedded sources."""
    found: dict[tuple[str, str], dict[str, str]] = {}
    for path in [str(item) for item in (source_map.get('sources') or [])[:5000]]:
        for pattern in (_PNPM_PATH, _YARN_CACHE_PATH):
            match = pattern.search(path)
            if not match:
                continue
            product = fingerprints.npm_product(match.group(1).replace('+', '/'))
            if product:
                found.setdefault((product, match.group(2)), dict(
                    product=product, version=match.group(2), url=map_url, source='source_map',
                    evidence=f'ruta del paquete en el source map: {path[:200]}', marker=match.group(2)))
    for index, code in enumerate((source_map.get('sourcesContent') or [])[:80]):
        if isinstance(code, str):
            for item in fingerprints.scan_text(code[:400_000], f'{map_url}#source={index}', 'source_map'):
                found.setdefault((item['product'], item['version']), item)
    return list(found.values())


def lockfile_observations(name: str, text: str, url: str, fingerprints: Fingerprints,
                          package_json: dict[str, Any] | None = None) -> list[dict[str, str]]:
    """Runtime dependencies from an exposed npm lockfile.

    package-lock.json marks development packages; they are skipped because a
    build tool is not served to users. yarn.lock has no such flag, so it is only
    used for packages that package.json declares as runtime dependencies.
    """
    found: dict[tuple[str, str], dict[str, str]] = {}

    def add(package: str, version: str, evidence: str) -> None:
        product = fingerprints.npm_product(package)
        version = normalize_version(version)
        if product and version:
            found.setdefault((product, version), dict(product=product, version=version, url=url, source='lockfile',
                                                      evidence=evidence[:200], marker=version))

    if name == 'package-lock.json':
        try:
            data = json.loads(text)
        except ValueError:
            return []
        if not isinstance(data, dict) or 'lockfileVersion' not in data:
            return []
        for key, meta in (data.get('packages') or {}).items():
            if isinstance(meta, dict) and key.startswith('node_modules/') and not meta.get('dev'):
                package = key.rsplit('node_modules/', 1)[-1]
                add(package, str(meta.get('version', '')), f'{name}: "{key}" version {meta.get("version")}')
        for package, meta in (data.get('dependencies') or {}).items():
            if isinstance(meta, dict) and not meta.get('dev'):
                add(package, str(meta.get('version', '')), f'{name}: "{package}" version {meta.get("version")}')
    elif name == 'yarn.lock' and package_json:
        if 'yarn lockfile' not in text[:400].lower() and '__metadata:' not in text[:2000]:
            return []
        runtime = {str(k).lower() for k in (package_json.get('dependencies') or {})}
        for block in re.finditer(r'^"?((?:@[^/@\s"]+/)?[^@\s",]+)@[^\n]*:\n(?:[ \t]+[^\n]*\n)*?[ \t]+version:?\s+"?(\d+\.\d+\.\d+)"?',
                                 text, re.M):
            if block.group(1).lower() in runtime:
                add(block.group(1), block.group(2), f'{name}: {block.group(1)} version {block.group(2)}')
    return list(found.values())


def version_check_command(url: str, version: str, source: str) -> str:
    """Command that prints the exact evidence of the observed version.

    URL and version come from the target. Both are quoted for the analyst's
    shell (typographic quotes, $(...), backticks) and "--" keeps the URL from
    ever being read as a curl option.
    """
    from modules.common import posix_quote, powershell_literal, powershell_quote

    windows = os.name == 'nt'
    curl = 'curl.exe' if windows else 'curl'
    target = powershell_quote(url) if windows else posix_quote(url)
    if source in {'header', 'nmap', 'whatweb_technologies', 'wappy_technologies', 'services', 'ports_services'}:
        return f'{curl} -k -sS -I --max-time 20 -- {target}'
    if source == 'javascript_hash':
        if windows:
            return (f'{curl} -k -sS --max-time 30 -o "$env:TEMP\\st_component.js" -- {target}; '
                    '(Get-FileHash -Algorithm SHA1 "$env:TEMP\\st_component.js").Hash')
        return f'{curl} -k -sS --max-time 30 -- {target} | sha1sum'
    pattern = '.{0,70}' + re.escape(version) + '.{0,30}'
    if windows:
        return (f"$b = ({curl} -k -sS --max-time 30 -- {target}) -join \"`n\"; "
                f"[regex]::Matches($b, {powershell_literal(pattern)}) | Select-Object -First 3 -ExpandProperty Value")
    return f"{curl} -k -sS --max-time 30 -- {target} | grep -oE -- {posix_quote(pattern)} | head -3"


async def download_json(session: aiohttp.ClientSession, url: str) -> Any:
    async with session.get(url) as response:
        response.raise_for_status()
        chunks = bytearray()
        async for chunk in response.content.iter_chunked(65536):
            chunks.extend(chunk)
            if len(chunks) > 5_000_000:
                raise ValueError('catalogo demasiado grande')
        return json.loads(chunks)


class VersionCatalog:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.data: dict[str, Any] = {'schema': 1, 'sources': {}}
        self.diagnostics: list[str] = []
        try:
            loaded = json.loads(path.read_text(encoding='utf-8'))
            if loaded.get('schema') == 1 and isinstance(loaded.get('sources'), dict):
                self.data = loaded
        except (OSError, ValueError, AttributeError):
            pass

    async def refresh(self, *, force: bool = False, days: int = 7) -> dict[str, int]:
        """Fetch public catalogs only; no target URLs or inventories leave the machine."""
        urls = {'retirejs': RETIRE_URL, 'php_advisories': PHP_URL, 'apache_advisories': APACHE_URL,
                'cisa_kev': KEV_URL}
        urls.update({f'eol:{p}': f'https://endoflife.date/api/v1/products/{p}/'
                     for p in LIFECYCLE_PRODUCTS})
        semaphore = asyncio.Semaphore(3)
        changed = 0
        now = dt.datetime.now(dt.timezone.utc)
        sources = dict(self.data['sources'])

        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=12),
                                         headers={'User-Agent': 'Scan-Titan-Version-Catalog/1.0',
                                                  'Accept-Encoding': 'gzip, deflate'}) as session:
            async def fetch(key: str, url: str) -> None:
                nonlocal changed
                old = sources.get(key, {})
                try:
                    age = now - dt.datetime.fromisoformat(old.get('fetched_at', ''))
                    if not force and age < dt.timedelta(days=days):
                        return
                except (ValueError, TypeError):
                    pass
                async with semaphore:
                    try:
                        parsed = await download_json(session, url)
                        if key == 'php_advisories' and isinstance(parsed, list) and len(parsed) == 100:
                            for page in range(2, 11):
                                batch = await download_json(session, f'{url}&page={page}')
                                if not isinstance(batch, list):
                                    raise ValueError('pagina de avisos PHP invalida')
                                parsed.extend(batch)
                                if len(batch) < 100:
                                    break
                            else:
                                raise ValueError('paginacion PHP incompleta; se conserva cache anterior')
                        if key == 'retirejs':
                            valid = isinstance(parsed, dict) and 'jquery' in parsed
                        elif key in {'php_advisories', 'apache_advisories'}:
                            valid = isinstance(parsed, list) and bool(parsed) and all(isinstance(r, dict) for r in parsed)
                        elif key == 'cisa_kev':
                            items = parsed.get('vulnerabilities') if isinstance(parsed, dict) else None
                            valid = isinstance(items, list) and bool(items) and all('cveID' in r for r in items[:50])
                            if valid:
                                # Keep only what the correlation needs; the full feed is several MB.
                                parsed = {'catalogVersion': parsed.get('catalogVersion', ''),
                                          'vulnerabilities': [{'cveID': r.get('cveID'), 'dateAdded': r.get('dateAdded', ''),
                                                               'knownRansomwareCampaignUse': r.get('knownRansomwareCampaignUse', '')}
                                                              for r in items if isinstance(r, dict)]}
                        else:
                            result = parsed.get('result') if isinstance(parsed, dict) else None
                            valid = isinstance(result, dict) and isinstance(result.get('releases'), list)
                        if not valid:
                            raise ValueError('esquema de catalogo inesperado')
                        raw = json.dumps(parsed, sort_keys=True, separators=(',', ':')).encode()
                        sources[key] = dict(url=url, fetched_at=now.isoformat(),
                                            sha256=hashlib.sha256(raw).hexdigest(), data=parsed)
                        changed += 1
                    except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as exc:
                        self.diagnostics.append(f'{key}: {str(exc)[:150]}')

            tasks = [asyncio.create_task(fetch(k, u)) for k, u in urls.items()]
            try:
                await asyncio.wait_for(asyncio.gather(*tasks), timeout=35)
            except asyncio.TimeoutError:
                self.diagnostics.append('Actualizacion parcial: limite global de 35s')
            finally:
                for task in tasks:
                    if not task.done():
                        task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
        if changed:
            self.data = dict(schema=1, sources=sources)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix('.tmp')
            tmp.write_text(json.dumps(self.data, ensure_ascii=False, separators=(',', ':')), encoding='utf-8')
            tmp.replace(self.path)
        return {'sources': len(sources), 'updated': changed, 'errors': len(self.diagnostics)}

    def source(self, key: str) -> Any:
        return self.data['sources'].get(key, {}).get('data', {})

    def kev(self) -> dict[str, dict[str, str]]:
        """CISA Known Exploited Vulnerabilities, indexed by CVE (empty if never downloaded)."""
        feed = self.source('cisa_kev') or {}
        return {str(item.get('cveID')).upper(): item for item in feed.get('vulnerabilities', []) if item.get('cveID')}

    def issues(self, product: str, version: str, today: dt.date | None = None) -> list[dict[str, Any]]:
        # Distribution suffixes may identify backported fixes. Never strip them.
        if not re.fullmatch(r'\d+(?:\.\d+){1,3}', version):
            return []
        current = Version(version)
        today = today or dt.date.today()
        issues: list[dict[str, Any]] = []
        releases = self.source(f'eol:{product}').get('result', {}).get('releases', [])
        for release in sorted(releases, key=lambda r: len(str(r.get('name', ''))), reverse=True):
            cycle = str(release.get('name', ''))
            if version != cycle and not version.startswith(cycle + '.'):
                continue
            date = release.get('eolFrom')
            if isinstance(date, str) and date[:10] < today.isoformat():
                issues.append(dict(id=f'EOL-{product}-{cycle}', kind='eol', severity='Medium',
                                   cycle=cycle,
                                   fixed='rama con soporte de seguridad',
                                   reference=f'https://endoflife.date/{product}',
                                   detail=f'Rama {cycle}; soporte de seguridad finalizado el {date[:10]}'))
            break
        if len(version.split('.')) < 3:
            return issues
        retire = self.source('retirejs')
        library = next((v for k, v in retire.items() if k.lower() == product.lower()), {})
        for item in library.get('vulnerabilities', []):
            try:
                if not item.get('below') or current >= Version(item['below']):
                    continue
                if item.get('atOrAbove') and current < Version(item['atOrAbove']):
                    continue
            except InvalidVersion:
                continue
            ids = item.get('identifiers', {})
            identifier = ','.join(ids.get('CVE', [])) or ids.get('githubID') or f"RETIRE-{ids.get('retid', item['below'])}"
            if identifier.startswith('CVE-XXXX'):
                continue
            issues.append(dict(id=identifier, kind='advisory', severity=str(item.get('severity', 'medium')).title(),
                               fixed=item['below'], reference='; '.join(item.get('info', [])[:3]),
                               detail=f"Rango: >= {item.get('atOrAbove', '0')}, < {item['below']}. {ids.get('summary', '')}"))
        if product == 'php':
            for advisory in self.source('php_advisories') or []:
                if advisory.get('withdrawn_at'):
                    continue
                for affected in advisory.get('vulnerabilities', []):
                    fixed = str(affected.get('patched_versions') or '').strip()
                    # PHP advisories frequently list '<8.x.y' separately for each branch.
                    if not re.fullmatch(r'\d+\.\d+\.\d+', fixed) or fixed.split('.')[:2] != version.split('.')[:2]:
                        continue
                    try:
                        spec = SpecifierSet(affected.get('vulnerable_version_range', ''))
                        if not str(spec) or current not in spec:
                            continue
                    except (InvalidSpecifier, InvalidVersion):
                        continue
                    issues.append(dict(id=advisory.get('cve_id') or advisory.get('ghsa_id'), kind='advisory',
                                       severity=str(advisory.get('severity', 'medium')).title(), fixed=fixed,
                                       reference=advisory.get('html_url', ''),
                                       detail=f"Rango {spec}; paquete/modulo {affected.get('package', {}).get('name', 'php-src')}. "
                                              f"{advisory.get('summary', '')}. La configuracion y los parches del proveedor requieren validacion."))
                    break
        if product == 'apache-http-server':
            for advisory in self.source('apache_advisories') or []:
                state = (advisory.get('cveMetadata', {}).get('state')
                         or advisory.get('CVE_data_meta', {}).get('STATE'))
                if state and state.upper() not in {'PUBLISHED', 'PUBLIC'}:
                    continue
                cna = advisory.get('containers', {}).get('cna', {})
                identifier = (advisory.get('cveMetadata', {}).get('cveId')
                              or advisory.get('CVE_data_meta', {}).get('ID'))
                matched = False
                for affected in cna.get('affected', []):
                    if affected.get('product') != 'Apache HTTP Server':
                        continue
                    for interval in affected.get('versions', []):
                        if interval.get('status') != 'affected' or interval.get('changes'):
                            continue
                        try:
                            start = Version(interval['version'])
                            if interval.get('lessThan'):
                                matched |= start <= current < Version(interval['lessThan'])
                            elif interval.get('lessThanOrEqual'):
                                matched |= start <= current <= Version(interval['lessThanOrEqual'])
                            else:
                                matched |= start == current
                        except (KeyError, InvalidVersion):
                            continue
                for vendor in advisory.get('affects', {}).get('vendor', {}).get('vendor_data', []):
                    for affected in vendor.get('product', {}).get('product_data', []):
                        if affected.get('product_name') != 'Apache HTTP Server':
                            continue
                        for interval in affected.get('version', {}).get('version_data', []):
                            if isinstance(interval, dict) and interval.get('version_affected') == '=':
                                matched |= interval.get('version_value') == version
                if matched and identifier:
                    level = next((m.get('other', {}).get('content', {}).get('text')
                                  for m in cna.get('metrics', []) if isinstance(m.get('other', {}).get('content'), dict)), None)
                    if not level:
                        level = next((m.get('other') for m in advisory.get('impact', []) if isinstance(m.get('other'), str)), '')
                    severity = {'critical': 'Critical', 'important': 'High', 'moderate': 'Medium', 'low': 'Low'}.get(str(level).lower(), 'Medium')
                    issues.append(dict(id=identifier, kind='advisory', severity=severity,
                                       fixed='una version corregida indicada por Apache',
                                       reference=f'https://httpd.apache.org/security/vulnerabilities_24.html#{identifier}',
                                       detail=f'{cna.get("title") or advisory.get("CVE_data_meta", {}).get("TITLE", "Aviso Apache")}. '
                                              'Coincidencia con rango/entrada del proveedor; validar modulos habilitados, plataforma y backports.'))
        return issues


class VersionAuditor:
    name = 'component_versions'

    SOURCE_RANK = {'javascript_hash': 0, 'lockfile': 1, 'javascript_content': 2, 'source_map': 3, 'header': 4}
    LOCKFILES = ('package-lock.json', 'yarn.lock')

    def __init__(self, catalog: VersionCatalog) -> None:
        self.catalog = catalog
        self._fingerprints: Fingerprints | None = None

    def fingerprints(self) -> Fingerprints:
        if self._fingerprints is None:
            source = getattr(self.catalog, 'source', None)
            self._fingerprints = Fingerprints(source('retirejs') if callable(source) else {})
        return self._fingerprints

    async def _lockfiles(self, ctx: Any, fingerprints: Fingerprints) -> list[dict[str, str]]:
        """npm lockfiles served from the web root give exact runtime versions.

        A result only counts when the body parses as the expected lockfile
        format, so catch-all pages and soft-404 responses produce nothing.
        """
        if not fingerprints.npm or not hasattr(ctx.http, 'request'):
            return []  # nothing to correlate a lockfile with
        origin = urlsplit(ctx.target.url)
        base = f'{origin.scheme}://{origin.netloc}'
        found: list[dict[str, str]] = []
        package_json: dict[str, Any] | None = None
        for name in ('package.json', *self.LOCKFILES):
            if ctx.should_stop():
                break
            url = f'{base}/{name}'
            response = await ctx.http.request('GET', url, timeout=min(8, ctx.limits.timeout), allow_redirects=False)
            if not response or response.status != 200 or 'html' in str(getattr(response, 'content_type', '')).lower():
                continue
            if name == 'package.json':
                try:
                    data = json.loads(response.text)
                    package_json = data if isinstance(data, dict) and isinstance(data.get('dependencies'), dict) else None
                except ValueError:
                    package_json = None
                continue
            items = lockfile_observations(name, response.text, url, fingerprints, package_json)
            if items:
                ctx.recon.setdefault('exposed_lockfiles', []).append({'url': url, 'packages_matched': len(items)})
            found.extend(items)
        return found

    async def run(self, ctx: Any) -> list[Any]:
        from modules.common import Finding, run_bounded

        fingerprints = self.fingerprints()
        observations = list(getattr(ctx.http, 'version_observations', []))
        for key in ('whatweb_technologies', 'wappy_technologies', 'component_observations'):
            for item in ctx.recon.get(key, []) or []:
                if not isinstance(item, dict):
                    continue
                if item.get('product') in fingerprints.products and item.get('version'):
                    # Exact observation from file content, hash, source map or lockfile.
                    observations.append(dict(item))
                    continue
                name = str(item.get('name') or item.get('product') or '').lower()
                product = ALIASES.get(name, name if name in ALIASES.values() else '')
                for version in re.findall(r'\d+(?:\.\d+){1,3}(?:[-+~][A-Za-z0-9._+~-]+)?', str(item.get('version', ''))):
                    if product:
                        observations.append(dict(product=product, version=version, url=item.get('url') or ctx.target.url,
                                                 source=key, evidence=str(item.get('evidence') or item)[:500]))
        for key in ('technologies', 'services', 'ports_services', 'js_libraries'):
            for item in ctx.recon.get(key, []) or []:
                observations.extend(extract_components(str(item), ctx.target.url, key))
        origin = urlsplit(ctx.target.url)
        scripts = []
        for raw in ctx.recon.get('js_libraries', []) or []:
            if not isinstance(raw, str):
                continue
            parsed = urlsplit(raw)
            if ((parsed.scheme, parsed.netloc) == (origin.scheme, origin.netloc)
                    and parsed.path.lower().endswith('.js') and raw not in scripts):
                scripts.append(raw)

        scanned = {str(item.get('url')) for item in (ctx.recon.get('javascript_recon') or {}).get('scripts', [])
                   if isinstance(item, dict) and item.get('fingerprinted')}

        async def script_probe(url: str) -> None:
            if ctx.should_stop():
                return
            response = await ctx.http.request('GET', url, timeout=min(8, ctx.limits.timeout), allow_redirects=False)
            if response and response.status == 200 and 'html' not in str(getattr(response, 'content_type', '')).lower():
                observations.extend(extract_components(response.text, url, 'javascript_content'))
                if url not in scanned:
                    observations.extend(fingerprints.scan_text(response.text, url, 'javascript_content'))

        await run_bounded(scripts[:12], script_probe, limit=3, should_stop=ctx.should_stop)
        observations.extend(await self._lockfiles(ctx, fingerprints))
        inventory: dict[tuple[str, str], list[dict[str, str]]] = {}
        for item in observations[:800]:
            # Content, hash, source-map and lockfile evidence first: it is what the command reproduces.
            inventory.setdefault((item['product'], item['version']), []).append(item)
        for items in inventory.values():
            items.sort(key=lambda item: self.SOURCE_RANK.get(item.get('source', ''), 9))
        hints = [hint for url in scripts[:40] for hint in fingerprints.name_hints(url)]
        if hints:
            ctx.recon['component_hints'] = hints[:100]
        ctx.recon['component_versions'] = [dict(product=p, version=v, observations=items[:12],
                                               assessment='evaluated' if re.fullmatch(r'\d+(?:\.\d+){1,3}', v)
                                               else 'requires_vendor_revision')
                                           for (p, v), items in inventory.items()]
        findings = []
        seen: dict[tuple[str, str], Any] = {}
        for (product, version), items in inventory.items():
            issues = self.catalog.issues(product, version)
            advisories = [issue for issue in issues if issue['kind'] != 'eol']
            if advisories:
                findings.append(self._advisory_summary(ctx, product, version, items, advisories))
            for issue in issues:
                if issue['kind'] != 'eol':
                    continue
                key = product, issue['id']
                if key in seen:
                    seen[key].details += f' | Otra version afectada observada: {version}; {json.dumps(items[:6], ensure_ascii=False)}'
                    continue
                eol = True
                title = f'Software sin soporte de seguridad: {product} {issue["cycle"]}'
                evidence = (f'Componente={product}; version observada={version}; ID={issue["id"]}; '
                            f'{issue["detail"]}; corregir a={issue["fixed"]}; referencia={issue["reference"]}; '
                            f'fuentes={json.dumps(items[:6], ensure_ascii=False)}; '
                            'Correlacion de version: no demuestra explotacion ni descarta backports o soporte extendido.')
                findings.append(Finding(
                    target=ctx.target.display, category='Componentes/Versiones', severity=issue['severity'],
                    title=title, url=items[0]['url'], endpoint=f'{product}:{issue["id"]}',
                    evidence=evidence, source='version_intelligence', confidence='medium',
                    evidence_strength='moderate', false_positive_risk='medium',
                    cwe='CWE-1104' if eol else 'CWE-1395',
                    cvss=f'{dict(Critical="9.0", High="7.5", Medium="5.3", Low="3.1").get(issue["severity"], "5.3")} (estimado por severidad del aviso)',
                    owasp='A03:2025 - Fallos en la cadena de suministro de software',
                    impact=('Sin actualizaciones de seguridad del proyecto original.' if eol else
                            'La version observada coincide con un rango afectado publicado. El impacto depende de la configuracion y del aviso citado.'),
                    remediation=f'Actualizar {product} a {issue["fixed"]}; comprobar aviso y parches del proveedor. {issue["reference"]}',
                    manual_command=version_check_command(items[0]['url'], version, items[0].get('source', '')),
                ))
                seen[key] = findings[-1]
        ctx.heartbeat(self.name, f'{len(inventory)} componentes con version; base local con {len(self.catalog.data["sources"])} fuentes', len(inventory), len(findings))
        return findings

    SEVERITY_RANK = {'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Info': 4}
    # A version match does not prove the vulnerable module, configuration or a
    # missing backport, so the summary never exceeds Medium until validated.
    SUMMARY_SEVERITY_CAP = 'Medium'

    def _advisory_summary(self, ctx: Any, product: str, version: str,
                          items: list[dict[str, str]], advisories: list[dict[str, Any]]) -> Any:
        from modules.common import Finding

        ordered = sorted(advisories, key=lambda issue: (self.SEVERITY_RANK.get(issue['severity'], 5), issue['id']))
        counts: dict[str, int] = {}
        for issue in ordered:
            counts[issue['severity']] = counts.get(issue['severity'], 0) + 1
        highest = ordered[0]['severity']
        kev = self.catalog.kev() if hasattr(self.catalog, 'kev') else {}
        exploited = sorted({cve for issue in ordered for cve in re.findall(r'CVE-\d{4}-\d{4,}', str(issue['id']).upper())
                            if cve in kev})
        # Active exploitation in the wild raises priority, still below Critical:
        # the version match alone does not prove the vulnerable code path.
        cap = 'High' if exploited else self.SUMMARY_SEVERITY_CAP
        severity = cap if self.SEVERITY_RANK.get(highest, 5) < self.SEVERITY_RANK[cap] else highest
        best = items[0]
        listed = '; '.join(f'{issue["id"]} ({issue["severity"]})' for issue in ordered[:60])
        if len(ordered) > 60:
            listed += f'; ... y {len(ordered) - 60} mas'
        breakdown = ', '.join(f'{name}={counts[name]}' for name in self.SEVERITY_RANK if counts.get(name))
        references = sorted({issue['reference'] for issue in ordered if issue.get('reference')})[:5]
        evidence = (f'Componente={product}; version observada={version}; avisos publicados={len(ordered)} '
                    f'({breakdown}); severidad maxima del proveedor={highest}; IDs={listed}; '
                    f'referencias={" ".join(references)}; '
                    f'evidencia principal={best.get("source", "")}: {best.get("evidence", "")}; '
                    + (f'CISA KEV (explotacion activa conocida)={", ".join(exploited)}; ' if exploited else '')
                    + f'fuentes={json.dumps(items[:6], ensure_ascii=False)}; '
                    'Correlacion de version: no demuestra explotacion ni descarta backports, modulos '
                    'deshabilitados o soporte extendido. Validar cada aviso relevante antes de reportarlo como explotable.')
        return Finding(
            target=ctx.target.display, category='Componentes/Versiones', severity=severity,
            title=f'Componente con avisos de seguridad publicados: {product} {version}',
            url=best['url'], endpoint=f'{product}:{version}',
            evidence=evidence, source='version_intelligence', confidence='medium',
            evidence_strength='moderate', false_positive_risk='medium', cwe='CWE-1395',
            cvss=f'{dict(Critical="9.0", High="7.5", Medium="5.3", Low="3.1").get(severity, "5.3")} '
                 '(estimado; correlacion de version sin validacion funcional)',
            owasp='A03:2025 - Fallos en la cadena de suministro de software',
            impact=(f'La version observada coincide con {len(ordered)} avisos publicados; el impacto real depende de '
                    'los modulos habilitados, la configuracion y los parches del distribuidor.'),
            remediation=((f'Prioridad: {", ".join(exploited)} figura en el catalogo CISA KEV de vulnerabilidades '
                          'explotadas activamente. ' if exploited else '')
                         + f'Actualizar {product} a la ultima version corregida del proveedor y confirmar parches '
                         f'del distribuidor. {" ".join(references[:2])}'),
            manual_command=version_check_command(best['url'], version, best.get('source', '')),
        )


if __name__ == '__main__':
    root = Path(__file__).resolve().parents[2]
    database = VersionCatalog(root / 'data' / 'version_catalog.json')
    result = asyncio.run(database.refresh(force=True))
    print(json.dumps(dict(result, diagnostics=database.diagnostics), ensure_ascii=False))
