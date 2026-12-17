"""Bounded adapters for passive, same-origin external reconnaissance."""

from __future__ import annotations

import asyncio
import json
import re
import urllib.parse
from collections.abc import Awaitable, Callable
from typing import Any


CommandResult = tuple[str, str, bool, int | None, float]
CommandRunner = Callable[[list[str], int], Awaitable[CommandResult]]


class ExternalCommandQueue:
    """Keep a small queue and one subprocess active per target."""

    def __init__(self, runner: CommandRunner, max_pending: int = 2) -> None:
        self._runner = runner
        self._queue: asyncio.Queue[
            tuple[list[str], int, asyncio.Future[CommandResult]] | None
        ] = asyncio.Queue(maxsize=max(1, max_pending))
        self._worker: asyncio.Task[None] | None = None

    async def run(self, command: list[str], timeout: int) -> CommandResult:
        if self._worker is None:
            self._worker = asyncio.create_task(self._drain())
        future: asyncio.Future[CommandResult] = asyncio.get_running_loop().create_future()
        await self._queue.put((command, timeout, future))
        try:
            return await future
        except asyncio.CancelledError:
            future.cancel()
            if self._worker and not self._worker.done():
                self._worker.cancel()
                await asyncio.gather(self._worker, return_exceptions=True)
            raise

    async def close(self) -> None:
        if self._worker is not None:
            if not self._worker.done():
                await self._queue.put(None)
            await asyncio.gather(self._worker, return_exceptions=True)
            self._worker = None

    async def _drain(self) -> None:
        try:
            while True:
                job = await self._queue.get()
                try:
                    if job is None:
                        return
                    command, timeout, future = job
                    if future.cancelled():
                        continue
                    try:
                        result = await self._runner(command, timeout)
                    except Exception as exc:
                        if not future.done():
                            future.set_exception(exc)
                    else:
                        if not future.done():
                            future.set_result(result)
                finally:
                    self._queue.task_done()
        finally:
            while not self._queue.empty():
                job = self._queue.get_nowait()
                if job is not None and not job[2].done():
                    job[2].cancel()
                self._queue.task_done()


def same_origin_url(value: str, origin: str) -> str | None:
    """Accept only HTTP URLs for the exact configured scheme, host and port."""
    if not isinstance(value, str) or len(value) > 2048 or any(ord(c) < 32 for c in value):
        return None
    try:
        candidate = urllib.parse.urlsplit(value.strip())
        root = urllib.parse.urlsplit(origin)
        if candidate.scheme not in {"http", "https"} or candidate.scheme != root.scheme:
            return None
        if candidate.username or candidate.password or candidate.hostname != root.hostname:
            return None
        default = {"http": 80, "https": 443}
        if (candidate.port or default[candidate.scheme]) != (root.port or default[root.scheme]):
            return None
    except ValueError:
        return None
    return urllib.parse.urlunsplit(
        (candidate.scheme, candidate.netloc, candidate.path or "/", candidate.query, "")
    )


def parse_katana(output: str, origin: str, limit: int = 300) -> list[dict[str, Any]]:
    """Read JSONL or plain Katana URLs without trusting off-scope results."""
    found: dict[str, dict[str, Any]] = {}
    for line in output.splitlines():
        if len(found) >= limit:
            break
        try:
            item: Any = json.loads(line)
        except (ValueError, TypeError):
            item = line.strip()
        if isinstance(item, dict):
            raw = item.get("request", {}).get("endpoint") if isinstance(item.get("request"), dict) else None
            raw = raw or item.get("url") or item.get("endpoint")
        else:
            raw = item
        url = same_origin_url(raw, origin)
        if not url:
            continue
        params = list(urllib.parse.parse_qs(urllib.parse.urlsplit(url).query).keys())
        found.setdefault(url, {"url": url, "params": params, "source": "katana"})
    return list(found.values())


def parse_projectdiscovery_httpx(output: str, origin: str) -> list[dict[str, Any]]:
    """Keep HTTP metadata as reconnaissance, never as a confirmed finding."""
    records: list[dict[str, Any]] = []
    for line in output.splitlines()[:20]:
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if not isinstance(item, dict):
            continue
        url = same_origin_url(str(item.get("url") or ""), origin)
        if not url:
            continue
        technologies = item.get("tech") or []
        if not isinstance(technologies, list):
            technologies = []
        records.append({
            "url": url,
            "status_code": item.get("status_code"),
            "title": str(item.get("title") or "")[:160],
            "webserver": str(item.get("webserver") or "")[:160],
            "technologies": [str(value)[:100] for value in technologies[:30]],
        })
    return records


def is_projectdiscovery_httpx_help(output: str) -> bool:
    """Reject the unrelated Python httpx command that often wins on Windows PATH."""
    lower = output.lower()
    return "-tech-detect" in lower and "-status-code" in lower and "-json" in lower


def dns_query_a(server: str, host: str, timeout: float = 2.0, port: int = 53) -> list[str]:
    """Consulta DNS tipo A mínima por UDP (sin dependencias) contra ``server``.

    Katana y httpx traen su propio resolvedor con DNS públicos por defecto. En
    redes corporativas que bloquean el DNS externo eso hace que el crawler no
    resuelva el objetivo ("no address found for host") aunque Windows sí lo
    resuelve. Esta consulta permite comprobar qué servidor DNS del sistema
    responde de verdad antes de pasárselo a esas herramientas.
    """
    import secrets
    import socket
    import struct

    labels = [label for label in host.strip(".").split(".") if label]
    if not labels or any(len(label) > 63 for label in labels):
        return []
    qid = secrets.randbits(16)
    question = b"".join(bytes([len(label)]) + label.encode("idna") for label in labels) + b"\x00"
    packet = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + question + struct.pack(">HH", 1, 1)
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(packet, (server, port))
            data, _ = sock.recvfrom(4096)
    except OSError:
        return []
    if len(data) < 12:
        return []
    rid, flags, qdcount, ancount = struct.unpack(">HHHH", data[:8])
    if rid != qid or flags & 0x000F:  # identificador distinto o RCODE != 0
        return []
    offset = 12

    def skip_name(pos: int) -> int:
        while pos < len(data):
            length = data[pos]
            if length == 0:
                return pos + 1
            if length & 0xC0 == 0xC0:
                return pos + 2
            pos += 1 + length
        return len(data)

    for _ in range(qdcount):
        offset = skip_name(offset) + 4
    addresses: list[str] = []
    for _ in range(ancount):
        offset = skip_name(offset)
        if offset + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlength = struct.unpack(">HHIH", data[offset:offset + 10])
        offset += 10
        if rtype == 1 and rdlength == 4:
            addresses.append(socket.inet_ntoa(data[offset:offset + 4]))
        offset += rdlength
    return addresses


def system_dns_servers() -> list[str]:
    """Servidores DNS configurados en el sistema, en orden y sin duplicados."""
    import os
    import subprocess

    servers: list[str] = []
    if os.name == "nt":
        script = (
            "Get-DnsClientServerAddress -AddressFamily IPv4 | "
            "Where-Object { $_.ServerAddresses } | "
            "ForEach-Object { $_.ServerAddresses }"
        )
        try:
            completed = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                capture_output=True, text=True, timeout=15,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            servers = completed.stdout.split()
        except (OSError, subprocess.SubprocessError):
            servers = []
    else:
        try:
            with open("/etc/resolv.conf", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    parts = line.split()
                    if len(parts) >= 2 and parts[0] == "nameserver":
                        servers.append(parts[1])
        except OSError:
            servers = []
    valid = [item for item in servers if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", item)]
    return list(dict.fromkeys(valid))


def working_resolvers(
    host: str,
    servers: list[str],
    query: Callable[[str, str], list[str]] = dns_query_a,
) -> list[str]:
    """Servidores que resuelven ``host`` con al menos un registro A."""
    if not host or re.fullmatch(r"[\d.]+|\[?[0-9a-fA-F:]+\]?", host):
        return []  # una IP no necesita resolución
    return [server for server in servers if query(server, host)]


def katana_command(
    binary: str,
    url: str,
    output: str,
    timeout: int,
    *,
    spa_mode: bool = False,
    headless: bool = False,
    depth: int | None = None,
    extra_urls: list[str] | None = None,
    resolvers: list[str] | None = None,
) -> list[str]:
    """Build the Katana crawl command.

    F-01: una SPA (Angular/React/Vue) no expone enlaces en el HTML inicial, así
    que el crawler por defecto solo veía 1 ruta. Ahora SIEMPRE se analiza el
    JavaScript (`-jc`) y los archivos conocidos (`-kf all`: robots, sitemap),
    lo que no requiere navegador y recupera endpoints /rest y /api embebidos en
    los bundles. En modo SPA se aumenta la profundidad y se extraen peticiones
    XHR y formularios; el navegador headless (`-hl`) queda opcional porque exige
    un Chrome instalado y, si falta, Katana fallaría por completo.
    """
    parsed = urllib.parse.urlsplit(url)
    scope = r"^" + re.escape(f"{parsed.scheme}://{parsed.netloc}") + r"(?:/|$)"
    crawl_depth = depth if depth is not None else (3 if spa_mode else 2)
    extra: list[str] = []
    if spa_mode:
        # -xhr: captura endpoints de peticiones XHR/fetch; -aff: rellena formularios.
        extra += ["-xhr", "-aff"]
        if headless:
            extra += ["-hl"]
    # Con -dr Katana no sigue redirecciones: si la raíz manda a /login/, el
    # crawl moría en el 302. La redirección del mismo origen se añade como
    # semilla adicional (un -u por URL; la coma podría aparecer en una query).
    seeds = [url]
    for candidate in extra_urls or []:
        same = same_origin_url(candidate, url)
        if same and same not in seeds:
            seeds.append(same)
    seed_args = [arg for seed in seeds for arg in ("-u", seed)]
    resolver_args = ["-r", ",".join(resolvers)] if resolvers else []
    return [
        binary, *seed_args, "-d", str(crawl_depth), "-ct", f"{max(1, timeout // 60)}m",
        "-c", "1", "-p", "1", "-rl", "2", "-timeout", "8",
        "-jc", "-kf", "all", *extra, *resolver_args,
        "-cs", scope, "-dr", "-or", "-ob", "-jsonl", "-silent", "-o", output,
    ]


def httpx_command(binary: str, url: str, output: str, resolvers: list[str] | None = None) -> list[str]:
    resolver_args = ["-r", ",".join(resolvers)] if resolvers else []
    return [
        binary, "-u", url, "-sc", "-title", "-server", "-td", "-ip",
        "-cdn", "-json", "-silent", "-duc", "-t", "1", "-rl", "2",
        "-timeout", "8", "-retries", "0", *resolver_args, "-o", output,
    ]
