"""Guardia de alcance interno (F-07).

El guardia de engagement de Claude Code no ve los hosts que Scan Titan pasa a
sus subprocesos (nmap, nuclei, ffuf, ZAP, katana, httpx), porque se lanzan
dentro del proceso. Este módulo valida el alcance DENTRO de la herramienta:
cada objetivo y cada host derivado se comprueba contra una allowlist opcional
antes de atacarlo, con la misma sintaxis que ``scope.txt``:

    * host exacto               ``app.example.com``
    * dominio y subdominios     ``.example.com`` o ``example.com``
    * CIDR                      ``192.0.2.0/24``
    * rango de IPs              ``192.0.2.10-192.0.2.40`` o ``192.0.2.10-40``
    * exclusión                 cualquier patrón precedido de ``!``

Allowlist vacía = sin restricción (comportamiento histórico). Una exclusión
siempre gana sobre una inclusión.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field


def _as_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


@dataclass
class _Rule:
    raw: str
    negate: bool = False
    kind: str = "host"          # host | domain | cidr | range
    host: str = ""
    network: ipaddress._BaseNetwork | None = None
    range_lo: int = 0
    range_hi: int = 0

    def matches(self, host: str, ip: str | None) -> bool:
        host = (host or "").strip(".").lower()
        if self.kind == "host":
            return host == self.host
        if self.kind == "domain":
            return host == self.host or host.endswith("." + self.host)
        candidate = _as_ip(ip or "") or _as_ip(host)
        if candidate is None:
            return False
        if self.kind == "cidr" and self.network is not None:
            return candidate in self.network
        if self.kind == "range" and isinstance(candidate, ipaddress.IPv4Address):
            return self.range_lo <= int(candidate) <= self.range_hi
        return False


def _parse_rule(raw: str) -> _Rule | None:
    text = raw.strip()
    if not text or text.startswith("#"):
        return None
    negate = text.startswith("!")
    if negate:
        text = text[1:].strip()
    if not text:
        return None
    # CIDR
    if "/" in text:
        try:
            return _Rule(raw=raw, negate=negate, kind="cidr",
                         network=ipaddress.ip_network(text, strict=False))
        except ValueError:
            return None
    # Rango de IPv4: a.b.c.d-e  o  a.b.c.d-a.b.c.e
    if "-" in text and text[0].isdigit():
        lo_raw, _, hi_raw = text.partition("-")
        lo = _as_ip(lo_raw.strip())
        if isinstance(lo, ipaddress.IPv4Address):
            hi_raw = hi_raw.strip()
            if hi_raw.isdigit():
                base = int(lo) - (int(lo) & 0xFF)
                hi = ipaddress.IPv4Address(base + int(hi_raw))
            else:
                hi = _as_ip(hi_raw)
            if isinstance(hi, ipaddress.IPv4Address) and int(hi) >= int(lo):
                return _Rule(raw=raw, negate=negate, kind="range",
                             range_lo=int(lo), range_hi=int(hi))
        return None
    # IP suelta -> host exacto por IP
    if _as_ip(text) is not None:
        return _Rule(raw=raw, negate=negate, kind="host", host=text.lower())
    # Dominio con punto inicial -> dominio + subdominios
    if text.startswith("."):
        return _Rule(raw=raw, negate=negate, kind="domain", host=text.strip(".").lower())
    # host.tld simple: tratado como dominio (incluye subdominios) para alinear
    # con scope.txt, donde un dominio cubre sus subdominios.
    return _Rule(raw=raw, negate=negate, kind="domain", host=text.lower())


@dataclass
class ScopeGuard:
    includes: list[_Rule] = field(default_factory=list)
    excludes: list[_Rule] = field(default_factory=list)

    @classmethod
    def from_patterns(cls, patterns: list[str] | None, extra_excludes: list[str] | None = None) -> "ScopeGuard":
        includes: list[_Rule] = []
        excludes: list[_Rule] = []
        for raw in list(patterns or []):
            rule = _parse_rule(str(raw))
            if rule is None:
                continue
            (excludes if rule.negate else includes).append(rule)
        for raw in list(extra_excludes or []):
            rule = _parse_rule(str(raw))
            if rule is not None:
                rule.negate = True
                excludes.append(rule)
        return cls(includes=includes, excludes=excludes)

    @property
    def active(self) -> bool:
        """El guardia solo restringe cuando hay al menos una inclusión."""
        return bool(self.includes)

    def allows(self, host: str, ip: str | None = None) -> bool:
        if not self.active:
            return True
        if any(rule.matches(host, ip) for rule in self.excludes):
            return False
        return any(rule.matches(host, ip) for rule in self.includes)
