"""L7/Infrastructure DNS & Resolver Triage Probe."""

from __future__ import annotations

import socket
import time
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional


@dataclass(frozen=True)
class DnsTriageResult:
    """Result of forward and reverse DNS resolution triage."""

    host: str
    resolved: bool
    ipv4_addresses: List[str]
    ipv6_addresses: List[str]
    reverse_ptr: Optional[str]
    latency_ms: float
    status: str
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def triage_dns(host: str) -> DnsTriageResult:
    """Resolve A/AAAA records, measure resolver latency, and attempt reverse PTR lookup."""
    target = host.strip()
    if not target:
        raise ValueError("host must not be empty.")

    start = time.perf_counter()
    try:
        infos = socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
    except socket.gaierror as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return DnsTriageResult(
            host=target,
            resolved=False,
            ipv4_addresses=[],
            ipv6_addresses=[],
            reverse_ptr=None,
            latency_ms=round(elapsed_ms, 2),
            status="FAIL",
            error=f"DNS resolution failed ({exc.errno}): {exc.strerror or str(exc)}",
        )

    v4 = sorted({info[4][0] for info in infos if info[0] == socket.AF_INET})
    v6 = sorted({info[4][0] for info in infos if info[0] == socket.AF_INET6})

    ptr: Optional[str] = None
    primary_ip = v4[0] if v4 else (v6[0] if v6 else None)
    if primary_ip:
        try:
            ptr = socket.gethostbyaddr(primary_ip)[0]
        except (socket.herror, socket.gaierror, OSError):
            ptr = None

    status = "WARN" if elapsed_ms > 250.0 else "OK"
    return DnsTriageResult(
        host=target,
        resolved=True,
        ipv4_addresses=v4,
        ipv6_addresses=v6,
        reverse_ptr=ptr,
        latency_ms=round(elapsed_ms, 2),
        status=status,
        error=None,
    )
