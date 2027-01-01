"""L4 TCP Port Reachability, Handshake Latency & Firewall Drop vs Refused Triage."""

from __future__ import annotations

import errno
import socket
import time
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional

COMMON_ENTERPRISE_PORTS: Dict[int, str] = {
    22: "SSH",
    53: "DNS",
    80: "HTTP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    636: "LDAPS",
    1433: "MSSQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8443: "HTTPS-Alt",
}


@dataclass(frozen=True)
class TcpPortProbe:
    """Single TCP port handshake diagnostic."""

    host: str
    port: int
    service: str
    reachable: bool
    latency_ms: float
    classification: str
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def probe_tcp_port(host: str, port: int, timeout_s: float = 3.0) -> TcpPortProbe:
    """Attempt a TCP 3-way handshake and distinguish firewall drop (timeout) vs port closed (RST)."""
    if not host.strip():
        raise ValueError("host must not be empty.")
    if port < 1 or port > 65535:
        raise ValueError("port must be in [1, 65535].")
    if timeout_s <= 0:
        raise ValueError("timeout_s must be positive.")

    service = COMMON_ENTERPRISE_PORTS.get(port, "CUSTOM")
    start = time.perf_counter()
    try:
        with socket.create_connection((host.strip(), port), timeout=timeout_s):
            elapsed_ms = (time.perf_counter() - start) * 1000.0
        classification = "HIGH_LATENCY" if elapsed_ms > 200.0 else "OPEN"
        return TcpPortProbe(
            host=host.strip(),
            port=port,
            service=service,
            reachable=True,
            latency_ms=round(elapsed_ms, 2),
            classification=classification,
        )
    except socket.timeout:
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return TcpPortProbe(
            host=host.strip(),
            port=port,
            service=service,
            reachable=False,
            latency_ms=round(elapsed_ms, 2),
            classification="TIMEOUT_FIREWALL_OR_ROUTE_DROP",
            error=f"Connection timed out after {timeout_s}s (likely firewall drop or asymmetric route).",
        )
    except OSError as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        if exc.errno == errno.ECONNREFUSED:
            cls = "PORT_CLOSED_RST"
        elif exc.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH):
            cls = "HOST_OR_NET_UNREACHABLE"
        else:
            cls = "CONNECT_ERROR"
        return TcpPortProbe(
            host=host.strip(),
            port=port,
            service=service,
            reachable=False,
            latency_ms=round(elapsed_ms, 2),
            classification=cls,
            error=str(exc),
        )


def triage_tcp_ports(host: str, ports: List[int], timeout_s: float = 3.0) -> List[TcpPortProbe]:
    """Probe a list of TCP ports sequentially and return structured diagnostics."""
    return [probe_tcp_port(host, p, timeout_s=timeout_s) for p in ports]
