"""L5/L6 TLS Handshake, Cipher Suite & X.509 Certificate Expiry Triage."""

from __future__ import annotations

import datetime
import socket
import ssl
import time
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional


@dataclass(frozen=True)
class TlsTriageResult:
    """TLS protocol, cipher, and X.509 certificate health report."""

    host: str
    port: int
    handshake_ok: bool
    tls_version: Optional[str]
    cipher_suite: Optional[str]
    subject_cn: Optional[str]
    issuer_cn: Optional[str]
    san_count: int
    not_after_utc: Optional[str]
    days_until_expiry: Optional[int]
    handshake_ms: float
    status: str
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def _extract_cn(rdn_tuples: object) -> Optional[str]:
    if not isinstance(rdn_tuples, (list, tuple)):
        return None
    for rdn in rdn_tuples:
        for key, val in rdn:
            if key == "commonName":
                return str(val)
    return None


def triage_tls(host: str, port: int = 443, timeout_s: float = 4.0) -> TlsTriageResult:
    """Perform a verified TLS handshake and inspect protocol, cipher, and certificate expiry."""
    target = host.strip()
    if not target:
        raise ValueError("host must not be empty.")
    if port < 1 or port > 65535:
        raise ValueError("port must be in [1, 65535].")

    ctx = ssl.create_default_context()
    start = time.perf_counter()
    try:
        with socket.create_connection((target, port), timeout=timeout_s) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=target) as tls_sock:
                elapsed_ms = (time.perf_counter() - start) * 1000.0
                cert = tls_sock.getpeercert() or {}
                tls_ver = tls_sock.version()
                cipher_info = tls_sock.cipher()
                cipher_name = cipher_info[0] if cipher_info else None

        not_after_raw = cert.get("notAfter")
        days_left: Optional[int] = None
        not_after_iso: Optional[str] = None
        if isinstance(not_after_raw, str):
            dt = datetime.datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=datetime.timezone.utc
            )
            not_after_iso = dt.isoformat()
            now = datetime.datetime.now(datetime.timezone.utc)
            days_left = int((dt - now).total_seconds() // 86400)

        sans: List[object] = list(cert.get("subjectAltName") or [])
        status = "OK"
        if days_left is not None:
            if days_left < 0:
                status = "CRITICAL_EXPIRED"
            elif days_left <= 7:
                status = "CRITICAL_EXPIRING_SOON"
            elif days_left <= 30:
                status = "WARN_EXPIRING_30D"
        if tls_ver in ("TLSv1", "TLSv1.1"):
            status = "WARN_LEGACY_TLS"

        return TlsTriageResult(
            host=target,
            port=port,
            handshake_ok=True,
            tls_version=tls_ver,
            cipher_suite=cipher_name,
            subject_cn=_extract_cn(cert.get("subject")),
            issuer_cn=_extract_cn(cert.get("issuer")),
            san_count=len(sans),
            not_after_utc=not_after_iso,
            days_until_expiry=days_left,
            handshake_ms=round(elapsed_ms, 2),
            status=status,
        )
    except (ssl.SSLError, OSError) as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return TlsTriageResult(
            host=target,
            port=port,
            handshake_ok=False,
            tls_version=None,
            cipher_suite=None,
            subject_cn=None,
            issuer_cn=None,
            san_count=0,
            not_after_utc=None,
            days_until_expiry=None,
            handshake_ms=round(elapsed_ms, 2),
            status="FAIL",
            error=str(exc),
        )
