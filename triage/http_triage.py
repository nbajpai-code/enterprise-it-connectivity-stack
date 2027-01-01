"""L7 HTTP / HTTPS / SaaS & Proxy Endpoint Triage Probe."""

from __future__ import annotations

import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from typing import Dict, Optional
from urllib.parse import urlparse


@dataclass(frozen=True)
class HttpTriageResult:
    """HTTP/HTTPS availability, latency, and proxy/CDN header diagnostic."""

    url: str
    final_url: Optional[str]
    reachable: bool
    status_code: Optional[int]
    total_ms: float
    server_header: Optional[str]
    proxy_or_cdn_hints: Dict[str, str]
    status: str
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def triage_http(url: str, timeout_s: float = 5.0, sla_ms: float = 1000.0) -> HttpTriageResult:
    """Probe an HTTP/HTTPS endpoint and capture status, redirects, latency, and proxy/CDN headers."""
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("url must be a valid http:// or https:// URL.")
    if timeout_s <= 0 or sla_ms <= 0:
        raise ValueError("timeout_s and sla_ms must be positive.")

    req = urllib.request.Request(
        url.strip(),
        method="GET",
        headers={"User-Agent": "enterprise-it-connectivity-stack/1.0"},
    )
    start = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:  # noqa: S310
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            code = int(resp.status)
            hdrs = resp.headers
            final_url = resp.geturl()
    except urllib.error.HTTPError as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        code = int(exc.code)
        hdrs = exc.headers
        final_url = exc.geturl()
    except (urllib.error.URLError, OSError) as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return HttpTriageResult(
            url=url.strip(),
            final_url=None,
            reachable=False,
            status_code=None,
            total_ms=round(elapsed_ms, 2),
            server_header=None,
            proxy_or_cdn_hints={},
            status="FAIL",
            error=str(exc),
        )

    hints: Dict[str, str] = {}
    for key in ("Via", "CF-Ray", "X-Cache", "X-Served-By", "X-Amz-Cf-Id", "X-Azure-Ref"):
        val = hdrs.get(key)
        if val:
            hints[key] = str(val)

    if code >= 500:
        status = "CRITICAL_5XX"
    elif code >= 400:
        status = "WARN_4XX"
    elif elapsed_ms > sla_ms:
        status = "WARN_SLA_LATENCY"
    else:
        status = "OK"

    return HttpTriageResult(
        url=url.strip(),
        final_url=final_url,
        reachable=True,
        status_code=code,
        total_ms=round(elapsed_ms, 2),
        server_header=hdrs.get("Server"),
        proxy_or_cdn_hints=hints,
        status=status,
    )
