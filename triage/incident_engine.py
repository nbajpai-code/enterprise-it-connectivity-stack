"""Automated L1-L7 Enterprise Connectivity Root-Cause Triage Engine."""

from __future__ import annotations

import datetime
import uuid
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from triage.cisco_kb import get_cisco_guidance
from triage.dns_triage import triage_dns
from triage.http_triage import triage_http
from triage.hybrid_kb import get_hybrid_guidance
from triage.tcp_triage import probe_tcp_port
from triage.tls_triage import triage_tls


@dataclass(frozen=True)
class FullTriageReport:
    """Coordinated L3-L7 connectivity triage report with probable root cause & remediation."""

    incident_id: str
    timestamp_utc: str
    target: str
    host: str
    port: int
    scheme: str
    probable_root_cause: str
    severity: str
    summary: str
    remediation_steps: List[str]
    dns: Dict[str, Any]
    tcp: Dict[str, Any]
    tls: Optional[Dict[str, Any]]
    http: Optional[Dict[str, Any]]

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["cisco_guidance"] = get_cisco_guidance(self.probable_root_cause)
        data["hybrid_cloud_guidance"] = get_hybrid_guidance(self.probable_root_cause)
        return data

    def to_markdown(self) -> str:
        """Render a ServiceNow / Jira / PagerDuty ready incident triage ticket."""
        cisco = get_cisco_guidance(self.probable_root_cause)
        hybrid = get_hybrid_guidance(self.probable_root_cause)
        lines = [
            f"## Enterprise Connectivity Triage Report — `{self.incident_id}`",
            "",
            f"- **Timestamp (UTC):** {self.timestamp_utc}",
            f"- **Target:** `{self.target}` (Host: `{self.host}`, Port: `{self.port}`)",
            f"- **Severity:** **{self.severity}**",
            f"- **Probable Root Cause:** `{self.probable_root_cause}`",
            f"- **Executive Summary:** {self.summary}",
            "",
            "### Layer-by-Layer Diagnostics",
            f"- **DNS:** `{self.dns['status']}` — IPv4={self.dns['ipv4_addresses']} ({self.dns['latency_ms']} ms)",
            f"- **TCP ({self.port}):** `{self.tcp['classification']}` — reachable={self.tcp['reachable']} ({self.tcp['latency_ms']} ms)",
        ]
        if self.tls is not None:
            lines.append(
                f"- **TLS:** `{self.tls['status']}` — version={self.tls['tls_version']}, "
                f"days_left={self.tls['days_until_expiry']}, cipher={self.tls['cipher_suite']}"
            )
        if self.http is not None:
            lines.append(
                f"- **HTTP:** `{self.http['status']}` — code={self.http['status_code']}, "
                f"total={self.http['total_ms']} ms, server={self.http['server_header']}"
            )
        lines.extend(["", "### Recommended Remediation Steps"])
        for idx, step in enumerate(self.remediation_steps, start=1):
            lines.append(f"{idx}. {step}")
        lines.extend(["", f"### Cisco Troubleshooting Guidance — {cisco['title']}", "```text"])
        lines.extend(cisco["commands"])
        lines.append("```")
        for doc in cisco["docs"]:
            lines.append(f"- [{doc['name']}]({doc['url']})")
        lines.extend(["", f"### Hybrid Cloud Guidance (AWS / Azure / GCP) — {hybrid['title']}", "```bash"])
        lines.extend(hybrid["commands"])
        lines.append("```")
        for doc in hybrid["docs"]:
            lines.append(f"- [{doc['name']}]({doc['url']})")
        return "\n".join(lines)


def _parse_target(target: str, default_port: Optional[int] = None) -> tuple[str, int, str, Optional[str]]:
    raw = target.strip()
    if not raw:
        raise ValueError("target must not be empty.")
    if raw.startswith(("http://", "https://")):
        parsed = urlparse(raw)
        if not parsed.hostname:
            raise ValueError(f"Could not extract hostname from URL '{raw}'.")
        scheme = parsed.scheme
        port = parsed.port or (443 if scheme == "https" else 80)
        return parsed.hostname, port, scheme, raw
    if ":" in raw and raw.count(":") == 1:
        host_part, port_part = raw.split(":", 1)
        port = int(port_part)
        scheme = "https" if port == 443 else ("http" if port == 80 else "tcp")
        url = f"{scheme}://{host_part}:{port}/" if scheme in ("http", "https") else None
        return host_part, port, scheme, url
    port = default_port or 443
    scheme = "https" if port == 443 else ("http" if port == 80 else "tcp")
    url = f"{scheme}://{raw}/" if scheme in ("http", "https") else None
    return raw, port, scheme, url


def run_full_triage(
    target: str,
    *,
    port: Optional[int] = None,
    timeout_s: float = 4.0,
    sla_ms: float = 1000.0,
) -> FullTriageReport:
    """Execute coordinated DNS -> TCP -> TLS -> HTTP triage and classify probable root cause."""
    host, resolved_port, scheme, probe_url = _parse_target(target, default_port=port)
    inc_id = f"INC-{uuid.uuid4().hex[:8].upper()}"
    ts = datetime.datetime.now(datetime.timezone.utc).isoformat()

    dns_res = triage_dns(host)
    if not dns_res.resolved:
        return FullTriageReport(
            incident_id=inc_id,
            timestamp_utc=ts,
            target=target,
            host=host,
            port=resolved_port,
            scheme=scheme,
            probable_root_cause="DNS_FAILURE",
            severity="P1",
            summary=f"Unable to resolve '{host}' via configured DNS resolvers.",
            remediation_steps=[
                "Verify split-horizon internal vs external DNS zones for the target FQDN.",
                "Check corporate DNS forwarders / Infoblox / Route53 health and recent record TTL changes.",
                "Confirm client /etc/resolv.conf or VPN DNS push settings are intact.",
            ],
            dns=dns_res.to_dict(),
            tcp={"host": host, "port": resolved_port, "reachable": False, "latency_ms": 0.0, "classification": "SKIPPED_DNS_FAIL"},
            tls=None,
            http=None,
        )

    tcp_res = probe_tcp_port(host, resolved_port, timeout_s=timeout_s)
    if not tcp_res.reachable:
        if tcp_res.classification == "PORT_CLOSED_RST":
            root_cause = "SERVICE_PORT_CLOSED"
            summary = f"Host '{host}' is reachable, but TCP/{resolved_port} actively refused the connection (RST)."
            steps = [
                f"Verify the target service or reverse proxy is running and listening on TCP/{resolved_port}.",
                "Check load balancer backend health checks and target-group port mappings.",
            ]
        else:
            root_cause = "FIREWALL_OR_ROUTING_DROP"
            summary = f"TCP/{resolved_port} to '{host}' timed out or was unreachable (silent drop / routing blackhole)."
            steps = [
                f"Inspect perimeter/east-west firewall rules and cloud security groups for TCP/{resolved_port}.",
                "Check VPN/SD-WAN routing tables, NAT gateways, and asymmetric routing paths.",
                "Run hop-by-hop traceroute and MTU path check between source subnet and destination.",
            ]
        return FullTriageReport(
            incident_id=inc_id,
            timestamp_utc=ts,
            target=target,
            host=host,
            port=resolved_port,
            scheme=scheme,
            probable_root_cause=root_cause,
            severity="P1",
            summary=summary,
            remediation_steps=steps,
            dns=dns_res.to_dict(),
            tcp=tcp_res.to_dict(),
            tls=None,
            http=None,
        )

    tls_dict: Optional[Dict[str, Any]] = None
    if scheme == "https" or resolved_port in (443, 636, 8443):
        tls_res = triage_tls(host, resolved_port, timeout_s=timeout_s)
        tls_dict = tls_res.to_dict()
        if not tls_res.handshake_ok or tls_res.status.startswith("CRITICAL"):
            return FullTriageReport(
                incident_id=inc_id,
                timestamp_utc=ts,
                target=target,
                host=host,
                port=resolved_port,
                scheme=scheme,
                probable_root_cause="TLS_CERT_EXPIRED_OR_INVALID",
                severity="P1",
                summary=f"TLS handshake or certificate validation failed on {host}:{resolved_port} ({tls_res.error or tls_res.status}).",
                remediation_steps=[
                    "Check X.509 certificate expiration, SAN coverage, and intermediate CA chain on the endpoint/LB.",
                    "Verify SSL inspection proxy / Zscaler / Netskope root CA trust store on the client host.",
                    "Confirm TLS 1.2/1.3 cipher suite compatibility between client and edge gateway.",
                ],
                dns=dns_res.to_dict(),
                tcp=tcp_res.to_dict(),
                tls=tls_dict,
                http=None,
            )

    http_dict: Optional[Dict[str, Any]] = None
    if probe_url is not None:
        http_res = triage_http(probe_url, timeout_s=timeout_s, sla_ms=sla_ms)
        http_dict = http_res.to_dict()
        if not http_res.reachable or http_res.status == "CRITICAL_5XX":
            return FullTriageReport(
                incident_id=inc_id,
                timestamp_utc=ts,
                target=target,
                host=host,
                port=resolved_port,
                scheme=scheme,
                probable_root_cause="HTTP_5XX_UPSTREAM",
                severity="P1",
                summary=f"L7 HTTP probe failed or returned 5xx ({http_res.status_code or http_res.error}).",
                remediation_steps=[
                    "Inspect upstream application server / ingress controller logs and pool saturation.",
                    "Check CDN/WAF/proxy headers (Via, CF-Ray, X-Cache) to isolate edge vs origin 5xx.",
                ],
                dns=dns_res.to_dict(),
                tcp=tcp_res.to_dict(),
                tls=tls_dict,
                http=http_dict,
            )
        if http_res.status == "WARN_SLA_LATENCY":
            return FullTriageReport(
                incident_id=inc_id,
                timestamp_utc=ts,
                target=target,
                host=host,
                port=resolved_port,
                scheme=scheme,
                probable_root_cause="HIGH_LATENCY_DEGRADATION",
                severity="P2",
                summary=f"Endpoint reachable (HTTP {http_res.status_code}) but exceeded SLA ({http_res.total_ms} ms > {sla_ms} ms).",
                remediation_steps=[
                    "Compare TCP handshake latency vs HTTP TTFB to isolate network congestion vs slow origin.",
                    "Inspect WAN/SD-WAN circuit utilization, packet loss, and CDN cache hit ratio.",
                ],
                dns=dns_res.to_dict(),
                tcp=tcp_res.to_dict(),
                tls=tls_dict,
                http=http_dict,
            )

    # Check non-critical warnings (e.g. cert expiring in <30d or slow DNS)
    if tls_dict and tls_dict["status"] == "WARN_EXPIRING_30D":
        return FullTriageReport(
            incident_id=inc_id,
            timestamp_utc=ts,
            target=target,
            host=host,
            port=resolved_port,
            scheme=scheme,
            probable_root_cause="TLS_CERT_EXPIRING_SOON",
            severity="P3",
            summary=f"Connectivity healthy, but TLS certificate expires in {tls_dict['days_until_expiry']} days.",
            remediation_steps=[
                "Trigger automated ACME/PKI certificate renewal and verify deployment across all edge nodes.",
            ],
            dns=dns_res.to_dict(),
            tcp=tcp_res.to_dict(),
            tls=tls_dict,
            http=http_dict,
        )

    return FullTriageReport(
        incident_id=inc_id,
        timestamp_utc=ts,
        target=target,
        host=host,
        port=resolved_port,
        scheme=scheme,
        probable_root_cause="HEALTHY",
        severity="P4",
        summary=f"All connectivity layers passed for '{target}' (DNS {dns_res.latency_ms} ms, TCP {tcp_res.latency_ms} ms).",
        remediation_steps=["No action required. Monitor baseline telemetry for drift."],
        dns=dns_res.to_dict(),
        tcp=tcp_res.to_dict(),
        tls=tls_dict,
        http=http_dict,
    )
