"""Multi-Target Blast-Radius Sweep Engine for Rapid P1/P2 Outage Isolation."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Dict, List

from triage.incident_engine import FullTriageReport, run_full_triage

PLAYBOOK_CATALOG: List[Dict[str, str]] = [
    {
        "id": "P1-01",
        "title": "VPN / Remote Users Cannot Reach Hybrid Cloud Apps",
        "symptom": "VPN or branch users get timeouts reaching AWS/Azure/GCP internal workloads",
        "file": "playbooks/P1-vpn-to-cloud-unreachable.md",
        "triggers": "DNS_FAILURE, FIREWALL_OR_ROUTING_DROP",
    },
    {
        "id": "P1-02",
        "title": "Ping & DNS Work, But HTTPS / DB / Large Transfers Stall",
        "symptom": "PMTUD/MTU blackhole, SD-WAN/IPsec MSS mismatch, or DX/ExpressRoute asymmetric routing",
        "file": "playbooks/P1-pmtud-mtu-asymmetric-stall.md",
        "triggers": "HIGH_LATENCY_DEGRADATION, FIREWALL_OR_ROUTING_DROP",
    },
    {
        "id": "P1-03",
        "title": "Site-Wide Wi-Fi, 802.1X EAP-TLS & DHCP Outage",
        "symptom": "Clients fail 802.1X auth or associate without receiving an IP address",
        "file": "playbooks/P1-wifi-8021x-dhcp-outage.md",
        "triggers": "FIREWALL_OR_ROUTING_DROP, SERVICE_PORT_CLOSED",
    },
    {
        "id": "P1-04",
        "title": "TLS Certificate Expiry or SSL Inspection Breakage",
        "symptom": "Expired certs, SAN mismatches, or untrusted Zscaler/proxy root CA errors",
        "file": "playbooks/P1-tls-cert-ssl-inspection-break.md",
        "triggers": "TLS_CERT_EXPIRED_OR_INVALID, TLS_CERT_EXPIRING_SOON",
    },
    {
        "id": "P2-01",
        "title": "SaaS / API 5xx Errors or Sudden Latency Spike",
        "symptom": "502/503/504 errors or degraded TTFB behind proxy/CDN/WAN circuits",
        "file": "playbooks/P2-saas-proxy-5xx-latency.md",
        "triggers": "HTTP_5XX_UPSTREAM, HIGH_LATENCY_DEGRADATION",
    },
]


@dataclass(frozen=True)
class BlastRadiusSweepReport:
    """Aggregated connectivity sweep across multiple enterprise checkpoints."""

    total_targets: int
    healthy_count: int
    degraded_or_failed_count: int
    blast_radius_classification: str
    severity: str
    summary: str
    recommended_playbook: str
    results: List[Dict[str, Any]]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def run_blast_radius_sweep(
    targets: List[str],
    *,
    timeout_s: float = 3.0,
    sla_ms: float = 1000.0,
) -> BlastRadiusSweepReport:
    """Probe a list of targets and classify blast radius (local/DNS/circuit/single-app)."""
    cleaned = [t.strip() for t in targets if t and t.strip()]
    if not cleaned:
        raise ValueError("targets must contain at least one non-empty target.")

    reports: List[FullTriageReport] = [
        run_full_triage(t, timeout_s=timeout_s, sla_ms=sla_ms) for t in cleaned
    ]
    healthy = [r for r in reports if r.probable_root_cause == "HEALTHY"]
    failing = [r for r in reports if r.probable_root_cause != "HEALTHY"]
    dns_fails = [r for r in failing if r.probable_root_cause == "DNS_FAILURE"]
    tls_fails = [r for r in failing if "TLS" in r.probable_root_cause]

    total = len(reports)
    fail_ratio = len(failing) / float(total)

    if not failing:
        cls = "ALL_HEALTHY"
        sev = "P4"
        summary = f"All {total} checkpoint targets passed L3-L7 connectivity checks."
        pb = "playbooks/README.md"
    elif len(dns_fails) >= max(2, int(total * 0.5)):
        cls = "DNS_INFRASTRUCTURE_OUTAGE"
        sev = "P1"
        summary = f"{len(dns_fails)}/{total} targets failed DNS resolution — suspect corporate DNS forwarders or VPN DNS push."
        pb = "playbooks/P1-vpn-to-cloud-unreachable.md"
    elif fail_ratio >= 0.75 and total >= 2:
        cls = "GLOBAL_OR_LOCAL_EGRESS_OUTAGE"
        sev = "P1"
        summary = f"{len(failing)}/{total} targets failed — suspect local gateway, VPN tunnel, firewall egress, or WAN circuit outage."
        pb = "playbooks/P1-vpn-to-cloud-unreachable.md"
    elif len(failing) == 1:
        only = failing[0]
        cls = "SINGLE_SERVICE_INCIDENT"
        sev = only.severity
        summary = f"Isolated to 1/{total} target ('{only.target}': {only.probable_root_cause}); other checkpoints healthy."
        if tls_fails:
            pb = "playbooks/P1-tls-cert-ssl-inspection-break.md"
        elif only.probable_root_cause in ("HTTP_5XX_UPSTREAM", "HIGH_LATENCY_DEGRADATION"):
            pb = "playbooks/P2-saas-proxy-5xx-latency.md"
        else:
            pb = "playbooks/P1-vpn-to-cloud-unreachable.md"
    else:
        cls = "PARTIAL_OR_CIRCUIT_DEGRADATION"
        sev = "P1" if any(r.severity == "P1" for r in failing) else "P2"
        summary = f"{len(failing)}/{total} targets degraded/failing — suspect hybrid cloud circuit, proxy POP, or asymmetric routing."
        pb = "playbooks/P1-pmtud-mtu-asymmetric-stall.md"

    return BlastRadiusSweepReport(
        total_targets=total,
        healthy_count=len(healthy),
        degraded_or_failed_count=len(failing),
        blast_radius_classification=cls,
        severity=sev,
        summary=summary,
        recommended_playbook=pb,
        results=[
            {
                "incident_id": r.incident_id,
                "target": r.target,
                "severity": r.severity,
                "probable_root_cause": r.probable_root_cause,
                "dns_ms": r.dns["latency_ms"],
                "tcp_ms": r.tcp["latency_ms"],
                "http_status": r.http["status_code"] if r.http else None,
            }
            for r in reports
        ],
    )
