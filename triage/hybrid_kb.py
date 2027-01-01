"""Structured Hybrid Cloud (On-Prem <-> AWS / Azure / GCP) Troubleshooting Knowledge Base."""

from __future__ import annotations

from typing import Any, Dict, List

HYBRID_KB: Dict[str, Dict[str, Any]] = {
    "DNS_FAILURE": {
        "title": "Hybrid Split-Horizon DNS (Route 53 Resolver / Azure Private DNS / Cloud DNS)",
        "commands": [
            "aws route53resolver list-resolver-endpoints && aws route53resolver list-resolver-rules",
            "az dns-resolver list --output table",
            "gcloud dns policies list",
        ],
        "docs": [
            {
                "name": "Amazon Route 53 Resolver Hybrid DNS",
                "url": "https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resolver.html",
            },
            {
                "name": "Azure ExpressRoute & Hybrid Connectivity Troubleshooting",
                "url": "https://learn.microsoft.com/en-us/azure/expressroute/expressroute-troubleshooting-expressroute-overview",
            },
        ],
    },
    "FIREWALL_OR_ROUTING_DROP": {
        "title": "Hybrid Path Drop (AWS DX/TGW/VPN, Azure ExpressRoute, GCP Interconnect)",
        "commands": [
            "aws directconnect describe-virtual-interfaces && aws ec2 describe-vpn-connections",
            "aws ec2 start-network-insights-analysis --network-insights-path-id <nip-id>",
            "az network nic show-effective-route-table -g <rg> -n <nic>",
            "gcloud compute routers get-status <router> --region <region>",
        ],
        "docs": [
            {
                "name": "AWS Direct Connect Troubleshooting",
                "url": "https://docs.aws.amazon.com/directconnect/latest/UserGuide/Troubleshooting.html",
            },
            {
                "name": "AWS VPC Reachability Analyzer Explanation Codes",
                "url": "https://docs.aws.amazon.com/vpc/latest/reachability/explanation-codes.html",
            },
            {
                "name": "AWS Site-to-Site VPN Troubleshooting",
                "url": "https://docs.aws.amazon.com/vpn/latest/s2svpn/Troubleshooting.html",
            },
            {
                "name": "Azure VPN Gateway BGP Troubleshooting",
                "url": "https://learn.microsoft.com/en-us/azure/vpn-gateway/vpn-gateway-troubleshoot-bgp",
            },
            {
                "name": "Google Cloud Interconnect & Cloud Router Troubleshooting",
                "url": "https://cloud.google.com/network-connectivity/docs/interconnect/support/troubleshooting",
            },
        ],
    },
    "SERVICE_PORT_CLOSED": {
        "title": "Hybrid Target Security Group / NSG / Private Endpoint Verification",
        "commands": [
            "aws ec2 start-network-insights-analysis --network-insights-path-id <nip-id>",
            "az network watcher test-ip-flow -g <rg> --vm <vm> --direction Inbound --protocol TCP --local <ip>:<port> --remote <src-ip>:12345",
            "gcloud network-management connectivity-tests list",
        ],
        "docs": [
            {
                "name": "AWS VPC Reachability Analyzer",
                "url": "https://docs.aws.amazon.com/vpc/latest/reachability/explanation-codes.html",
            },
            {
                "name": "Azure Network Watcher Diagnostics",
                "url": "https://learn.microsoft.com/en-us/azure/network-watcher/network-watcher-overview",
            },
            {
                "name": "GCP Network Intelligence Center Connectivity Tests",
                "url": "https://cloud.google.com/network-intelligence-center/docs/connectivity-tests/concepts/overview",
            },
        ],
    },
    "TLS_CERT_EXPIRED_OR_INVALID": {
        "title": "Hybrid Cloud ALB/NLB, App Gateway & Private Endpoint TLS Verification",
        "commands": [
            "aws acm list-certificates --certificate-statuses ISSUED EXPIRED",
            "az network application-gateway ssl-cert list -g <rg> --gateway-name <gw>",
        ],
        "docs": [
            {
                "name": "AWS Direct Connect & Hybrid Security Docs",
                "url": "https://docs.aws.amazon.com/directconnect/latest/UserGuide/Troubleshooting.html",
            },
        ],
    },
    "TLS_CERT_EXPIRING_SOON": {
        "title": "Hybrid Cloud Edge Certificate Renewal (ACM / Key Vault / Certificate Manager)",
        "commands": [
            "aws acm list-certificates --certificate-statuses ISSUED",
        ],
        "docs": [
            {
                "name": "AWS Direct Connect Troubleshooting",
                "url": "https://docs.aws.amazon.com/directconnect/latest/UserGuide/Troubleshooting.html",
            },
        ],
    },
    "HTTP_5XX_UPSTREAM": {
        "title": "Hybrid Cloud Origin / Load Balancer / Ingress Health Check",
        "commands": [
            "aws elbv2 describe-target-health --target-group-arn <tg-arn>",
            "az network application-gateway show-backend-health -g <rg> -n <gw>",
        ],
        "docs": [
            {
                "name": "AWS Transit Gateway & VPC Troubleshooting",
                "url": "https://docs.aws.amazon.com/vpc/latest/tgw/what-is-transit-gateway.html",
            },
        ],
    },
    "HIGH_LATENCY_DEGRADATION": {
        "title": "Hybrid Asymmetric Routing, MTU/MSS Clamping & Circuit Saturation Triage",
        "commands": [
            "aws directconnect describe-connections   # Verify DX port speed & LOA/optical health",
            "az network express-route list-route-tables -g <rg> -n <circuit> --peering-name AzurePrivatePeering --path primary",
            "gcloud compute interconnects get-diagnostics <interconnect-name>",
        ],
        "docs": [
            {
                "name": "AWS Direct Connect Troubleshooting",
                "url": "https://docs.aws.amazon.com/directconnect/latest/UserGuide/Troubleshooting.html",
            },
            {
                "name": "Azure ExpressRoute Troubleshooting",
                "url": "https://learn.microsoft.com/en-us/azure/expressroute/expressroute-troubleshooting-expressroute-overview",
            },
            {
                "name": "Google Cloud Router BGP Troubleshooting",
                "url": "https://cloud.google.com/network-connectivity/docs/router/support/troubleshooting",
            },
        ],
    },
    "HEALTHY": {
        "title": "Hybrid Cloud Baseline Verification (AWS / Azure / GCP)",
        "commands": [
            "aws directconnect describe-virtual-interfaces",
            "gcloud compute routers get-status <router> --region <region>",
        ],
        "docs": [
            {
                "name": "AWS Direct Connect Troubleshooting",
                "url": "https://docs.aws.amazon.com/directconnect/latest/UserGuide/Troubleshooting.html",
            },
            {
                "name": "Azure ExpressRoute Troubleshooting",
                "url": "https://learn.microsoft.com/en-us/azure/expressroute/expressroute-troubleshooting-expressroute-overview",
            },
            {
                "name": "Google Cloud Interconnect Troubleshooting",
                "url": "https://cloud.google.com/network-connectivity/docs/interconnect/support/troubleshooting",
            },
        ],
    },
}


def get_hybrid_guidance(root_cause: str) -> Dict[str, Any]:
    """Return AWS/Azure/GCP hybrid CLI commands and official doc links for a root cause."""
    key = root_cause.upper()
    return HYBRID_KB.get(key, HYBRID_KB["HEALTHY"])


def list_hybrid_causes() -> List[str]:
    """Return all root-cause keys covered by the Hybrid Cloud KB."""
    return sorted(HYBRID_KB.keys())
