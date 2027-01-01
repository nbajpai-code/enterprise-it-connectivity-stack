"""Structured Cisco Troubleshooting Knowledge Base mapped to L3-L7 triage root causes."""

from __future__ import annotations

from typing import Any, Dict, List

CISCO_KB: Dict[str, Dict[str, Any]] = {
    "DNS_FAILURE": {
        "title": "Cisco DNS / EDNS0 & Split-Horizon Resolution Triage",
        "commands": [
            "nslookup -vc <fqdn> <dns-server-ip>   # Test TCP DNS fallback if UDP EDNS0 fragments drop",
            "Router# show ip dns view              # IOS-XE split-horizon DNS views",
            "ASA/FTD# packet-tracer input inside udp <client-ip> 53000 <dns-ip> 53",
        ],
        "docs": [
            {
                "name": "Cisco Resolve IP Fragmentation, MTU, MSS & PMTUD Issues (EDNS0/UDP)",
                "url": "https://www.cisco.com/c/en/us/support/docs/ip/generic-routing-encapsulation-gre/25885-pmtud-ipfrag.html",
            },
            {
                "name": "Cisco Meraki Documentation & DNS/DHCP Troubleshooting",
                "url": "https://documentation.meraki.com/",
            },
        ],
    },
    "FIREWALL_OR_ROUTING_DROP": {
        "title": "Cisco ASA/FTD Packet-Tracer, OSPF/BGP & SD-WAN Path Drop Triage",
        "commands": [
            "ASA/FTD# packet-tracer input inside tcp <src-ip> 12345 <dst-ip> <port>",
            "ASA/FTD# show nat detail && show crypto ipsec sa",
            "Router# show ip route <dst-ip> && show ip bgp summary && show ip ospf neighbor",
            "cEdge# show sdwan control connections && show sdwan bfd sessions",
        ],
        "docs": [
            {
                "name": "Cisco Secure Firewall (FTD) & Packet-Tracer Troubleshooting",
                "url": "https://www.cisco.com/c/en/us/support/security/firepower-ngfw/tsd-products-support-troubleshoot-and-alerts.html",
            },
            {
                "name": "Cisco BGP Troubleshooting TechNotes",
                "url": "https://www.cisco.com/c/en/us/support/ip/border-gateway-protocol-bgp/tsd-products-support-troubleshoot-and-alerts.html",
            },
            {
                "name": "Cisco OSPF Troubleshooting TechNotes",
                "url": "https://www.cisco.com/c/en/us/support/ip/open-shortest-path-first-ospf/tsd-products-support-troubleshoot-and-alerts.html",
            },
            {
                "name": "Cisco SD-WAN Troubleshooting TechNotes",
                "url": "https://www.cisco.com/c/en/us/support/routers/sd-wan/tsd-products-support-troubleshoot-and-alerts.html",
            },
        ],
    },
    "SERVICE_PORT_CLOSED": {
        "title": "Cisco Firewall & Switch Verification for Active TCP RST",
        "commands": [
            "ASA/FTD# packet-tracer input inside tcp <src-ip> 12345 <dst-ip> <port>",
            "Switch# show mac address-table address <server-mac> && show interfaces status",
        ],
        "docs": [
            {
                "name": "Cisco ASA 5500-X / Next-Gen Firewall Troubleshooting",
                "url": "https://www.cisco.com/c/en/us/support/security/asa-5500-series-next-generation-firewalls/tsd-products-support-troubleshoot-and-alerts.html",
            },
            {
                "name": "Cisco Catalyst Switch Troubleshooting Portal",
                "url": "https://www.cisco.com/c/en/us/support/switches/index.html",
            },
        ],
    },
    "TLS_CERT_EXPIRED_OR_INVALID": {
        "title": "Cisco TLS / SSL Decryption, AnyConnect & 802.1X Certificate Triage",
        "commands": [
            "ASA/FTD# show crypto ca certificates",
            "ASA/FTD# show vpn-sessiondb detail anyconnect",
            "WLC9800# debug wireless mac <client-mac> internal   # For EAP-TLS cert failures",
        ],
        "docs": [
            {
                "name": "Cisco Secure Client (AnyConnect) Troubleshooting",
                "url": "https://www.cisco.com/c/en/us/support/security/anyconnect-secure-mobility-client/tsd-products-support-troubleshoot-and-alerts.html",
            },
            {
                "name": "Cisco Catalyst 9800 Wireless Controller Troubleshooting",
                "url": "https://www.cisco.com/c/en/us/support/wireless/catalyst-9800-series-wireless-controllers/tsd-products-support-troubleshoot-and-alerts.html",
            },
        ],
    },
    "TLS_CERT_EXPIRING_SOON": {
        "title": "Cisco PKI / Trustpoint Certificate Renewal",
        "commands": [
            "Router/ASA# show crypto ca certificates",
        ],
        "docs": [
            {
                "name": "Cisco Secure Firewall (FTD) Troubleshooting",
                "url": "https://www.cisco.com/c/en/us/support/security/firepower-ngfw/tsd-products-support-troubleshoot-and-alerts.html",
            },
        ],
    },
    "HTTP_5XX_UPSTREAM": {
        "title": "Cisco Edge / Proxy / SD-WAN Application Path Isolation",
        "commands": [
            "cEdge# show sdwan app-route stats",
            "ASA/FTD# show conn address <dst-ip>",
        ],
        "docs": [
            {
                "name": "Cisco SD-WAN Troubleshooting TechNotes",
                "url": "https://www.cisco.com/c/en/us/support/routers/sd-wan/tsd-products-support-troubleshoot-and-alerts.html",
            },
        ],
    },
    "HIGH_LATENCY_DEGRADATION": {
        "title": "Cisco L1/L2 Drops, MTU/MSS Clamping & WAN Congestion Triage",
        "commands": [
            "Switch# show interfaces <if-id> && show interfaces counters errors",
            "Router# ping <dst-ip> size 1472 df-bit",
            "cEdge# show sdwan bfd sessions && show sdwan app-route stats",
        ],
        "docs": [
            {
                "name": "Cisco Resolve IP Fragmentation, MTU, MSS & PMTUD Issues",
                "url": "https://www.cisco.com/c/en/us/support/docs/ip/generic-routing-encapsulation-gre/25885-pmtud-ipfrag.html",
            },
            {
                "name": "Cisco Catalyst Switch Troubleshooting Portal",
                "url": "https://www.cisco.com/c/en/us/support/switches/index.html",
            },
        ],
    },
    "HEALTHY": {
        "title": "Cisco Baseline Health Verification",
        "commands": [
            "Switch# show interfaces counters errors",
            "Router# show ip bgp summary && show ip ospf neighbor",
        ],
        "docs": [
            {
                "name": "Cisco Support & Troubleshooting Documentation Hub",
                "url": "https://www.cisco.com/c/en/us/support/index.html",
            },
        ],
    },
}


def get_cisco_guidance(root_cause: str) -> Dict[str, Any]:
    """Return Cisco CLI commands and official Cisco doc links for a given triage root cause."""
    key = root_cause.upper()
    return CISCO_KB.get(key, CISCO_KB["HEALTHY"])


def list_cisco_causes() -> List[str]:
    """Return all root-cause keys covered by the Cisco KB."""
    return sorted(CISCO_KB.keys())
