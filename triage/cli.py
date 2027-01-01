"""Unified CLI (`net-triage`) for the Enterprise IT Connectivity Triage Stack."""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from triage import __version__
from triage.cisco_kb import CISCO_KB, get_cisco_guidance
from triage.dns_triage import triage_dns
from triage.http_triage import triage_http
from triage.hybrid_kb import HYBRID_KB, get_hybrid_guidance
from triage.incident_engine import run_full_triage
from triage.ledger import IncidentLedger
from triage.path_triage import get_local_network_posture, triage_ping
from triage.sweep import PLAYBOOK_CATALOG, run_blast_radius_sweep
from triage.tcp_triage import triage_tcp_ports
from triage.tls_triage import triage_tls


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="net-triage",
        description="Enterprise IT Connectivity Stack & L1-L7 Triage CLI",
    )
    parser.add_argument("--version", action="version", version=f"net-triage {__version__}")
    sub = parser.add_subparsers(dest="command")

    p_full = sub.add_parser("full", help="Run full L3-L7 connectivity triage with root-cause classification")
    p_full.add_argument("target", help="Hostname, host:port, or http(s):// URL")
    p_full.add_argument("--port", type=int, default=None)
    p_full.add_argument("--sla-ms", type=float, default=1000.0)
    p_full.add_argument("--markdown", action="store_true", help="Output ServiceNow/Jira-ready Markdown ticket")
    p_full.add_argument("--db", default="triage_ledger.db", help="SQLite ledger path (or :memory:)")

    p_dns = sub.add_parser("dns", help="Triage DNS A/AAAA/PTR resolution & latency")
    p_dns.add_argument("host")

    p_tcp = sub.add_parser("tcp", help="Probe TCP ports and distinguish firewall drops vs closed ports")
    p_tcp.add_argument("host")
    p_tcp.add_argument("--ports", default="80,443,22", help="Comma-separated port list")
    p_tcp.add_argument("--timeout", type=float, default=3.0)

    p_tls = sub.add_parser("tls", help="Inspect TLS version, cipher suite, and X.509 certificate expiry")
    p_tls.add_argument("host")
    p_tls.add_argument("--port", type=int, default=443)

    p_http = sub.add_parser("http", help="Probe HTTP/HTTPS endpoint status, latency, and proxy/CDN headers")
    p_http.add_argument("url")
    p_http.add_argument("--sla-ms", type=float, default=1000.0)

    p_ping = sub.add_parser("ping", help="Run bounded ICMP packet-loss & RTT triage")
    p_ping.add_argument("host")
    p_ping.add_argument("--count", type=int, default=3)

    sub.add_parser("posture", help="Show local host outbound IP and available OS triage tools")

    p_cisco = sub.add_parser("cisco-kb", help="Show Cisco CLI commands & official troubleshooting doc links")
    p_cisco.add_argument("--cause", default=None, help="Optional root cause (e.g. FIREWALL_OR_ROUTING_DROP, DNS_FAILURE)")

    p_hybrid = sub.add_parser("hybrid-kb", help="Show Hybrid Cloud (AWS DX/TGW/VPN, Azure ExpressRoute, GCP Interconnect) guidance")
    p_hybrid.add_argument("--cause", default=None, help="Optional root cause (e.g. FIREWALL_OR_ROUTING_DROP, DNS_FAILURE)")

    p_sweep = sub.add_parser("sweep", help="Run a multi-target blast-radius sweep to isolate local vs circuit vs single-app outages")
    p_sweep.add_argument("--targets", required=True, help="Comma-separated list of URLs or host:port targets")
    p_sweep.add_argument("--sla-ms", type=float, default=1000.0)

    sub.add_parser("playbooks", help="List available P1/P2 war-room connectivity playbooks")

    p_serve = sub.add_parser("serve", help="Start the Enterprise Connectivity Triage REST API & Web Console")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8090)
    p_serve.add_argument("--db", default="triage_ledger.db")

    args = parser.parse_args(argv)

    if args.command == "full":
        report = run_full_triage(args.target, port=args.port, sla_ms=args.sla_ms)
        ledger = IncidentLedger(args.db)
        try:
            ledger.record(report)
        finally:
            ledger.close()
        if args.markdown:
            print(report.to_markdown())
        else:
            print(json.dumps(report.to_dict(), indent=2))
        return 0 if report.probable_root_cause == "HEALTHY" else 1

    if args.command == "dns":
        print(json.dumps(triage_dns(args.host).to_dict(), indent=2))
        return 0

    if args.command == "tcp":
        ports = [int(p.strip()) for p in args.ports.split(",") if p.strip()]
        probes = triage_tcp_ports(args.host, ports, timeout_s=args.timeout)
        print(json.dumps({"host": args.host, "probes": [p.to_dict() for p in probes]}, indent=2))
        return 0

    if args.command == "tls":
        print(json.dumps(triage_tls(args.host, port=args.port).to_dict(), indent=2))
        return 0

    if args.command == "http":
        print(json.dumps(triage_http(args.url, sla_ms=args.sla_ms).to_dict(), indent=2))
        return 0

    if args.command == "ping":
        print(json.dumps(triage_ping(args.host, count=args.count).to_dict(), indent=2))
        return 0

    if args.command == "posture":
        print(json.dumps(get_local_network_posture(), indent=2))
        return 0

    if args.command == "cisco-kb":
        if args.cause:
            print(json.dumps({"root_cause": args.cause.upper(), "guidance": get_cisco_guidance(args.cause)}, indent=2))
        else:
            print(json.dumps(CISCO_KB, indent=2))
        return 0

    if args.command == "hybrid-kb":
        if args.cause:
            print(json.dumps({"root_cause": args.cause.upper(), "guidance": get_hybrid_guidance(args.cause)}, indent=2))
        else:
            print(json.dumps(HYBRID_KB, indent=2))
        return 0

    if args.command == "sweep":
        targets = [t.strip() for t in args.targets.split(",") if t.strip()]
        res = run_blast_radius_sweep(targets, sla_ms=args.sla_ms)
        print(json.dumps(res.to_dict(), indent=2))
        return 0 if res.blast_radius_classification == "ALL_HEALTHY" else 1

    if args.command == "playbooks":
        print(json.dumps({"playbooks": PLAYBOOK_CATALOG}, indent=2))
        return 0

    if args.command == "serve":
        from triage.api import TriageServer

        srv = TriageServer((args.host, args.port), db_path=args.db)
        print(f"Enterprise IT Connectivity Triage Console listening on http://{args.host}:{args.port}/")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            srv.server_close()
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
