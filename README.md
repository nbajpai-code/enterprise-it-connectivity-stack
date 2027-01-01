# Enterprise IT Connectivity & Triage Stack (`net-triage`)

A **zero-dependency Python** enterprise IT connectivity stack for rapid **L3–L7 incident triaging** — combining CLI probes, an automated root-cause classification engine, a persistent SQLite incident ledger with ServiceNow/Jira Markdown export, a REST API, and a live browser Triage Console.

---

## Architecture

```mermaid
flowchart TB
    UI["Web Triage Console (GET /) & REST API"] --> ENG["L3–L7 Root-Cause Engine (incident_engine.py)"]
    CLI["net-triage CLI (cli.py)"] --> ENG
    ENG --> DNS["DNS Probe (A/AAAA/PTR + Latency)"]
    ENG --> TCP["TCP Port Probe (Open vs RST vs Firewall Drop)"]
    ENG --> TLS["TLS/X.509 Probe (Version, Cipher, Cert Expiry)"]
    ENG --> HTTP["HTTP/Proxy Probe (Status, TTFB/Total, CDN/Proxy Headers)"]
    ENG --> PATH["Local Posture & Bounded ICMP Ping"]
    ENG --> LEDGER[("SQLite Incident Ledger + Markdown Ticket Export")]
```

---

## Quickstart

```bash
# 1. Run a multi-target Blast-Radius Sweep to isolate local vs circuit vs single-app outages
PYTHONPATH=. python3 -m triage.cli sweep --targets https://example.com,127.0.0.1:443

# 2. Run full L3-L7 connectivity triage with ServiceNow/Jira Markdown output
PYTHONPATH=. python3 -m triage.cli full https://example.com --markdown

# 2. Individual layer probes
PYTHONPATH=. python3 -m triage.cli dns example.com
PYTHONPATH=. python3 -m triage.cli tcp example.com --ports 80,443,22
PYTHONPATH=. python3 -m triage.cli tls example.com --port 443
PYTHONPATH=. python3 -m triage.cli http https://example.com --sla-ms 800
PYTHONPATH=. python3 -m triage.cli posture
PYTHONPATH=. python3 -m triage.cli cisco-kb --cause FIREWALL_OR_ROUTING_DROP
PYTHONPATH=. python3 -m triage.cli hybrid-kb --cause FIREWALL_OR_ROUTING_DROP
PYTHONPATH=. python3 -m triage.cli playbooks

# 3. Launch the REST API & Interactive Triage Console on :8090
PYTHONPATH=. python3 -m triage.cli serve --host 127.0.0.1 --port 8090
```

Or via Docker Compose:
```bash
docker compose up --build
```

---

## Automated Root-Cause Classifications

| Root Cause Code | Severity | Meaning |
| :--- | :---: | :--- |
| `DNS_FAILURE` | **P1** | Hostname failed resolution (NXDOMAIN, split-horizon zone mismatch, resolver outage) |
| `FIREWALL_OR_ROUTING_DROP` | **P1** | TCP SYN timed out (perimeter/east-west firewall drop or routing blackhole) |
| `SERVICE_PORT_CLOSED` | **P1** | Host reachable, TCP port returned RST (service down or wrong LB target port) |
| `TLS_CERT_EXPIRED_OR_INVALID` | **P1** | Handshake failed, cert expired/expiring <=7d, SAN mismatch, or proxy CA untrusted |
| `HTTP_5XX_UPSTREAM` | **P1** | L7 upstream 5xx error or unreachable origin |
| `HIGH_LATENCY_DEGRADATION` | **P2** | Reachable, but total L7 latency exceeded configured SLA |
| `TLS_CERT_EXPIRING_SOON` | **P3** | Healthy connectivity, certificate expiring within 30 days |
| `HEALTHY` | **P4** | All L3–L7 checks passed within SLA |

---

## REST Endpoints

- `GET /` — Interactive Web Triage Console
- `GET /health` — Service health & local host network posture
- `POST /api/triage/full` — Coordinated L3–L7 triage + ledger persistence
- `POST /api/triage/sweep` — Multi-target Blast-Radius Sweep & playbook recommendation
- `POST /api/triage/dns` | `/tcp` | `/tls` | `/http` | `/ping` — Targeted layer probes
- `GET /api/incidents` — Recent SQLite incident ledger
- `GET /api/incidents/{incident_id}/markdown` — Export ticket-ready Markdown report (includes Cisco CLI & official doc links)
- `GET /api/cisco-kb` | `GET /api/cisco-kb/{cause}` — Cisco CLI commands & official Cisco TechNote links by root cause
- `GET /api/hybrid-kb` | `GET /api/hybrid-kb/{cause}` — Hybrid Cloud (AWS Direct Connect/TGW/VPN, Azure ExpressRoute, GCP Interconnect) CLI & doc links by root cause
- `GET /api/playbooks` — Structured catalog of P1/P2 War-Room Playbooks

### War-Room Playbooks & Reference Guides
- **[`playbooks/README.md`](playbooks/README.md)** — Master Symptom-to-Playbook Index (jump in 10 seconds)
  - [P1-01: VPN / Remote Users Cannot Reach Hybrid Cloud Apps](playbooks/P1-vpn-to-cloud-unreachable.md)
  - [P1-02: Ping & DNS Work, But HTTPS / DB / Large Transfers Stall (PMTUD / Asymmetric)](playbooks/P1-pmtud-mtu-asymmetric-stall.md)
  - [P1-03: Site-Wide Wi-Fi, 802.1X EAP-TLS & DHCP Outage](playbooks/P1-wifi-8021x-dhcp-outage.md)
  - [P1-04: TLS Certificate Expiry or SSL Inspection Breakage](playbooks/P1-tls-cert-ssl-inspection-break.md)
  - [P2-01: SaaS / API 5xx Errors or Sudden Latency Spike](playbooks/P2-saas-proxy-5xx-latency.md)
  - [War-Room Escalation RACI & Blameless RCA Template](playbooks/WAR_ROOM_RACI_AND_RCA_TEMPLATE.md)
- [`docs/TRIAGE_RUNBOOK.md`](docs/TRIAGE_RUNBOOK.md) — Step-by-step L1–L7 NOC / IT escalation runbook
- [`docs/CISCO_TROUBLESHOOTING_GUIDE.md`](docs/CISCO_TROUBLESHOOTING_GUIDE.md) — Cisco Catalyst, OSPF/BGP, ASA/FTD `packet-tracer`, AnyConnect/IPsec, SD-WAN, Meraki MX/MR, MTU/MSS, EDNS0 & WLC 9800 troubleshooting compendium
- [`docs/HYBRID_CLOUD_TROUBLESHOOTING.md`](docs/HYBRID_CLOUD_TROUBLESHOOTING.md) — On-Premises ↔ Cloud hybrid troubleshooting guide for AWS Direct Connect / TGW / VPN / Reachability Analyzer, Azure ExpressRoute / VPN Gateway / Network Watcher, and GCP Interconnect / Cloud Router / Connectivity Tests
