# War-Room Escalation RACI & Blameless Post-Mortem Template

---

## 1. Connectivity Incident Escalation Matrix (RACI)

| Layer / Symptom | Responsible (First Responder) | Accountable | Escalation Trigger |
| :--- | :--- | :--- | :--- |
| **L1/L2 Switching, Wi-Fi, SD-WAN, OSPF/BGP** | **NetOps** | VP Infrastructure | Interface CRC drops, BGP `Idle`/`Active`, BFD down, DHCP/802.1X failure |
| **Firewall ACLs, NAT, VPN, SSL Inspection, Certs** | **SecOps** | CISO / Dir SecOps | ASA/FTD `packet-tracer` drop, IPsec SA down, untrusted proxy CA, expired cert |
| **AWS DX/TGW, Azure ExpressRoute, GCP Interconnect, SG/NSG** | **CloudOps** | Dir Cloud Platform | Reachability Analyzer `TGW_*`, UDR/NSG block, Route 53/Private DNS mismatch |
| **TCP RST (`PORT_CLOSED_RST`), HTTP 5xx, Slow TTFB** | **AppOps / SRE** | Engineering Lead | Low TCP RTT with 5xx or slow origin response, unhealthy ALB/Ingress targets |

---

## 2. Blameless Post-Mortem (RCA) Template

```markdown
# Incident Post-Mortem: <INC-ID> — <Short Title>

- **Date / Duration:** YYYY-MM-DD (HH:MM–HH:MM UTC, Total: XX min)
- **Severity:** P1 / P2
- **Incident Commander:** <Name>
- **Blast Radius:** <Sites / Users / Cloud Regions Affected>
- **Triage Ticket Link:** <Paste `net-triage full --markdown` output or ledger ID>

## 1. Executive Summary
<2-3 sentences: what broke, user impact, how it was mitigated.>

## 2. Timeline (UTC)
- **HH:MM** — First alert / user report
- **HH:MM** — `net-triage sweep` isolated blast radius to <layer/circuit>
- **HH:MM** — Root cause confirmed via <packet-tracer / Reachability Analyzer / BGP logs>
- **HH:MM** — Mitigation applied; connectivity verified healthy

## 3. Root Cause & Contributing Factors
- **Primary Technical Cause:** <e.g., Asymmetric routing between DX and backup VPN after BGP change>
- **Detection Gap:** <Why monitoring didn't catch it sooner>

## 4. Action Items (Prevent Recurrence)
| Action | Owner | Due Date | Ticket |
| :--- | :--- | :--- | :--- |
| Add automated `net-triage sweep` synthetic probe for affected path | NetOps | YYYY-MM-DD | PROJ-101 |
| Enforce TCP MSS clamping / BGP route-map symmetry in Terraform/IaC | CloudOps | YYYY-MM-DD | PROJ-102 |
```
