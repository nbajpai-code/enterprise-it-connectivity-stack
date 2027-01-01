# Enterprise IT Connectivity War-Room Playbooks

> **Use this index during live P1/P2 incidents.** Match what the user or monitor is reporting, jump straight to the playbook, and follow the 5-minute decision tree.

| Symptom Reported | Severity | Playbook | Primary Escalation |
| :--- | :---: | :--- | :--- |
| **"VPN / remote users can't reach internal AWS / Azure / GCP apps"** | **P1** | [P1 — VPN to Hybrid Cloud Unreachable](P1-vpn-to-cloud-unreachable.md) | NetOps + CloudOps |
| **"Ping & DNS work, but HTTPS, SSH, or DB queries hang/stall"** | **P1** | [P1 — PMTUD / MTU & Asymmetric Routing Stall](P1-pmtud-mtu-asymmetric-stall.md) | NetOps + SecOps |
| **"Users on office Wi-Fi can't connect, fail 802.1X, or get no IP"** | **P1** | [P1 — Site Wi-Fi, 802.1X EAP-TLS & DHCP Outage](P1-wifi-8021x-dhcp-outage.md) | Wireless / NetOps |
| **"TLS / SSL certificate error or sudden untrusted CA warnings"** | **P1/P2** | [P1 — TLS Expiry & SSL Inspection Breakage](P1-tls-cert-ssl-inspection-break.md) | SecOps + AppOps |
| **"SaaS / API is returning 5xx or suddenly slow for one/all sites"** | **P2** | [P2 — SaaS / Proxy 5xx & Latency Spike](P2-saas-proxy-5xx-latency.md) | NetOps + AppOps |
| **War-Room Coordination, Escalation & Post-Mortem** | All | [War-Room RACI & Blameless RCA Template](WAR_ROOM_RACI_AND_RCA_TEMPLATE.md) | Incident Commander |

---

## First 60 Seconds (Every Incident)
Run a **Blast-Radius Sweep** before deep-diving a single router or firewall:
```bash
PYTHONPATH=. python3 -m triage.cli sweep --targets https://example.com,127.0.0.1:443
```
- **All targets fail DNS** → Corporate DNS / VPN DNS push outage.
- **Only cloud targets fail** → Direct Connect / ExpressRoute / Interconnect / TGW / VPN tunnel fault.
- **Only 1 app fails** → Application / Load Balancer / Target Security Group fault.
