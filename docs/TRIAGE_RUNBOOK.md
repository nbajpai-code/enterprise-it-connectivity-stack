# Enterprise IT Connectivity Triage Runbook (L1–L7)

Follow this bottom-up isolation workflow during any enterprise outage ("app is slow", "SaaS unreachable", "VPN users can't connect"):

## 1. Local Posture & Gateway (L1–L3)
```bash
net-triage posture
net-triage ping <gateway-or-target>
```
- **If local IP is `127.0.0.1` or APIPA `169.254.x.x`:** DHCP / Wi-Fi / VPN adapter fault.
- **If ping shows packet loss > 2% or jitter:** Escalate to WAN / SD-WAN / ISP team.

## 2. DNS Resolution (Split-Horizon & Resolver Health)
```bash
net-triage dns <fqdn>
```
- **FAIL (`DNS_FAILURE`):** Check internal vs external split-horizon zones, VPN DNS suffix push, and forwarder health.
- **WARN (>250 ms):** Resolver saturation or failing primary DNS server causing failover timeouts.

## 3. TCP Reachability (Firewall Drop vs Service Down)
```bash
net-triage tcp <host> --ports 443,80,22,636
```
- **`PORT_CLOSED_RST`:** Network path is open; escalate to Application / Load Balancer team (service not listening).
- **`TIMEOUT_FIREWALL_OR_ROUTE_DROP`:** Silent packet drop; escalate to NetSec / Firewall / Cloud Security Group team.

## 4. TLS & X.509 Certificate Health
```bash
net-triage tls <host> --port 443
```
- **Verify:** `days_until_expiry > 30`, `tls_version` is TLSv1.2/TLSv1.3, and `issuer_cn` matches expected CA (or corporate SSL-inspection proxy CA if behind Zscaler/Netskope).

## 5. L7 HTTP / Proxy / CDN Isolation
```bash
net-triage full https://<host>/health --sla-ms 800 --markdown
```
- Check `proxy_or_cdn_hints` (`Via`, `CF-Ray`, `X-Cache`, `X-Azure-Ref`) to separate corporate proxy / CDN edge issues from origin 5xx errors.
- Paste the `--markdown` output directly into ServiceNow, Jira, or PagerDuty.
