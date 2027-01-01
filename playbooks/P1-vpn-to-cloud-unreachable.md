# Playbook P1-01: VPN / Remote Users Cannot Reach Hybrid Cloud Apps

**Trigger:** Remote AnyConnect / GlobalProtect / ZTNA users (or branch offices) report timeouts or connection failures reaching internal AWS, Azure, or GCP workloads.

---

## 5-Minute Decision Tree

```mermaid
flowchart TD
    S["Run: net-triage full <app-url> --markdown"] --> DNS{"DNS Resolved to<br/>Private Cloud IP?"}
    DNS -- "No / Public IP" --> D1["Fix Split-Horizon DNS:<br/>Route 53 Resolver / Azure Private DNS / VPN DNS Suffix"]
    DNS -- "Yes" --> TCP{"TCP Handshake<br/>Result?"}
    TCP -- "PORT_CLOSED_RST" --> R1["Path is OPEN!<br/>Escalate to AppOps: service/LB not listening"]
    TCP -- "TIMEOUT (Silent Drop)" --> FW["Run Cisco ASA/FTD packet-tracer<br/>+ Cloud Reachability Analyzer / Next Hop"]
    FW --> PHASE{"Where Did It Drop?"}
    PHASE -- "rpf-check / asymmetric" --> A1["Fix BGP Local Pref / AS-Path<br/>or Static Return Route"]
    PHASE -- "access-list / SG / NACL" --> A2["Permit CIDR/Port on ASA ACP,<br/>AWS SG/NACL, or Azure NSG"]
    PHASE -- "nat / vpn phase" --> A3["Add NAT Exemption & Verify<br/>IKEv2/IPsec SA + Split-Tunnel ACL"]
    TCP -- "OPEN" --> TLS["Proceed to TLS/HTTP check (P1-04 / P2-01)"]
```

---

## Step-by-Step War-Room Execution

### Step 1: Isolate DNS vs TCP vs L7 (60 seconds)
```bash
net-triage full https://<internal-cloud-app>/health --markdown
net-triage dns <internal-cloud-app>
```
- **Verify:** Does the FQDN resolve to the **private VPC/VNet IP** (e.g., `10.x.x.x`)? If it resolves to a public IP or NXDOMAIN, jump to Hybrid DNS checks (`aws route53resolver list-resolver-rules`, `az dns-resolver list`).

### Step 2: Trace On-Premises Firewall & VPN (Cisco ASA / FTD)
```text
ASA/FTD# show vpn-sessiondb detail anyconnect
ASA/FTD# packet-tracer input outside tcp <vpn-client-ip> 12345 <cloud-app-ip> 443 detrans
ASA/FTD# show nat detail
ASA/FTD# show crypto ipsec sa
```
- **Escalate to SecOps** if `packet-tracer` drops at `access-list`, `nat` (missing NAT exemption), or `rpf-check`.

### Step 3: Verify Cloud Gateway & Routing
- **AWS (Direct Connect / TGW / VPN):**
  ```bash
  aws directconnect describe-virtual-interfaces
  aws ec2 describe-vpn-connections
  aws ec2 start-network-insights-analysis --network-insights-path-id <nip-id>
  ```
  Watch for `TGW_BAD_STATE_VPN`, `TGW_ROUTE_AZ_RESTRICTION`, or `UNIDIRECTIONAL_PATH_ANALYSIS_ONLY`.
- **Azure (ExpressRoute / VPN Gateway):**
  ```bash
  az network nic show-effective-route-table -g <rg> -n <nic>
  ```
- **GCP (Cloud Interconnect / Cloud Router):**
  ```bash
  gcloud compute routers get-status <router> --region <region>
  ```

### Step 4: Stop & Escalate Criteria
- **Hand off to CloudOps** if on-prem `packet-tracer` succeeds and traffic exits the DX/ExpressRoute/Interconnect interface cleanly.
- **Hand off to AppOps** if `net-triage tcp` returns `PORT_CLOSED_RST`.
