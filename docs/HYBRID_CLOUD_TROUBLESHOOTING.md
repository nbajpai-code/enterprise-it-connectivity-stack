# Hybrid Network Troubleshooting Guide (On-Premises ↔ AWS / Azure / GCP)

A field-ready runbook for triaging **On-Premises ↔ Multi-Cloud** connectivity across **AWS Direct Connect / Transit Gateway / Site-to-Site VPN**, **Azure ExpressRoute / VPN Gateway**, and **Google Cloud Interconnect / Cloud Router**.

---

## 1. AWS Hybrid Connectivity (Direct Connect, Transit Gateway, Site-to-Site VPN & Reachability Analyzer)

### Phase A: Direct Connect (DX) & Transit VIF BGP
- **ASN Rule:** When attaching a Transit Gateway (TGW) to a Direct Connect Gateway (DXGW), the **TGW ASN and DXGW ASN must be different**.
- **Multi-Hop eBGP vs TTL Security:** Private VIFs use single-hop eBGP (TTL=1), whereas **Transit VIFs use multi-hop eBGP**. Do not enforce strict single-hop `ttl-security hops 1` on your on-premises router for Transit VIF peers, or BGP packets will be silently dropped.
- **CLI Diagnostics:**
  ```bash
  aws directconnect describe-connections
  aws directconnect describe-virtual-interfaces
  aws ec2 describe-vpn-connections
  aws ec2 search-transit-gateway-routes --transit-gateway-route-table-id <tgw-rtb-id> --filters Name=state,Values=active
  ```

### Phase B: AWS VPC Reachability Analyzer
Reachability Analyzer statically models VPC Route Tables, NACLs, Security Groups, TGW attachments, VPNs, and DXGW paths without injecting live traffic.
```bash
aws ec2 start-network-insights-analysis --network-insights-path-id <nip-id>
aws ec2 describe-network-insights-analyses --network-insights-analysis-ids <nia-id>
```
| Explanation Code | Root Cause | Remediation |
| :--- | :--- | :--- |
| **`TGW_BAD_STATE_VPN`** | Site-to-Site VPN tunnel attached to TGW is down | Verify Customer Gateway IKEv2/IPsec SAs, PSK, and UDP `500`/`4500` firewall rules. |
| **`TGW_ROUTE_AZ_RESTRICTION`** | TGW VPC attachment lacks a subnet in the source AZ | Enable a TGW attachment subnet in every Availability Zone hosting workloads. |
| **`UNIDIRECTIONAL_PATH_ANALYSIS_ONLY`** | Asymmetric or missing on-prem return path | Verify on-prem routers/firewalls have symmetric return routes back to AWS VPC CIDRs. |

### Phase C: AWS Hybrid DNS (Route 53 Resolver)
- Verify **Route 53 Resolver Inbound/Outbound Endpoints** have Security Groups allowing TCP/UDP `53` from/to on-premises DNS forwarders and that Forwarding Rules are associated with the target VPCs.
- **Official AWS References:**
  - [AWS Direct Connect Troubleshooting](https://docs.aws.amazon.com/directconnect/latest/UserGuide/Troubleshooting.html)
  - [AWS Site-to-Site VPN Troubleshooting](https://docs.aws.amazon.com/vpn/latest/s2svpn/Troubleshooting.html)
  - [AWS Transit Gateway Documentation](https://docs.aws.amazon.com/vpc/latest/tgw/what-is-transit-gateway.html)
  - [AWS VPC Reachability Analyzer Explanation Codes](https://docs.aws.amazon.com/vpc/latest/reachability/explanation-codes.html)
  - [Amazon Route 53 Resolver Hybrid DNS](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resolver.html)

---

## 2. Microsoft Azure Hybrid Connectivity (ExpressRoute, VPN Gateway & Network Watcher)

### Key Pitfalls
- **Control Plane vs. Data Plane:** An `Established` ExpressRoute BGP session only proves control-plane peering; traffic can still drop on **User Defined Routes (UDRs)**, **NSGs**, or asymmetric paths.
- **Asymmetric Routing (ExpressRoute + Backup VPN):** If outbound traffic exits via ExpressRoute (`SYN`) while return traffic enters via Site-to-Site VPN (`SYN-ACK`), stateful on-premises firewalls (e.g., Cisco ASA/FTD) will drop the session. Enforce symmetric BGP **AS-Path prepending** / **Local Preference** and verify **Effective Routes** on the Azure NIC.
- **Network Watcher Scope:** Use **IP Flow Verify** and **Next Hop** for VM-to-on-prem routing isolation. Note that **Network Watcher VPN Troubleshoot** diagnoses VPN Gateways/S2S tunnels, *not* ExpressRoute circuits.

### PowerShell / Azure CLI Checks
```powershell
Get-AzVirtualNetworkGatewayBgpPeerStatus -ResourceGroupName <rg> -VirtualNetworkGatewayName <vgw>
Get-AzVirtualNetworkGatewayLearnedRoute -ResourceGroupName <rg> -VirtualNetworkGatewayName <vgw> -Peer <peer-ip>
Get-AzVirtualNetworkGatewayAdvertisedRoute -ResourceGroupName <rg> -VirtualNetworkGatewayName <vgw> -Peer <peer-ip>
```
```bash
az network nic show-effective-route-table --resource-group <rg> --name <nic-name>
az network express-route list-route-tables --resource-group <rg> --name <circuit> --peering-name AzurePrivatePeering --path primary
```
- **Official Azure References:**
  - [Azure ExpressRoute Troubleshooting & Connectivity](https://learn.microsoft.com/en-us/azure/expressroute/expressroute-troubleshooting-expressroute-overview)
  - [Azure VPN Gateway BGP Troubleshooting](https://learn.microsoft.com/en-us/azure/vpn-gateway/vpn-gateway-troubleshoot-bgp)
  - [Azure Network Watcher Diagnostics (Next Hop / IP Flow Verify)](https://learn.microsoft.com/en-us/azure/network-watcher/network-watcher-overview)

---

## 3. Google Cloud Hybrid Connectivity (Cloud Interconnect, Cloud Router & Connectivity Tests)

### Key Checks & Gotchas
- **Physical & VLAN Diagnostics:**
  ```bash
  gcloud compute interconnects get-diagnostics <interconnect-name>
  gcloud compute routers get-status <router-name> --region <region>
  ```
- **Partner Interconnect Link-Local Caveat:** Some Partner Interconnect providers filter ICMP to `169.254.0.0/16`, so Cloud Router link-local pings may fail even when BGP is healthy.
- **Cloud Router Log Codes:** Check Cloud Logging for `NOTIFICATION_RECEIVED` (peer hold-timer/ASN mismatch), `CONFIG_DISABLED` (VLAN attachment admin-down), and `MD5_AUTH_INTERNAL_PROBLEM`.
- **Dynamic Routing Mode:** If workloads across multiple GCP regions must reach on-premises over a single Interconnect, set VPC Dynamic Routing Mode to **Global** (not Regional).
- **Network Intelligence Center Connectivity Tests:** Statically and dynamically trace paths between Compute Engine VMs and on-premises IPs across VLAN attachments, BGP routes, and VPC firewall rules.
- **Official Google Cloud References:**
  - [Google Cloud Interconnect Troubleshooting](https://cloud.google.com/network-connectivity/docs/interconnect/support/troubleshooting)
  - [Google Cloud Router BGP Troubleshooting](https://cloud.google.com/network-connectivity/docs/router/support/troubleshooting)
  - [Google Cloud Network Intelligence Center Connectivity Tests](https://cloud.google.com/network-intelligence-center/docs/connectivity-tests/concepts/overview)

---

## 4. Cross-Cloud Hybrid Failure Matrix (On-Prem ↔ Cloud)

| Symptom | Likely Hybrid Cause | Verification |
| :--- | :--- | :--- |
| **Small pings work; HTTPS / DB / large transfers stall** | **MTU / MSS mismatch** (Direct Connect 9001/8500/1500 vs IPsec VPN 1446/1379) | Run DF-bit ping (`ping -M do -s 1472`) & clamp TCP MSS to `1360–1379` on IPsec tunnels |
| **Intermittent timeouts on active/active DX + VPN** | **Asymmetric routing** hitting stateful on-prem firewall | Compare cloud Effective Routes vs on-prem `show ip bgp` & run Cisco `packet-tracer` |
| **On-prem resolves public IP instead of PrivateLink / Private Endpoint** | **Hybrid split-horizon DNS** missing conditional forwarder | Check Route 53 Resolver / Azure Private DNS Resolver / Cloud DNS forwarding zones |
| **BGP `Established` but zero traffic passes** | Missing TGW/VPC route propagation, NACL/NSG deny, or Regional vs Global routing mode | Run AWS Reachability Analyzer, Azure Next Hop / IP Flow Verify, or GCP Connectivity Tests |
