# Cisco Enterprise Connectivity Troubleshooting Compendium

A field-ready reference mapping L1–L7 connectivity failures to **Cisco IOS-XE / Catalyst, ASA / Secure Firewall (FTD), SD-WAN, Meraki MX/MR, and Catalyst 9800 WLC** diagnostic commands and official Cisco support documentation.

---

## 1. Layer 1 / Layer 2 — Cisco Catalyst Switching & Interface Health

Physical errors, bad optics/SFPs, duplex mismatches, and queue drops cascade into OSPF/BGP flaps and application timeouts.

```text
Switch# show interfaces <interface-id>
Switch# show interfaces status
Switch# show interfaces counters errors
Switch# show logging | include <interface-id>
Switch# show spanning-tree detail | include ieee|exec|from
```

- **CRC / Input / Frame Errors:** Inspect patch cables, SFP transceivers (`show interfaces transceiver detail`), and duplex negotiation (`show interfaces status`).
- **Input / Output Drops:** Interface buffer/QoS queue exhaustion under microbursts; verify QoS queuing (`show policy-map interface`).
- **Official Cisco Reference:** [Cisco Catalyst Switch Troubleshooting & TechNotes](https://www.cisco.com/c/en/us/support/switches/index.html)

---

## 2. Layer 3 — OSPF & BGP Routing Adjacencies (IOS-XE / NX-OS)

### OSPF Troubleshooting
```text
Router# show ip ospf neighbor
Router# show ip ospf interface <interface-id>
Router# show ip route ospf
```
- **Stuck in `EXSTART` / `EXCHANGE`:** Classic **MTU mismatch** between neighbors. Match interface MTUs or apply `ip ospf mtu-ignore` where policy permits.
- **Stuck in `INIT` / `DOWN`:** Verify matching Hello/Dead timers, Area ID/type (Stub/NSSA), network type (Broadcast vs Point-to-Point), and MD5/SHA authentication keys.
- **Official Cisco Reference:** [Cisco OSPF Troubleshooting TechNotes](https://www.cisco.com/c/en/us/support/ip/open-shortest-path-first-ospf/tsd-products-support-troubleshoot-and-alerts.html)

### BGP Troubleshooting
```text
Router# show ip bgp summary
Router# show ip bgp neighbors <peer-ip>
Router# show logging | include BGP
Router# ping <peer-ip> size 1400 df-bit
```
- **Stuck in `Active`:** TCP port 179 handshake failing — check ACLs, firewall policies, `ebgp-multihop` TTL, or missing return route.
- **Stuck in `Idle`:** No route to peer or administrative shutdown (`Idle (Admin)`).
- **`Hold Time Expired` Notifications:** Keepalives dropped due to high CPU, interface drops, or PMTUD blackholes on large BGP UPDATE packets (verify with DF-bit ping).
- **Official Cisco Reference:** [Cisco BGP Troubleshooting TechNotes](https://www.cisco.com/c/en/us/support/ip/border-gateway-protocol-bgp/tsd-products-support-troubleshoot-and-alerts.html)

---

## 3. Firewalls & VPN — Cisco ASA / Secure Firewall (FTD) & AnyConnect / IPsec

`packet-tracer` simulates an exact packet through ingress, RPF, ACL, NAT, and crypto phases without waiting for live traffic.

```text
! Outbound internal host -> VPN / Internet
ASA/FTD# packet-tracer input inside tcp <src-ip> 12345 <dst-ip> 443

! Inbound decrypted traffic from IPsec / AnyConnect VPN -> Internal server
ASA/FTD# packet-tracer input outside tcp <vpn-client-ip> 12345 <internal-ip> 443 detrans

! Companion VPN & NAT verification
ASA/FTD# show crypto ikev2 sa
ASA/FTD# show crypto ipsec sa
ASA/FTD# show vpn-sessiondb detail anyconnect
ASA/FTD# show nat detail
```

### Interpreting `packet-tracer` Drop Phases
| Phase | Root Cause | Fix |
| :--- | :--- | :--- |
| **`rpf-check`** | Reverse Path Forwarding failure (asymmetric route) | Verify static/dynamic return route points to the correct interface/tunnel. |
| **`access-list`** | Blocked by interface ACL, crypto ACL, or FMC Access Control Policy | Update ACP / split-tunnel ACL for source, destination, and TCP/UDP port. |
| **`nat`** | VPN traffic caught by dynamic PAT/NAT | Add **NAT exemption** (twice-NAT static identity rule with `no-proxy-arp`). |
| **`vpn` / `crypto`** | Proxy ID / interesting traffic mismatch | Align local/remote subnets, IKEv2 proposals, and PFS groups on both peers. |

- **Official Cisco References:**
  - [Cisco Secure Firewall (FTD) & ASA Troubleshooting TechNotes](https://www.cisco.com/c/en/us/support/security/firepower-ngfw/tsd-products-support-troubleshoot-and-alerts.html)
  - [Cisco ASA 5500-X / VPN & Packet-Tracer TechNotes](https://www.cisco.com/c/en/us/support/security/asa-5500-series-next-generation-firewalls/tsd-products-support-troubleshoot-and-alerts.html)
  - [Cisco Secure Client (AnyConnect) Troubleshooting](https://www.cisco.com/c/en/us/support/security/anyconnect-secure-mobility-client/tsd-products-support-troubleshoot-and-alerts.html)

---

## 4. WAN, TCP MTU / MSS Clamping, Cisco SD-WAN & Meraki MX/MR

**PMTUD Blackhole Symptom:** Small pings, DNS, and TCP SYN handshakes succeed, while HTTPS, file transfers, or EAP-TLS hang.

```bash
# Windows DF-bit MTU discovery (1472 payload + 28 IP/ICMP = 1500 bytes)
ping <dst-ip> -l 1472 -f

# Linux DF-bit MTU discovery
ping -M do -s 1472 <dst-ip>

# macOS DF-bit MTU discovery
ping -D -s 1472 <dst-ip>
```

### Cisco SD-WAN (IOS-XE) & Meraki Guidance
- **Ensure ICMP Type 3 Code 4 (*Fragmentation Needed*)** is permitted across firewalls and SD-WAN security policies so Path MTU Discovery functions.
- **TCP MSS Clamping (Cisco SD-WAN):** Account for 50–70 bytes of IPsec/GRE overlay overhead; clamp TCP MSS to **`1360–1380`** bytes on tunnel feature templates and verify `crypto ipsec df-bit clear` where required.
- **Cisco SD-WAN CLI Checks:**
  ```text
  cEdge# show sdwan control connections
  cEdge# show sdwan bfd sessions
  cEdge# show sdwan omp peers
  ```
- **Cisco Meraki MX / MR:** MX defaults to 1500 MTU (no jumbo frames). On PPPoE (`1492`) or SSE/cloud-security tunnels, verify custom WAN MTU with Meraki Support. For wireless DHCP timeouts, temporarily test **NAT Mode vs Bridge Mode** on the SSID and capture packets on the MR wired uplink.
- **Official Cisco References:**
  - [Cisco SD-WAN Troubleshooting TechNotes](https://www.cisco.com/c/en/us/support/routers/sd-wan/tsd-products-support-troubleshoot-and-alerts.html)
  - [Cisco Resolve IP Fragmentation, MTU, MSS & PMTUD Issues](https://www.cisco.com/c/en/us/support/docs/ip/generic-routing-encapsulation-gre/25885-pmtud-ipfrag.html)
  - [Cisco Meraki Documentation & Troubleshooting Portal](https://documentation.meraki.com/)

---

## 5. DNS (EDNS0 / Umbrella), Wireless & 802.1X / EAP-TLS

- **EDNS0 / DNSSEC UDP Fragmentation:** Large UDP DNS responses (>512–1500 bytes) can be silently dropped by firewalls or SD-WAN overlays. Test TCP DNS fallback immediately:
  ```bash
  nslookup -vc <fqdn> <dns-server-ip>
  dig +tcp <fqdn> @<dns-server-ip>
  ```
- **Enterprise Wireless 802.1X / EAP-TLS Drops:** Certificate-heavy EAP-TLS/PEAP RADIUS packets frequently exceed 1500 bytes. Ensure intermediate Catalyst trunks pass full 1500+ tagged frames and firewalls do not drop fragmented UDP/RADIUS (`1812`/`1813`).
- **Catalyst 9800 WLC Radioactive Trace:**
  ```text
  WLC9800# debug wireless mac <client-mac> internal
  WLC9800# show wireless client mac-address <client-mac> detail
  ```
- **Official Cisco Reference:** [Cisco Catalyst 9800 Wireless Controller Troubleshooting](https://www.cisco.com/c/en/us/support/wireless/catalyst-9800-series-wireless-controllers/tsd-products-support-troubleshoot-and-alerts.html)
