# Playbook P1-02: Ping & DNS Work, But HTTPS / DB / Large Transfers Stall

**Trigger:** Users report "the app loads halfway and hangs," SSH freezes after login, TLS handshakes time out, or SQL queries stall over SD-WAN, IPsec VPN, Direct Connect, or ExpressRoute.

---

## 5-Minute Decision Tree

```mermaid
flowchart TD
    S["Small packets pass, large transfers stall"] --> DF["Run DF-Bit Ping Sweep<br/>1472 -> 1400 -> 1360 bytes"]
    DF --> PASS{"Does 1472-byte<br/>DF ping pass?"}
    PASS -- "No (Drops > ~1380B)" --> MTU["PMTUD Blackhole Confirmed!<br/>1. Permit ICMP Type 3 Code 4<br/>2. Clamp TCP MSS 1360-1379 on tunnels"]
    PASS -- "Yes" --> ASYM{"Active/Active DX/ER<br/>+ Backup VPN?"}
    ASYM -- "Yes" --> SYM["Check Asymmetric Routing:<br/>Compare Cloud Effective Routes vs<br/>On-Prem show ip bgp"]
    ASYM -- "No" --> L1["Check Catalyst Switch Interface<br/>CRC / Input / Output Drops"]
```

---

## Step-by-Step War-Room Execution

### Step 1: Confirm Path MTU Blackhole (60 seconds)
```bash
# macOS
ping -D -s 1472 <target-ip>
ping -D -s 1360 <target-ip>

# Linux
ping -M do -s 1472 <target-ip>

# Windows
ping <target-ip> -l 1472 -f
```
- If `1360` passes while `1472` fails silently, **Path MTU Discovery is broken**.

### Step 2: Apply MSS Clamping & Unblock ICMP Type 3 Code 4
- **Cisco IOS-XE / SD-WAN:** Clamp TCP MSS to `1360–1379` on IPsec/GRE tunnel templates; check `crypto ipsec df-bit clear` and ensure firewalls allow **ICMP Type 3 Code 4 (Fragmentation Needed)**.
- **Cisco Meraki MX:** Verify WAN circuit MTU (1492 on PPPoE; custom MTU for SSE/cloud tunnels).
- **AWS Direct Connect + Site-to-Site VPN:** DX supports 1500/8500/9001 MTU, while IPsec VPN supports ~1446 MTU (TCP MSS `1379`). Never mix jumbo frames on a path that fails over to IPsec without MSS clamping.

### Step 3: Rule Out Asymmetric Routing & L1/L2 Drops
```text
Switch# show interfaces <if-id>
Switch# show interfaces counters errors
Router# show ip bgp summary
Router# show ip ospf neighbor
```
- Verify `SYN` and `SYN-ACK` traverse the **same** stateful firewall/circuit (avoid outbound via ExpressRoute/DX + inbound via backup VPN).
