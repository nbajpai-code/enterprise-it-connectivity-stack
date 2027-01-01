# Playbook P1-03: Site-Wide Wi-Fi, 802.1X EAP-TLS & DHCP Outage

**Trigger:** Office users cannot join corporate SSIDs, loop on 802.1X authentication, or associate to Wi-Fi but receive no IP address (`169.254.x.x`).

---

## 5-Minute Decision Tree

```mermaid
flowchart TD
    S["Site Wi-Fi Outage"] --> AUTH{"Clients Fail<br/>802.1X Auth?"}
    AUTH -- "Yes" --> RAD["Check RADIUS (ISE/NPS) Reachability<br/>net-triage tcp <ise-ip> --ports 1812,1813,443"]
    RAD --> FRAG["Check EAP-TLS Cert Fragmentation<br/>(>1500B UDP RADIUS dropped on trunk/WAN)"]
    AUTH -- "No (Assoc OK, No IP)" --> DHCP["Isolate DHCP Relay / VLAN:<br/>Check ip helper-address & DHCP scope exhaustion"]
    DHCP --> MER{"Meraki MR?"}
    MER -- "Yes" --> NAT["Test temporary SSID switch:<br/>Bridge Mode -> NAT Mode"]
```

---

## Step-by-Step War-Room Execution

### Step 1: Verify Local Host Posture & RADIUS Reachability
```bash
net-triage posture
net-triage tcp <cisco-ise-or-nps-ip> --ports 1812,1813,443
```

### Step 2: Cisco Catalyst 9800 WLC & Switch Diagnostics
```text
WLC9800# debug wireless mac <client-mac> internal
WLC9800# show wireless client mac-address <client-mac> detail
Switch# show interfaces trunk
Switch# show interfaces counters errors
```
- **EAP-TLS Fragmentation Trap:** Large client/server certificates inside RADIUS/EAP packets exceed 1500 bytes. Ensure intermediate Catalyst trunks pass full tagged MTU and SD-WAN/firewalls do not drop fragmented UDP `1812`/`1813`.

### Step 3: Isolate DHCP Scope / Relay Failures
- Verify SVI `ip helper-address` points to healthy DHCP servers and scope utilization is `< 95%`.
- On **Cisco Meraki MR**, capture packets on the AP wired uplink to verify whether `DHCP OFFER` returns; temporarily test **NAT Mode** vs **Bridge Mode** to isolate downstream VLAN/DHCP drops.
