# Playbook P2-01: SaaS / API 5xx Errors or Sudden Latency Spike

**Trigger:** Users report slow SaaS/internal web apps or intermittent `502`/`503`/`504` errors across one or multiple office locations.

---

## Step-by-Step War-Room Execution

### Step 1: Run Blast-Radius Sweep & Layer Timing Split (60 seconds)
```bash
net-triage sweep --targets https://<affected-app>,https://example.com
net-triage full https://<affected-app> --sla-ms 800 --markdown
```
- **Compare `dns.latency_ms`, `tcp.latency_ms`, and `http.total_ms`:**
  - High `dns.latency_ms` (>250 ms) → Corporate DNS forwarder issue.
  - High `tcp.latency_ms` (>200 ms) → WAN / SD-WAN / ISP congestion or suboptimal proxy egress POP.
  - Low `tcp.latency_ms` (<30 ms) + high `http.total_ms` (>1000 ms) or `5xx` → **Origin / application backend saturation** (escalate to AppOps).

### Step 2: Inspect Proxy & CDN Edge Headers
Review `http.proxy_or_cdn_hints` (`Via`, `CF-Ray`, `X-Cache`, `X-Served-By`, `X-Amz-Cf-Id`, `X-Azure-Ref`):
- `502`/`504` with `CF-Ray` or `Via` → Edge proxy/CDN timed out waiting for origin; capture the request ID for vendor support.

### Step 3: Verify WAN / SD-WAN Circuit & Cloud Backend Health
```text
cEdge# show sdwan bfd sessions
cEdge# show sdwan app-route stats
```
```bash
aws elbv2 describe-target-health --target-group-arn <tg-arn>
az network application-gateway show-backend-health -g <rg> -n <gw>
```
