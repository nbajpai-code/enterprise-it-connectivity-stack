# Playbook P1-04: TLS Certificate Expiry or SSL Inspection Breakage

**Trigger:** Browsers, CLI tools, or microservices fail with `CERT_HAS_EXPIRED`, `CERTIFICATE_VERIFY_FAILED`, `HOSTNAME_MISMATCH`, or sudden untrusted-issuer errors.

---

## Step-by-Step War-Room Execution

### Step 1: Inspect Live Certificate Chain & Issuer (30 seconds)
```bash
net-triage tls <host> --port 443
net-triage full https://<host> --markdown
```
- Check `days_until_expiry`, `tls_version`, `subject_cn`, `issuer_cn`, and `san_count`.

### Step 2: Classify the Failure Mode
| Signal | Probable Cause | Immediate Fix |
| :--- | :--- | :--- |
| **`days_until_expiry <= 0`** | Expired origin/edge/LB certificate | Renew & redeploy in AWS ACM, Azure Key Vault, Cisco ASA/FTD trustpoint, or ingress controller. |
| **`issuer_cn` is Zscaler / Netskope / Corporate Proxy** | SSL inspection proxy MITM cert not trusted by CLI/container/app | Add corporate proxy root CA to trust store (`SSL_CERT_FILE` / OS keychain) or add SSL bypass exception for pinned apps. |
| **`HOSTNAME_MISMATCH`** | Missing SAN entry or wrong SNI backend | Add FQDN to SAN list or verify load balancer SNI routing rule. |
| **`TLSv1` / `TLSv1.1`** | Legacy cipher/protocol rejected by modern clients | Upgrade endpoint policy to TLS 1.2 / TLS 1.3 minimum. |

### Step 3: Platform Verification Commands
```text
ASA/FTD# show crypto ca certificates
```
```bash
aws acm list-certificates --certificate-statuses ISSUED EXPIRED
az network application-gateway ssl-cert list -g <rg> --gateway-name <gw>
```
