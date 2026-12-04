# Incident Response Playbook: Credential Compromise & Unauthorized Data Download

**Trigger Conditions:** High/Critical alerts for anomalous geo-login, privilege escalation, or bulk customer data export.

## 1. Preparation
- Maintain updated asset inventories, staff geo-location baselines (Hyderabad/IST), and service-account allowlists (`svc_backup`, authorized scanners).
- Pre-stage firewall blocklist integrations and identity provider session-revocation procedures.

## 2. Detection & Triage (Target: < 15 Minutes)
1. Validate alert context across Windows security, Linux auth, and web access logs.
2. Confirm whether the user or source IP belongs to an authorized IT workflow or maintenance window.
3. Correlate preceding failed logins and subsequent process or download activity to determine blast radius.

## 3. Containment
1. **Identity:** Disable the compromised account and revoke all active sessions/tokens.
2. **Network:** Block confirmed malicious external IPs at the perimeter firewall (automated via `scripts/soar_block_ip.py` or manual rule).
3. **Host:** Isolate affected endpoints from internal database and file-server segments.

## 4. Eradication & Recovery
1. Audit local/domain administrator groups and `sudo` permissions for unauthorized changes.
2. Rotate credentials for affected accounts and enforce phishing-resistant MFA.
3. Restore systems from known-good state if persistence is suspected, and monitor closely for 72 hours.

## 5. Post-Incident Tuning
- Update `rules/detection_rules.yml` allowlists or thresholds if benign false positives exceeded 20%.
- Document lessons learned and update the SOC dashboard with new indicators.
