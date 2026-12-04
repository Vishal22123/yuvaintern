# Mini-SOC & Incident Response Lab (Hyderabad Wealth Management)

A hands-on SIEM and incident response lab simulating log monitoring for a boutique wealth management firm protecting customer bank account and transaction records.

## Architecture

```mermaid
flowchart LR
    W["Windows Security Logs"] -->|"Filebeat"| ES["Elasticsearch"]
    L["Linux Auth Logs"] -->|"Filebeat"| ES
    WEB["Web App & Firewall Logs"] -->|"Filebeat"| ES
    ES --> KIB["Kibana SOC Dashboard"]
    GEN["scripts/generate_logs.py"] -->|"3 Log Sources"| W
    GEN --> L
    GEN --> WEB
    EVAL["scripts/evaluate_rules.py"] -->|"Alert Output"| SOAR["scripts/soar_block_ip.py"]
```

## Scenario Overview
The firm's servers generate normal business-hours telemetry alongside a hidden multi-stage intrusion that obtains initial access through credential abuse, escalates privileges on internal systems, and stages sensitive transaction records for outbound transfer. Students ingest the logs into Elasticsearch/Kibana (or evaluate them locally with Python), tune the detection rules to keep false positives below 20%, reconstruct a minute-accurate timeline mapped to high-level MITRE ATT&CK tactics (**Initial Access**, **Privilege Escalation**, **Exfiltration**), and deliver an incident report and playbook.

## Quickstart

### 1. Generate the Multi-Source Dataset
```bash
python scripts/generate_logs.py
```
This populates `logs/` with three normalized log files:
- `logs/windows_security.jsonl`
- `logs/linux_auth.log`
- `logs/webapp_access.log`

### 2. Run the SIEM Stack (Docker)
```bash
docker compose up -d
```
Once healthy, open Kibana at `http://localhost:5601`, create a Data View matching `soc-logs-*`, and build your dashboard (alert counts, severity breakdown, top source IPs).

### 3. Evaluate Detection Rules & SOAR Automation (CLI)
```bash
python scripts/evaluate_rules.py
python scripts/soar_block_ip.py
```

## Project Structure
- `docker-compose.yml` — Local Elasticsearch, Kibana, and Filebeat stack.
- `config/filebeat.yml` — Log ingestion configuration for all three sources.
- `scripts/generate_logs.py` — Synthetic baseline + multi-stage anomaly log generator.
- `rules/detection_rules.yml` — Eight detection rules with allowlist tuning parameters.
- `scripts/evaluate_rules.py` — Lightweight rule engine to test alert volume and false-positive ratio.
- `scripts/soar_block_ip.py` — Stretch automated response simulation (dry-run IP block / account disable).
- `docs/incident_report_template.md` — Template for executive summary, timeline, and remediation.
- `docs/ir_playbook_template.md` — Template for repeatable incident response actions.

## Deliverables Checklist
- [ ] Exported lab architecture diagram
- [ ] Eight tuned detection rules (`rules/detection_rules.yml`) with false positives < 20%
- [ ] SOC dashboard screenshots (alert counts, severity, top sources)
- [ ] Completed incident response report (`docs/incident_report_template.md`)
- [ ] Completed IR playbook (`docs/ir_playbook_template.md`)
- [ ] Brief explanation of rule evasion (e.g., low-and-slow pacing, living-off-the-land) and layered defenses
