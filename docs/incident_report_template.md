# Incident Response Report (Template)

**Organization:** Hyderabad Wealth Management (Lab Simulation)  
**Incident ID:** INC-2026-001  
**Analyst:** `<Your Name>`  
**Severity:** Critical  

## 1. Executive Summary
Summarize what happened, which systems and customer data categories were affected, how it was detected, and current containment status in 3–5 sentences.

## 2. Reconstructed Attack Timeline (Minute-Accurate)
| Time (IST) | Log Source | Source IP / Host | User | Event Summary | Detection Rule | MITRE ATT&CK Tactic |
|---|---|---|---|---|---|---|
| `HH:MM` | `<source>` | `<ip/host>` | `<user>` | `<summary>` | `RULE-XXX` | `Initial Access / Privilege Escalation / Exfiltration` |

## 3. Root Cause & Impact Assessment
- **Initial Entry Vector:** `<describe credential/access vector>`
- **Affected Assets:** `<list endpoints, servers, or web APIs>`
- **Data Exposure Scope:** `<specify customer bank account or transaction records>`

## 4. Containment, Eradication & Recovery
- **Containment Actions:** `<IP blocks, account disablement, session revocation>`
- **Eradication & Hardening:** `<MFA enforcement, password rotation, least-privilege review>`
- **Verification:** `<confirm no recurring anomalous logins or outbound transfers>`

## 5. Rule Evasion & Detection Improvement
- **How an attacker could evade your best rule:** `<e.g., low-and-slow pacing, living-off-the-land binaries, rotating IPs>`
- **Recommended Layered Defenses:** `<behavioral baselines, MFA, egress filtering>`
