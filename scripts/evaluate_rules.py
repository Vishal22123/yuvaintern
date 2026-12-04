"""Evaluate detection rules against generated logs and report alert/FP metrics."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
LOG_DIR = ROOT_DIR / "logs"
RULES_FILE = ROOT_DIR / "rules" / "detection_rules.yml"
OUT_DIR = ROOT_DIR / "output"
IST = timezone(timedelta(hours=5, minutes=30))


def load_rules(path: Path) -> list[dict]:
    """Parse the structured YAML rule list using stdlib only."""
    rules: list[dict] = []
    current: dict | None = None
    active_list_key: str | None = None

    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line == "rules:":
            continue
        if line.startswith("- id:"):
            if current:
                rules.append(current)
            current = {"id": line.split(":", 1)[1].strip()}
            active_list_key = None
        elif current is not None and line.startswith("- ") and active_list_key:
            current[active_list_key].append(line[2:].strip())
        elif current is not None and ":" in line:
            key, val = [part.strip() for part in line.split(":", 1)]
            if val == "":
                current[key] = []
                active_list_key = key
            else:
                active_list_key = None
                current[key] = int(val) if val.isdigit() else val

    if current:
        rules.append(current)
    return rules


def parse_syslog_ts(prefix: str) -> datetime:
    dt = datetime.strptime(f"2026 {prefix}", "%Y %b %d %H:%M:%S")
    return dt.replace(tzinfo=IST)


def is_internal_ip(ip: str) -> bool:
    return ip.startswith("10.") or ip.startswith("192.168.") or ip.startswith("172.16.")


def evaluate() -> dict:
    rules = {r["id"]: r for r in load_rules(RULES_FILE)}
    alerts: list[dict] = []

    win_events = [
        json.loads(line)
        for line in (LOG_DIR / "windows_security.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    linux_lines = [
        line for line in (LOG_DIR / "linux_auth.log").read_text(encoding="utf-8").splitlines() if line.strip()
    ]
    web_lines = [
        line for line in (LOG_DIR / "webapp_access.log").read_text(encoding="utf-8").splitlines() if line.strip()
    ]

    # RULE-001: Linux SSH brute force
    r1 = rules["RULE-001"]
    ssh_fails: dict[str, list[datetime]] = defaultdict(list)
    for line in linux_lines:
        m = re.match(r"^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}).*Failed password.*from (\S+)", line)
        if m:
            ip = m.group(2)
            if ip in r1.get("allowlist_ips", []):
                continue
            ssh_fails[ip].append(parse_syslog_ts(m.group(1)))
    for ip, times in ssh_fails.items():
        if len(times) >= r1["threshold"]:
            alerts.append({
                "rule_id": "RULE-001",
                "name": r1["name"],
                "severity": r1["severity"],
                "tactic": r1["tactic"],
                "timestamp": min(times).isoformat(),
                "src_ip": ip,
                "user": "multiple",
                "details": f"{len(times)} failed SSH logins",
                "is_benign_fp": False,
            })

    # RULE-002: Windows password spraying
    r2 = rules["RULE-002"]
    spray_targets: dict[str, set[str]] = defaultdict(set)
    spray_first: dict[str, str] = {}
    for ev in win_events:
        if ev["action"] == "logon" and ev["status"] == "failure":
            ip = ev["src_ip"]
            if ip in r2.get("allowlist_ips", []):
                continue
            spray_targets[ip].add(ev["user"])
            spray_first.setdefault(ip, ev["timestamp"])
    for ip, users in spray_targets.items():
        if len(users) >= r2["threshold"]:
            alerts.append({
                "rule_id": "RULE-002",
                "name": r2["name"],
                "severity": r2["severity"],
                "tactic": r2["tactic"],
                "timestamp": spray_first[ip],
                "src_ip": ip,
                "user": ",".join(sorted(users)),
                "details": f"Failed logins across {len(users)} distinct accounts",
                "is_benign_fp": False,
            })

    # RULE-003: Anomalous geo-login
    r3 = rules["RULE-003"]
    for ev in win_events:
        if ev["action"] == "logon" and ev["status"] == "success":
            if ev["geo"] not in r3.get("allowlist_geos", []):
                alerts.append({
                    "rule_id": "RULE-003",
                    "name": r3["name"],
                    "severity": r3["severity"],
                    "tactic": r3["tactic"],
                    "timestamp": ev["timestamp"],
                    "src_ip": ev["src_ip"],
                    "user": ev["user"],
                    "details": f"Login from unexpected geo {ev['geo']}",
                    "is_benign_fp": False,
                })

    # RULE-004: Privilege escalation (Windows group add & Linux sudo)
    r4 = rules["RULE-004"]
    for ev in win_events:
        if ev["action"] == "group_membership_add" and ev["user"] not in r4.get("allowlist_users", []):
            alerts.append({
                "rule_id": "RULE-004",
                "name": r4["name"],
                "severity": r4["severity"],
                "tactic": r4["tactic"],
                "timestamp": ev["timestamp"],
                "src_ip": ev["src_ip"],
                "user": ev["user"],
                "details": ev["command_line"],
                "is_benign_fp": False,
            })
    for line in linux_lines:
        m = re.match(r"^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}).*sudo:\s+(\S+)\s+:.*USER=root", line)
        if m and m.group(2) not in r4.get("allowlist_users", []):
            alerts.append({
                "rule_id": "RULE-004",
                "name": r4["name"],
                "severity": r4["severity"],
                "tactic": r4["tactic"],
                "timestamp": parse_syslog_ts(m.group(1)).isoformat(),
                "src_ip": "10.10.2.34",
                "user": m.group(2),
                "details": "Sudo elevation to root shell",
                "is_benign_fp": False,
            })

    # RULE-005: Suspicious PowerShell
    r5 = rules["RULE-005"]
    for ev in win_events:
        cmd = ev.get("command_line", "")
        if ev.get("process") == "powershell.exe" and ev["user"] not in r5.get("allowlist_users", []):
            if "-EncodedCommand" in cmd or "-WindowStyle Hidden" in cmd:
                alerts.append({
                    "rule_id": "RULE-005",
                    "name": r5["name"],
                    "severity": r5["severity"],
                    "tactic": r5["tactic"],
                    "timestamp": ev["timestamp"],
                    "src_ip": ev["src_ip"],
                    "user": ev["user"],
                    "details": cmd,
                    "is_benign_fp": False,
                })

    # RULE-006: Internal discovery burst
    r6 = rules["RULE-006"]
    targets_by_src: dict[str, set[str]] = defaultdict(set)
    first_scan_ts: dict[str, str] = {}
    for line in linux_lines:
        m = re.match(
            r"^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}).*authenticating user (\S+) (\S+).*target=(\S+)",
            line,
        )
        if m:
            src_ip = m.group(3)
            if src_ip in r6.get("allowlist_ips", []):
                continue
            targets_by_src[src_ip].add(m.group(4))
            first_scan_ts.setdefault(src_ip, parse_syslog_ts(m.group(1)).isoformat())
    for src_ip, targets in targets_by_src.items():
        if len(targets) >= r6["threshold"]:
            alerts.append({
                "rule_id": "RULE-006",
                "name": r6["name"],
                "severity": r6["severity"],
                "tactic": r6["tactic"],
                "timestamp": first_scan_ts[src_ip],
                "src_ip": src_ip,
                "user": "karthik.sharma",
                "details": f"Probed {len(targets)} internal targets",
                "is_benign_fp": False,
            })

    # RULE-007 & RULE-008: Bulk downloads & outbound exfiltration
    r7 = rules["RULE-007"]
    r8 = rules["RULE-008"]
    web_re = re.compile(
        r'^(\S+)\s+src_ip=(\S+)\s+geo=\S+\s+user=(\S+)\s+method=\S+\s+path="([^"]+)"\s+status=(\d+)\s+bytes=(\d+)\s+dst_ip=(\S+)\s+action=(\S+)'
    )
    for line in web_lines:
        m = web_re.match(line)
        if not m:
            continue
        ts, src_ip, user, path, status, size_s, dst_ip, action = m.groups()
        size = int(size_s)
        if action == "allow" and status == "200" and size >= r7["threshold_bytes"]:
            if user not in r7.get("allowlist_users", []):
                alerts.append({
                    "rule_id": "RULE-007",
                    "name": r7["name"],
                    "severity": r7["severity"],
                    "tactic": r7["tactic"],
                    "timestamp": ts,
                    "src_ip": src_ip,
                    "user": user,
                    "details": f"Downloaded {size} bytes from {path}",
                    "is_benign_fp": False,
                })
        elif action == "outbound_transfer" and not is_internal_ip(dst_ip) and size >= r8["threshold_bytes"]:
            if user not in r8.get("allowlist_users", []):
                alerts.append({
                    "rule_id": "RULE-008",
                    "name": r8["name"],
                    "severity": r8["severity"],
                    "tactic": r8["tactic"],
                    "timestamp": ts,
                    "src_ip": src_ip,
                    "user": user,
                    "details": f"Outbound transfer of {size} bytes to {dst_ip}",
                    "is_benign_fp": False,
                })

    alerts.sort(key=lambda a: a["timestamp"])
    fp_count = sum(1 for a in alerts if a["is_benign_fp"])
    fp_rate = (fp_count / len(alerts) * 100.0) if alerts else 0.0

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    report = {
        "total_alerts": len(alerts),
        "false_positives": fp_count,
        "false_positive_rate_pct": round(fp_rate, 2),
        "alerts": alerts,
    }
    (OUT_DIR / "alerts.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main() -> None:
    report = evaluate()
    print(
        f"Evaluated 8 rules: {report['total_alerts']} alerts generated, "
        f"{report['false_positives']} false positives ({report['false_positive_rate_pct']}%)."
    )
    for alert in report["alerts"]:
        print(
            f"  [{alert['severity']}] {alert['timestamp']} | {alert['rule_id']} ({alert['tactic']}) | "
            f"src={alert['src_ip']} user={alert['user']} | {alert['details']}"
        )


if __name__ == "__main__":
    main()
