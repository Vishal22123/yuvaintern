"""Generate synthetic baseline and multi-stage anomaly logs for the mini-SOC lab."""

from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

IST = timezone(timedelta(hours=5, minutes=30))
BASE_TIME = datetime(2026, 12, 4, 9, 0, 0, tzinfo=IST)
LOG_DIR = Path(__file__).resolve().parent.parent / "logs"

STAFF_USERS = ["ananya.rao", "vikram.nair", "priya.reddy", "karthik.sharma", "meera.iyer"]
OFFICE_IPS = ["10.10.2.15", "10.10.2.21", "10.10.2.34", "10.10.2.48", "10.10.2.55"]
SCANNER_IP = "10.10.1.50"
BACKUP_USER = "svc_backup"
ADMIN_IP = "10.10.1.10"

# RFC 5737 documentation IPs used exclusively for synthetic lab simulation
EXTERNAL_ANOMALY_IP_1 = "203.0.113.45"
EXTERNAL_ANOMALY_IP_2 = "198.51.100.77"


def _iso(ts: datetime) -> str:
    return ts.isoformat()


def _syslog_ts(ts: datetime) -> str:
    return ts.strftime("%b %d %H:%M:%S")


def generate_windows_logs(rng: random.Random) -> list[dict]:
    """Generate baseline Windows security telemetry plus synthetic anomalies."""
    events: list[dict] = []

    # Normal office logins and process executions
    for _ in range(180):
        ts = BASE_TIME + timedelta(seconds=rng.randint(0, 14400))
        user = rng.choice(STAFF_USERS)
        src_ip = rng.choice(OFFICE_IPS)
        events.append({
            "timestamp": _iso(ts),
            "host": "HYD-WS-014",
            "user": user,
            "src_ip": src_ip,
            "geo": "IN-TG",
            "action": "logon",
            "status": "success",
            "process": "explorer.exe",
            "command_line": "explorer.exe",
            "category": "authentication",
        })

    # Occasional benign typo failures
    for _ in range(4):
        ts = BASE_TIME + timedelta(seconds=rng.randint(600, 12000))
        events.append({
            "timestamp": _iso(ts),
            "host": "HYD-WS-014",
            "user": rng.choice(STAFF_USERS),
            "src_ip": rng.choice(OFFICE_IPS),
            "geo": "IN-TG",
            "action": "logon",
            "status": "failure",
            "process": "lsass.exe",
            "command_line": "",
            "category": "authentication",
        })

    # Authorized IT backup PowerShell (benign noise to tune out via allowlist)
    for hour_offset in (1, 2, 3):
        ts = BASE_TIME + timedelta(hours=hour_offset, minutes=5)
        events.append({
            "timestamp": _iso(ts),
            "host": "HYD-FILE-01",
            "user": BACKUP_USER,
            "src_ip": ADMIN_IP,
            "geo": "IN-TG",
            "action": "process_create",
            "status": "success",
            "process": "powershell.exe",
            "command_line": "powershell.exe -File C:\\Scripts\\daily_backup.ps1",
            "category": "process",
        })

    # Synthetic stage: Password spraying across multiple staff accounts
    spray_start = BASE_TIME + timedelta(minutes=72)
    for idx, user in enumerate(STAFF_USERS):
        for attempt in range(2):
            ts = spray_start + timedelta(seconds=idx * 8 + attempt * 3)
            events.append({
                "timestamp": _iso(ts),
                "host": "HYD-AUTH-01",
                "user": user,
                "src_ip": EXTERNAL_ANOMALY_IP_1,
                "geo": "NL",
                "action": "logon",
                "status": "failure",
                "process": "lsass.exe",
                "command_line": "",
                "category": "authentication",
            })

    # Synthetic stage: Anomalous geo-login success for compromised account
    geo_ts = BASE_TIME + timedelta(minutes=80, seconds=15)
    events.append({
        "timestamp": _iso(geo_ts),
        "host": "HYD-AUTH-01",
        "user": "karthik.sharma",
        "src_ip": EXTERNAL_ANOMALY_IP_2,
        "geo": "DE",
        "action": "logon",
        "status": "success",
        "process": "lsass.exe",
        "command_line": "",
        "category": "authentication",
    })

    # Synthetic stage: Privilege escalation via admin group modification
    priv_ts = BASE_TIME + timedelta(minutes=88, seconds=40)
    events.append({
        "timestamp": _iso(priv_ts),
        "host": "HYD-AUTH-01",
        "user": "karthik.sharma",
        "src_ip": "10.10.2.34",
        "geo": "IN-TG",
        "action": "group_membership_add",
        "status": "success",
        "process": "net.exe",
        "command_line": "net localgroup Administrators karthik.sharma /add",
        "category": "privilege",
    })

    # Synthetic stage: Suspicious non-interactive encoded PowerShell telemetry placeholder
    ps_ts = BASE_TIME + timedelta(minutes=91, seconds=10)
    events.append({
        "timestamp": _iso(ps_ts),
        "host": "HYD-WS-014",
        "user": "karthik.sharma",
        "src_ip": "10.10.2.34",
        "geo": "IN-TG",
        "action": "process_create",
        "status": "success",
        "process": "powershell.exe",
        "command_line": "powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand <conceptual_placeholder>",
        "category": "process",
    })

    events.sort(key=lambda e: e["timestamp"])
    return events


def generate_linux_auth_logs(rng: random.Random) -> list[str]:
    """Generate Linux SSH/sudo auth logs including scanner noise and synthetic brute force."""
    records: list[tuple[datetime, str]] = []

    # Normal SSH sessions
    for _ in range(90):
        ts = BASE_TIME + timedelta(seconds=rng.randint(0, 14400))
        user = rng.choice(["ops_admin", "deploy_ci", "ananya.rao"])
        src_ip = rng.choice([ADMIN_IP, "10.10.2.15"])
        line = (
            f"{_syslog_ts(ts)} hyd-app-01 sshd[{rng.randint(1000, 9999)}]: "
            f"Accepted publickey for {user} from {src_ip} port {rng.randint(30000, 60000)} ssh2"
        )
        records.append((ts, line))

    # Benign authorized vulnerability scanner noise (tune out via allowlist)
    scan_ts = BASE_TIME + timedelta(minutes=30)
    for i in range(12):
        ts = scan_ts + timedelta(seconds=i * 2)
        line = (
            f"{_syslog_ts(ts)} hyd-app-01 sshd[{2100 + i}]: "
            f"Failed password for invalid user scanner_probe from {SCANNER_IP} port {41000 + i} ssh2"
        )
        records.append((ts, line))

    # Synthetic stage: SSH brute force from external IP
    bf_ts = BASE_TIME + timedelta(minutes=65)
    for i in range(18):
        ts = bf_ts + timedelta(seconds=i * 3)
        target = "karthik.sharma" if i == 17 else rng.choice(["admin", "root", "karthik.sharma"])
        status = "Accepted password" if i == 17 else "Failed password"
        line = (
            f"{_syslog_ts(ts)} hyd-app-01 sshd[{3100 + i}]: "
            f"{status} for {target} from {EXTERNAL_ANOMALY_IP_1} port {52000 + i} ssh2"
        )
        records.append((ts, line))

    # Synthetic stage: Sudo privilege escalation
    sudo_ts = BASE_TIME + timedelta(minutes=86, seconds=22)
    records.append((
        sudo_ts,
        f"{_syslog_ts(sudo_ts)} hyd-app-01 sudo: karthik.sharma : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash",
    ))

    # Synthetic stage: Internal lateral/discovery burst from workstation
    lat_ts = BASE_TIME + timedelta(minutes=94)
    for idx, target_ip in enumerate(["10.10.3.10", "10.10.3.11", "10.10.3.12", "10.10.3.13", "10.10.3.14", "10.10.3.15"]):
        ts = lat_ts + timedelta(seconds=idx * 2)
        records.append((
            ts,
            f"{_syslog_ts(ts)} hyd-app-01 sshd[{4200 + idx}]: "
            f"Connection closed by authenticating user karthik.sharma 10.10.2.34 port {45000 + idx} target={target_ip}",
        ))

    records.sort(key=lambda item: item[0])
    return [line for _, line in records]


def generate_webapp_logs(rng: random.Random) -> list[str]:
    """Generate web portal and firewall telemetry including unusual downloads and exfiltration."""
    records: list[tuple[datetime, str]] = []
    normal_paths = [
        "/portal/dashboard",
        "/api/v1/portfolio/summary",
        "/api/v1/clients/list",
        "/static/app.js",
    ]

    for _ in range(240):
        ts = BASE_TIME + timedelta(seconds=rng.randint(0, 14400))
        user = rng.choice(STAFF_USERS)
        src_ip = rng.choice(OFFICE_IPS)
        path = rng.choice(normal_paths)
        size = rng.randint(1200, 48000)
        line = (
            f"{_iso(ts)} src_ip={src_ip} geo=IN-TG user={user} "
            f'method=GET path="{path}" status=200 bytes={size} dst_ip=10.10.3.20 action=allow'
        )
        records.append((ts, line))

    # Authorized large daily report by svc_backup (benign noise for allowlist tuning)
    rep_ts = BASE_TIME + timedelta(minutes=45)
    records.append((
        rep_ts,
        f"{_iso(rep_ts)} src_ip={ADMIN_IP} geo=IN-TG user={BACKUP_USER} "
        'method=GET path="/api/v1/reports/daily_eod.csv" status=200 bytes=12582912 dst_ip=10.10.3.20 action=allow',
    ))

    # Synthetic stage: Unusual bulk customer account & transaction export
    dl_ts = BASE_TIME + timedelta(minutes=102, seconds=5)
    records.append((
        dl_ts,
        f"{_iso(dl_ts)} src_ip=10.10.2.34 geo=IN-TG user=karthik.sharma "
        'method=GET path="/api/v1/accounts/export_all.csv" status=200 bytes=26214400 dst_ip=10.10.3.20 action=allow',
    ))

    # Synthetic stage: Outbound exfiltration to unfamiliar external IP
    exfil_ts = BASE_TIME + timedelta(minutes=106, seconds=30)
    records.append((
        exfil_ts,
        f"{_iso(exfil_ts)} src_ip=10.10.2.34 geo=IN-TG user=karthik.sharma "
        f'method=POST path="/upload/archive" status=200 bytes=28311552 dst_ip={EXTERNAL_ANOMALY_IP_2} action=outbound_transfer',
    ))

    records.sort(key=lambda item: item[0])
    return [line for _, line in records]


def main() -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    rng = random.Random(42)

    win_events = generate_windows_logs(rng)
    linux_lines = generate_linux_auth_logs(rng)
    web_lines = generate_webapp_logs(rng)

    (LOG_DIR / "windows_security.jsonl").write_text(
        "\n".join(json.dumps(ev) for ev in win_events) + "\n",
        encoding="utf-8",
    )
    (LOG_DIR / "linux_auth.log").write_text(
        "\n".join(linux_lines) + "\n",
        encoding="utf-8",
    )
    (LOG_DIR / "webapp_access.log").write_text(
        "\n".join(web_lines) + "\n",
        encoding="utf-8",
    )

    print(
        f"Generated logs in {LOG_DIR}: "
        f"{len(win_events)} Windows events, {len(linux_lines)} Linux auth lines, {len(web_lines)} web/firewall lines."
    )


if __name__ == "__main__":
    main()
