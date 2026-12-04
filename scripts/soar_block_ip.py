"""Simulated SOAR automated response script for Critical and High severity alerts."""

from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
ALERTS_FILE = ROOT_DIR / "output" / "alerts.json"
ACTIONS_LOG = ROOT_DIR / "output" / "soar_actions.log"
IST = timezone(timedelta(hours=5, minutes=30))


RFC1918_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
)


def is_external_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return not any(addr in net for net in RFC1918_NETS)
    except ValueError:
        return False


def main() -> None:
    if not ALERTS_FILE.exists():
        raise SystemExit("Run scripts/evaluate_rules.py before running SOAR actions.")

    data = json.loads(ALERTS_FILE.read_text(encoding="utf-8"))
    blocked_ips: set[str] = set()
    disabled_users: set[str] = set()
    actions: list[str] = []
    now = datetime.now(IST).isoformat()

    for alert in data.get("alerts", []):
        if alert.get("severity") not in {"Critical", "High"}:
            continue

        src_ip = alert.get("src_ip", "")
        user = alert.get("user", "")

        if is_external_ip(src_ip) and src_ip not in blocked_ips:
            blocked_ips.add(src_ip)
            actions.append(
                f"{now} | ACTION=BLOCK_IP (SIMULATED) | target={src_ip} | trigger={alert['rule_id']} ({alert['severity']})"
            )

        if user and user != "multiple" and "," not in user and user not in disabled_users:
            if alert["rule_id"] in {"RULE-003", "RULE-004", "RULE-008"}:
                disabled_users.add(user)
                actions.append(
                    f"{now} | ACTION=DISABLE_ACCOUNT (SIMULATED) | target={user} | trigger={alert['rule_id']} ({alert['severity']})"
                )

    ACTIONS_LOG.parent.mkdir(parents=True, exist_ok=True)
    ACTIONS_LOG.write_text("\n".join(actions) + ("\n" if actions else ""), encoding="utf-8")
    print(f"SOAR simulation complete: {len(actions)} containment actions logged to {ACTIONS_LOG}.")
    for line in actions:
        print(f"  {line}")


if __name__ == "__main__":
    main()
