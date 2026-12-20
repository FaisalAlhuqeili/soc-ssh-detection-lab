import json
import logging
import os
import re
import subprocess
from collections import Counter
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path

DATA_DIR = Path(os.environ.get("SOC_DATA_DIR", Path(__file__).resolve().parent / "data"))
STATE = DATA_DIR / "alert_state.json"
ALERTS = Path(os.environ.get("SOC_ALERTS_PATH", DATA_DIR / "security_alerts.jsonl"))

def detect(logs):
    attempts = Counter()
    for source in re.findall(r"Failed password .*? from (\S+)", logs):
        try:
            attempts[str(ip_address(source))] += 1
        except ValueError:
            continue

    return [
        {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": "Suspicious SSH activity",
            "source_ip": ip,
            "failed_attempts": count,
            "severity": "HIGH" if count >= 5 else "MEDIUM"
        }
        for ip, count in attempts.items() if count >= 3
    ]

def main():
    try:
        STATE.parent.mkdir(parents=True, exist_ok=True)
        ALERTS.parent.mkdir(parents=True, exist_ok=True)
        logs = subprocess.check_output(
            ["journalctl", "-u", "ssh", "--since",
             "5 minutes ago", "--no-pager"],
            text=True, timeout=30
        )
        previous = json.loads(STATE.read_text()) if STATE.exists() else {}
        current = {}

        for alert in detect(logs):
            ip = alert["source_ip"]
            count = alert["failed_attempts"]
            current[ip] = count

            if count > previous.get(ip, 0):
                with ALERTS.open("a") as file:
                    file.write(json.dumps(alert) + "\n")
                print(json.dumps(alert))

        temporary = STATE.with_suffix(".tmp")
        temporary.write_text(json.dumps(current))
        temporary.replace(STATE)

        if not current:
            print("[OK] No suspicious activity detected")

    except (OSError, ValueError, subprocess.SubprocessError) as error:
        logging.error("Monitoring failed: %s", error)
        return 1

    return 0

if __name__ == "__main__":
    raise SystemExit(main())
