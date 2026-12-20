import subprocess
import re
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

logs = subprocess.check_output(
    ["journalctl", "-u", "ssh", "--since",
     "5 minutes ago", "--no-pager"],
    text=True
)

attempts = Counter(re.findall(
    r"Failed password .*? from (\S+)", logs
))

state = Path("alert_state.json")
previous = json.loads(state.read_text()) if state.exists() else {}
current = {}

for ip, count in attempts.items():
    if count >= 3:
        severity = "HIGH" if count >= 5 else "MEDIUM"
        alert = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": "Suspicious SSH activity",
            "source_ip": ip,
            "failed_attempts": count,
            "severity": severity
        }

        current[ip] = count
        print(json.dumps(alert, indent=2))

        if count > previous.get(ip, 0):
            with open("security_alerts.jsonl", "a") as f:
                f.write(json.dumps(alert) + "\n")

state.write_text(json.dumps(current))

if not current:
    print("[OK] No suspicious activity detected")
