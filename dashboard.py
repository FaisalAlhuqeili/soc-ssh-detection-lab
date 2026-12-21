from flask import Flask, render_template_string
import os
from pathlib import Path
import json

app = Flask(__name__)


def alerts_path():
    """Return the alert file shared with the monitor.

    Set SOC_ALERTS_PATH when the monitor and dashboard run from different
    directories (for example, when the monitor is managed by systemd).
    """
    configured = os.environ.get("SOC_ALERTS_PATH")
    if configured:
        return Path(configured)
    return Path(__file__).resolve().parent / "data" / "security_alerts.jsonl"


def load_alerts(path):
    alerts = []
    if not path.exists():
        return alerts

    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            alert = json.loads(line)
            if not isinstance(alert, dict):
                continue
            if not {"timestamp", "event", "source_ip", "failed_attempts", "severity"} <= alert.keys():
                continue
            if not all(isinstance(alert[k], str) for k in ("timestamp", "event", "source_ip", "severity")):
                continue
            if type(alert["failed_attempts"]) is not int:
                continue
            alerts.append(alert)
        except (ValueError, TypeError):
            continue
    return alerts

@app.route("/")
def dashboard():
    alerts = load_alerts(alerts_path())

    high = sum(a["severity"] == "HIGH" for a in alerts)
    medium = sum(a["severity"] == "MEDIUM" for a in alerts)
    sources = len(set(a["source_ip"] for a in alerts))

    return render_template_string("""
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">

<title>SOC Security Dashboard</title>
<style>
* {box-sizing:border-box}
body {background:#080f1c;color:#e2e8f0;font-family:Arial;margin:0}
header {padding:25px 40px;border-bottom:1px solid #263449}
main {padding:30px 40px}
h1 {font-size:25px;margin:0}
.subtitle {color:#94a3b8;font-size:13px}
.cards {display:grid;grid-template-columns:repeat(4,1fr);gap:20px;margin:25px 0}
.card {background:#111c2e;border:1px solid #263449;border-radius:12px;padding:24px}
.number {font-size:38px;font-weight:bold;margin-top:15px}
.blue {color:#38bdf8}
.red {color:#f87171}
.orange {color:#fbbf24}
.green {color:#34d399}
.panel {background:#111c2e;border:1px solid #263449;border-radius:12px;padding:25px;overflow:auto}
table {width:100%;border-collapse:collapse}
td,th {padding:16px;text-align:left;border-bottom:1px solid #263449;font-size:13px}
th {color:#94a3b8}
.HIGH {color:#f87171;font-weight:bold}
.MEDIUM {color:#fbbf24;font-weight:bold}
footer {color:#64748b;margin-top:25px;font-size:12px}
</style>
</head>
<body>
<header>
<h1>SOC | Security Operations Center</h1>
<p class="subtitle">FAISAL ALHUQEILI — Cybersecurity Lab</p>
</header>
<main>
<p class="green">● Dashboard Online</p>
<h2>Security Overview</h2>
<div class="cards">
<div class="card">Total Alerts<div class="number blue">{{ total }}</div></div>
<div class="card">High Severity<div class="number red">{{ high }}</div></div>
<div class="card">Medium Severity<div class="number orange">{{ medium }}</div></div>
<div class="card">Unique Sources<div class="number green">{{ sources }}</div></div>
</div>
<div class="panel">
<h2>Security Events</h2>
<div style="display:flex;gap:12px;flex-wrap:wrap;margin:16px 0">
<input id="search" placeholder="Search security events"
style="padding:10px;border-radius:6px">
<select id="severity" style="padding:10px;border-radius:6px">
<option value="">All severities</option>
<option value="HIGH">High</option>
<option value="MEDIUM">Medium</option>
</select>
<button onclick="exportCSV()" style="padding:10px;cursor:pointer">
Export CSV
</button>
</div>

<table>
<tr><th>Timestamp (UTC)</th><th>Event</th><th>Source IP</th><th>Attempts</th><th>Severity</th></tr>
{% for a in alerts %}
<tr>
<td>{{ a.timestamp[:19] }}</td>
<td>{{ a.event }}</td>
<td>{{ a.source_ip }}</td>
<td>{{ a.failed_attempts }}</td>
<td class="{{ a.severity }}">{{ a.severity }}</td>
</tr>
{% endfor %}
</table>
</div>
<footer>SSH Threat Detection | Manual refresh | SOC Home Lab</footer>
</main>

<script>
function filterEvents() {
    const q = document.getElementById('search').value.toLowerCase();
    const severity = document.getElementById('severity').value;
    document.querySelectorAll('table tr').forEach((row, i) => {
        if (i === 0) return;
        const cells = row.querySelectorAll('td');
        if (!cells.length) return;
        row.hidden = !(row.textContent.toLowerCase().includes(q)
            && (!severity || cells[cells.length-1].textContent.trim() === severity));
    });
}

function exportCSV() {
    const rows = Array.from(document.querySelectorAll('table tr'))
        .filter(row => !row.hidden);
    const csv = rows.map(row =>
        Array.from(row.querySelectorAll('th,td')).map(cell => {
            let value = cell.textContent.trim();
            if (/^[=+@-]/.test(value)) value = "'" + value;
            return '"' + value.replace(/"/g, '""') + '"';
        }).join(',')
    ).join(String.fromCharCode(10));
    const url = URL.createObjectURL(new Blob([csv], {type:'text/csv'}));
    const a = document.createElement('a');
    a.href = url;
    a.download = 'soc-alerts.csv';
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
}

document.getElementById('search').addEventListener('input', filterEvents);
document.getElementById('severity').addEventListener('change', filterEvents);
</script>
</body>
</html>
""", alerts=alerts[::-1], total=len(alerts),
     high=high, medium=medium, sources=sources)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
