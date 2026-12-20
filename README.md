# SOC Home Lab - SSH Threat Detection

## Overview

A cybersecurity home lab designed to monitor SSH authentication activity, detect suspicious login attempts, and visualize security alerts using Python and Linux.

## Features

- Automated SSH log monitoring
- Failed login detection
- Source IP identification
- Threat severity classification
- JSON-based security logging
- Web-based SOC dashboard
- Automated monitoring every 30 seconds
- Dashboard search, severity filtering, CSV export, and manual refresh

## Technologies

- Ubuntu Server 24.04 LTS
- Python 3
- Flask
- OpenSSH
- Systemd
- Linux Journalctl
- HTML and CSS

## Detection Rules

| Severity | Failed Attempts |
|----------|-----------------|
| MEDIUM | 3-4 |
| HIGH | 5 or more |

Detection window: 5 minutes.

## Architecture

SSH Logs → Python Detection Engine → JSON Security Alerts → SOC Dashboard

## Detection Testing

Detection was tested using controlled failed SSH login attempts within a local virtual environment. Screenshots are intentionally not included because earlier captures contained a local network address and account information.

## Project Structure

- ssh_monitor.py - Threat detection engine
- dashboard.py - Security monitoring dashboard
- soc-monitor.service - Background monitoring service
- requirements.txt - Python dependencies
- tests/test_monitor.py - Automated detection tests

## Setup

Tested on Ubuntu Server 24.04 LTS with Python 3 and OpenSSH.

Clone or copy the project to `/opt/soc-lab`, then install the dashboard dependency:

```bash
sudo mkdir -p /opt/soc-lab/data
sudo chown -R "$USER":"$USER" /opt/soc-lab
cd /opt/soc-lab
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

Run the monitor once from the project directory to verify journal access. It writes alerts to `data/security_alerts.jsonl` by default:

```bash
python3 ssh_monitor.py
```

To keep the monitor running with systemd, create the account, install the unit, and start it:

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin soc-monitor
sudo cp soc-monitor.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now soc-monitor
sudo systemctl status soc-monitor
```

The unit uses `/opt/soc-lab/data`. Ensure the `soc-monitor` account can write to that directory, for example:

```bash
sudo chown -R soc-monitor:systemd-journal /opt/soc-lab/data
```

Start the dashboard with the same alert file as the system service:

```bash
SOC_ALERTS_PATH=/opt/soc-lab/data/security_alerts.jsonl .venv/bin/python dashboard.py
```

Dashboard: `http://127.0.0.1:5000`

Check the monitoring service:

```bash
systemctl status soc-monitor
```

## Limitations

This project is a learning environment, not a production SIEM or intrusion prevention system.

## Author

Faisal Alhuqeili

## Dashboard Features

- Security event search by IP address and event details.
- Severity filtering for HIGH and MEDIUM alerts.
- CSV export of filtered security events.
- Manual refresh to preserve active filters.

## Automated Testing

Run the detection tests:

    python3 -m unittest discover -s tests -v

The tests cover severity thresholds, IPv4 and IPv6,
invalid addresses, multiple source addresses, and dashboard alert rendering.
