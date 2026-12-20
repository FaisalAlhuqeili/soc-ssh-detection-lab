# SOC Home Lab - SSH Threat Detection

## Overview

A cybersecurity home lab designed to monitor SSH authentication activity, detect suspicious login attempts, and visualize security alerts using Python and Linux.

## SOC Dashboard

![SOC Dashboard](screenshots/SOC-Dashboard.png)

## Features

- Automated SSH log monitoring
- Failed login detection
- Source IP identification
- Threat severity classification
- JSON-based security logging
- Web-based SOC dashboard
- Automated monitoring every 30 seconds
- Dashboard refresh every 10 seconds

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

![SSH Detection Test](screenshots/ssh-detection-test.png)

Detection was tested using controlled failed SSH login attempts within a local virtual environment.

## Project Structure

- ssh_monitor.py - Threat detection engine
- dashboard.py - Security monitoring dashboard
- soc-monitor.service - Background monitoring service
- requirements.txt - Python dependencies
- screenshots/ - Project demonstrations

## Setup

Tested on Ubuntu Server 24.04 LTS with Python 3 and OpenSSH.

Install Python dependencies:

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

The monitoring service uses `/opt/soc-lab` and requires a dedicated service account with access to the SSH journal.

Start the dashboard after configuring the monitoring service:

```bash
.venv/bin/python dashboard.py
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
invalid addresses, and multiple source addresses.
