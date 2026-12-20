# SOC Home Lab - SSH Threat Detection

## Overview
A cybersecurity home lab designed to monitor SSH
authentication activity, detect suspicious login
attempts, and visualize security alerts.

## Features
- Automated SSH log monitoring
- Failed login detection
- Source IP identification
- Severity classification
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
- MEDIUM: 3-4 failed attempts
- HIGH: 5 or more failed attempts
- Detection window: 5 minutes

## Architecture
SSH Logs -> Python Detection Engine ->
JSON Security Alerts -> SOC Dashboard

## Testing
Detection was tested using controlled failed SSH
login attempts within a local virtual environment.

## Limitations
This project is a learning environment, not a
production SIEM or intrusion prevention system.

## Author
Faisal Alhuqeili
