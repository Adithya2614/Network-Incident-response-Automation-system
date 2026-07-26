# Network Incident Response Automation System

A Python/Flask based incident response automation project for detecting selected network attacks, correlating alerts into incidents, and running YAML response playbooks in dry-run or active mode.

The project includes a REST API, browser dashboard, packet/syslog ingestion, incident correlation, email/report generation, and response actions such as blocking, rate limiting, packet capture, notification, and report creation.

## Working Attack Playbooks

The currently working attack response flows are:

- ARP spoofing
- Brute force
- DDoS
- DNS spoofing
- Port scanning
- UDP flood

Other experimental playbooks may exist in the repository, but they are not part of the currently documented working set.

## Features

- Flask API for alert submission, incident lookup, playbook listing, stats, reports, and network state.
- Dashboard available at `/dashboard`.
- YAML based playbooks for repeatable response automation.
- In-memory alert deduplication and incident correlation.
- Scapy based packet detection.
- UDP syslog listener for external alert ingestion.
- Dry-run mode for safe testing before running real response commands.
- HTML/PDF incident report generation.
- Email notification templates for supported attack types.

## Project Structure

```text
app/                  Flask app, API routes, dashboard, actions, models, reports
config/               Environment-driven project settings
ingestion/            Packet sniffer, syslog listener, and threat detector
playbooks/            YAML response playbooks
reports/              Generated incident reports, ignored except .gitkeep
scripts/              Demo/helper scripts
tests/                Pytest test suite
run.py                Flask API entry point
requirements.txt      Python dependencies
.env.example          Example local configuration
```

## Setup

Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install dependencies:

```bash
python3 -m pip install -r requirements.txt
```

Create local configuration:

```bash
cp .env.example .env
```

Update `.env` for your lab network, especially:

- `API_KEY`
- `DRY_RUN`
- `SNIFF_INTERFACE`
- `MONITOR_IP`
- `GATEWAY_IP`
- `GATEWAY_MAC`
- `LOCAL_NETWORK_PREFIX`
- `ALERT_EMAIL`
- SMTP settings, if email notifications should be sent

## Running

Start the Flask API:

```bash
python3 run.py
```

The API listens on:

```text
http://127.0.0.1:5000
```

Open the dashboard:

```text
http://127.0.0.1:5000/dashboard
```

Start packet and syslog detection:

```bash
sudo python3 ingestion/start_detection.py
```

Scapy packet capture usually requires elevated privileges. Keep `DRY_RUN=true` while testing so response actions are logged instead of applied to the host.

## API Examples

All protected API routes require the `X-API-Key` header from your `.env` file.

Health check:

```bash
curl -H "X-API-Key: dev-key-replace-me" \
  http://127.0.0.1:5000/api/v1/health
```

Submit a test alert:

```bash
curl -X POST http://127.0.0.1:5000/api/v1/alerts \
  -H "Content-Type: application/json" \
  -H "X-API-Key: dev-key-replace-me" \
  -d '{
    "alert_type": "port_scan",
    "severity": "high",
    "source_ip": "192.168.1.50",
    "destination_ip": "192.168.1.10",
    "description": "Port scan detected"
  }'
```

List incidents:

```bash
curl -H "X-API-Key: dev-key-replace-me" \
  http://127.0.0.1:5000/api/v1/incidents
```

List loaded playbooks:

```bash
curl -H "X-API-Key: dev-key-replace-me" \
  http://127.0.0.1:5000/api/v1/playbooks
```

## Testing

Run the test suite:

```bash
pytest tests/ -v
```

## GitHub Notes

The repository is configured to ignore local secrets, virtual environments, Python caches, logs, process files, generated reports, packet captures, and local database files.

Before pushing, avoid committing `.env`, generated reports, packet captures, runtime logs, or local virtual environment folders.

## Safety

This project is intended for defensive security labs and authorized environments only. Run active response actions only on networks and systems where you have explicit permission.
