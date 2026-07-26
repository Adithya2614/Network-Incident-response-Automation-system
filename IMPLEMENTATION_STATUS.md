# Network Incident Response Automation System

## Current Status

The initial end-to-end implementation is complete. The Flask API accepts
alerts, normalizes and correlates them, executes YAML response playbooks in
safe dry-run mode, and exposes incident state. Scapy performs all packet
detection; no third-party IDS/IPS is used.

Verification completed on June 10, 2026:

- `24` pytest tests pass in enforced dry-run mode.
- Python compilation passes for application, ingestion, configuration, and tests.
- Flask smoke test passes for health and alert submission.
- All five YAML playbooks parse successfully.
- Ingestion contains no Suricata or Snort references.
- Startup selects the bundled dependency directory and verifies API health.

## Implemented Features

- Environment configuration with boolean conversion and absolute project paths.
- Alert/incident models with UTC timestamps, scores, actions, and serialization.
- Defensive JSON, syslog, and compatibility normalization.
- In-memory deduplication, correlation, and five-alert severity escalation.
- YAML playbook loading, parameter interpolation, failure policy, and dispatch.
- Dry-run iptables, tcpdump, and SMTP actions with graceful error handling.
- Offline HTML incident reports with optional WeasyPrint PDF conversion.
- API-key protected alert, incident, notes, and playbook endpoints.
- Custom Scapy SYN-flood, port-scan, and data-exfiltration detection.
- UDP syslog ingestion and parallel detection startup with clean shutdown.

## File Map

### Project Root

| File | Purpose |
|---|---|
| `run.py` | Creates and starts the Flask application on port 5000. |
| `requirements.txt` | Pins runtime and test dependencies. |
| `.env.example` | Documents supported environment variables and safe defaults. |
| `.gitignore` | Excludes local dependencies, secrets, caches, logs, and generated reports. |
| `IMPLEMENTATION_STATUS.md` | Records implementation status, verification, and file ownership. |

### Configuration and Models

| File | Purpose |
|---|---|
| `config/__init__.py` | Marks configuration as a Python package. |
| `config/settings.py` | Loads environment values, project paths, and detection thresholds. |
| `app/models/__init__.py` | Exports the Alert and Incident model classes. |
| `app/models/alert.py` | Defines normalized alerts, severity scores, and dictionary output. |
| `app/models/incident.py` | Defines incident state, action history, notes, and serialization. |

### Core Processing

| File | Purpose |
|---|---|
| `app/core/__init__.py` | Marks core processing as a package. |
| `app/core/normalizer.py` | Validates and normalizes JSON/syslog alerts without raising to callers. |
| `app/core/correlator.py` | Deduplicates alerts, escalates repeated activity, and groups incidents. |
| `app/core/playbook_engine.py` | Loads YAML playbooks and dispatches response actions in sequence. |

### Actions and Reporting

| File | Purpose |
|---|---|
| `app/actions/__init__.py` | Marks response actions as a package. |
| `app/actions/network.py` | Builds safe iptables block, rate-limit, and unblock commands. |
| `app/actions/capture.py` | Starts bounded tcpdump captures or reports dry-run commands. |
| `app/actions/notify.py` | Renders and sends SMTP HTML notifications with plain-text fallback. |
| `app/reporting/__init__.py` | Marks reporting as a package. |
| `app/reporting/generator.py` | Renders incident HTML and attempts optional PDF conversion. |
| `app/reporting/templates/report.html` | Offline professional incident report layout and styling. |
| `app/reporting/templates/generic_alert.html` | General incident notification email. |
| `app/reporting/templates/brute_force_email.html` | Brute-force-specific notification email. |
| `app/reporting/templates/malware_alert.html` | Critical malware notification email. |

### Flask API

| File | Purpose |
|---|---|
| `app/__init__.py` | Application factory, blueprint registration, and console/file logging. |
| `app/api/__init__.py` | Marks API routes as a package. |
| `app/api/alerts.py` | Implements health, alert, incident, notes, and playbook endpoints. |

### Ingestion and Detection

| File | Purpose |
|---|---|
| `ingestion/__init__.py` | Marks ingestion as a package. |
| `ingestion/packet_sniffer.py` | Captures IP packets with Scapy and forwards them to the detector. |
| `ingestion/threat_detector.py` | Detects SYN floods, port scans, and outbound data exfiltration. |
| `ingestion/syslog_listener.py` | Receives UDP syslog, normalizes matches, and posts alerts to the API. |
| `ingestion/start_detection.py` | Runs packet and syslog ingestion in daemon threads and handles Ctrl+C. |

### Playbooks

| File | Purpose |
|---|---|
| `playbooks/brute_force.yaml` | Blocks, captures, notifies, and reports brute-force incidents. |
| `playbooks/port_scan.yaml` | Rate-limits, captures, and notifies on port scans. |
| `playbooks/malware_detected.yaml` | Isolates malware sources, captures, notifies, and reports. |
| `playbooks/ddos.yaml` | Rate-limits, blocks, and notifies on DDoS activity. |
| `playbooks/data_exfiltration.yaml` | Blocks outbound traffic, captures, notifies, and reports exfiltration. |

### Tests

| File | Purpose |
|---|---|
| `tests/test_normalizer.py` | Covers validation, severity fallback, syslog matching, and type cleanup. |
| `tests/test_correlator.py` | Covers deduplication, grouping, escalation, and incident separation. |
| `tests/test_playbook_engine.py` | Covers loading, execution, unknown types, stop policy, and containment. |
| `tests/test_threat_detector.py` | Covers packet thresholds, TCP flags, local-IP exclusion, and API posts. |

## Running the Project

Install dependencies:

```bash
python3 -m pip install -r requirements.txt
```

Start the API:

```bash
python3 run.py
```

Start packet and syslog detection with the privileges required by Scapy:

```bash
sudo python3 ingestion/start_detection.py
```

Run tests:

```bash
pytest tests/ -v
```
