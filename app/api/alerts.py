from functools import wraps
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
import json
import logging
import subprocess
import threading

import yaml
from flask import Blueprint, jsonify, request, send_file

from app.actions.network import NetworkActions
from app.core.correlator import CorrelationEngine
from app.core.normalizer import AlertNormalizer
from app.core.playbook_engine import PlaybookEngine
from ingestion.threat_detector import DEVICE_REGISTRY_SNAPSHOT_PATH, get_shared_detector
from config.settings import Config


logger = logging.getLogger(__name__)
alerts_bp = Blueprint("alerts", __name__, url_prefix="/api/v1")
normalizer = AlertNormalizer()
correlator = CorrelationEngine()
playbook_engine = PlaybookEngine()
network_actions = NetworkActions()
HEARTBEAT_PATH = Path("/tmp/detection_heartbeat.txt")


def require_api_key(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if request.headers.get("X-API-Key") != Config.API_KEY:
            return jsonify({"error": "Unauthorized"}), 401
        return view(*args, **kwargs)

    return wrapped


@alerts_bp.post("/alerts")
@require_api_key
def create_alert():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON body"}), 400
    if data.get("source_format") == "suricata":
        alert = normalizer.normalize_suricata(data)
    else:
        alert = normalizer.normalize_json(data)
    if alert is None:
        return jsonify({"error": "Alert normalization failed"}), 422

    incident = correlator.process(alert)
    if incident is None:
        return jsonify({"status": "deduplicated", "alert_id": alert.id}), 200

    is_new = len(incident.alerts) == 1
    if is_new:
        threading.Thread(
            target=_execute_playbook_async,
            args=(incident,),
            name=f"playbook-{incident.id}",
            daemon=True,
        ).start()
    return (
        jsonify(
            {
                "status": "processed",
                "alert_id": alert.id,
                "incident_id": incident.id,
                "incident_status": incident.status,
                "playbook_executed": is_new,
            }
        ),
        201,
    )


@alerts_bp.get("/incidents")
@require_api_key
def list_incidents():
    incidents = [incident.to_dict() for incident in correlator.get_all_incidents()]
    return jsonify({"count": len(incidents), "incidents": incidents}), 200


@alerts_bp.get("/incidents/<incident_id>")
@require_api_key
def get_incident(incident_id: str):
    incident = correlator.get_incident(incident_id)
    if incident is None:
        return jsonify({"error": "Incident not found"}), 404
    return jsonify(incident.to_dict()), 200


@alerts_bp.patch("/incidents/<incident_id>/notes")
@require_api_key
def update_notes(incident_id: str):
    incident = correlator.get_incident(incident_id)
    if incident is None:
        return jsonify({"error": "Incident not found"}), 404
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get("notes"), str):
        return jsonify({"error": "Body must contain a notes string"}), 400
    incident.analyst_notes = data["notes"]
    return jsonify({"status": "updated", "incident": incident.to_dict()}), 200


@alerts_bp.get("/playbooks")
@require_api_key
def list_playbooks():
    playbooks = [
        {
            "name": item.get("name"),
            "alert_type": item.get("alert_type"),
            "enabled": item.get("enabled", True),
        }
        for item in playbook_engine.playbooks.values()
    ]
    return jsonify({"count": len(playbooks), "playbooks": playbooks}), 200


@alerts_bp.patch("/playbooks/<alert_type>/toggle")
@require_api_key
def toggle_playbook(alert_type: str):
    playbook = playbook_engine.playbooks.get(alert_type)
    if playbook is None:
        return jsonify({"error": "Playbook not found"}), 404

    playbook["enabled"] = not playbook.get("enabled", True)
    if not _persist_playbook(alert_type, playbook):
        return jsonify({"error": "Unable to persist playbook"}), 500
    return (
        jsonify(
            {
                "status": "updated",
                "playbook": {
                    "name": playbook.get("name"),
                    "alert_type": playbook.get("alert_type"),
                    "enabled": playbook.get("enabled", True),
                },
            }
        ),
        200,
    )


@alerts_bp.get("/stats/summary")
@require_api_key
def stats_summary():
    incidents = correlator.get_all_incidents()
    today = datetime.now(timezone.utc).date()
    by_severity = Counter({key: 0 for key in ("critical", "high", "medium", "low")})
    by_alert_type = Counter()
    attacker_ips = Counter()

    for incident in incidents:
        by_severity[incident.severity] += 1
        by_alert_type[incident.alert_type] += 1
        if incident.source_ip:
            attacker_ips[incident.source_ip] += 1

    return (
        jsonify(
            {
                "total_incidents": len(incidents),
                "incidents_today": sum(
                    1 for item in incidents if _as_utc(item.created_at).date() == today
                ),
                "active_incidents": sum(
                    1 for item in incidents if item.status in {"open", "investigating"}
                ),
                "contained_incidents": sum(
                    1 for item in incidents if item.status == "contained"
                ),
                "by_severity": dict(by_severity),
                "by_alert_type": dict(by_alert_type),
                "top_attacker_ips": [
                    {"ip": ip, "count": count}
                    for ip, count in attacker_ips.most_common(5)
                ],
                "dry_run_mode": Config.DRY_RUN,
            }
        ),
        200,
    )


@alerts_bp.get("/stats/timeline")
@require_api_key
def stats_timeline():
    minutes = request.args.get("minutes", 60, type=int)
    minutes = max(1, min(minutes or 60, 240))
    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    start = now - timedelta(minutes=minutes - 1)
    counts = Counter()
    for incident in correlator.get_all_incidents():
        created = _as_utc(incident.created_at).replace(second=0, microsecond=0)
        if start <= created <= now:
            counts[created] += 1
    buckets = []
    for offset in range(minutes):
        bucket_time = start + timedelta(minutes=offset)
        buckets.append({"time": bucket_time.strftime("%H:%M"), "count": counts[bucket_time]})
    return jsonify({"buckets": buckets}), 200


@alerts_bp.get("/reports/<incident_id>/download")
@require_api_key
def download_report(incident_id: str):
    incident = correlator.get_incident(incident_id)
    if incident is None:
        return jsonify({"error": "Incident not found"}), 404
    if not incident.report_path:
        return jsonify({"error": "Report not found"}), 404
    report_path = Path(incident.report_path)
    if not report_path.exists() or not report_path.is_file():
        return jsonify({"error": "Report not found"}), 404
    return send_file(report_path, as_attachment=True)


@alerts_bp.get("/network/blocked-ips")
@require_api_key
def blocked_ips():
    return jsonify({"blocked_ips": _get_blocked_ips()}), 200


@alerts_bp.get("/network/topology")
@require_api_key
def network_topology():
    detector = get_shared_detector()
    if detector is None:
        snapshot = _read_device_registry_snapshot()
        if snapshot is not None:
            return jsonify(snapshot), 200
        if _detection_heartbeat()["status"] == "up":
            return jsonify({
                "devices": [],
                "spoof_claims": [],
                "gateway_ip": Config.GATEWAY_IP,
                "gateway_mac": Config.GATEWAY_MAC,
            }), 200
        return jsonify({
            "devices": [],
            "spoof_claims": [],
            "gateway_ip": Config.GATEWAY_IP,
            "gateway_mac": Config.GATEWAY_MAC,
            "error": "Detection engine not running",
        }), 200
    return jsonify(detector.device_registry.get_topology()), 200


@alerts_bp.get("/network/devices")
@require_api_key
def network_devices():
    detector = get_shared_detector()
    if detector is None:
        snapshot = _read_device_registry_snapshot()
        if snapshot is not None:
            return jsonify({"devices": snapshot.get("devices", [])}), 200
        if _detection_heartbeat()["status"] == "up":
            return jsonify({"devices": []}), 200
        return jsonify({
            "devices": [],
            "error": "Detection engine not running",
        }), 200
    devices = detector.device_registry.get_topology().get("devices", [])
    return jsonify({"devices": devices}), 200


@alerts_bp.get("/network/arp-table")
@require_api_key
def arp_table():
    suspicious_ips = _recent_arp_spoofing_sources()
    entries, error = _load_arp_entries(suspicious_ips)
    if error:
        return jsonify({"entries": [], "error": error}), 200
    return jsonify({"entries": entries}), 200


def _load_arp_entries(suspicious_ips):
    arp_result = _run_command(["arp", "-n"])
    if arp_result[0] is not None:
        return _parse_arp_output(arp_result[0], suspicious_ips), None

    ip_result = _run_command(["ip", "neigh", "show"])
    if ip_result[0] is not None:
        return _parse_ip_neigh_output(ip_result[0], suspicious_ips), None

    return [], ip_result[1] or arp_result[1] or "Unable to read ARP table"


def _run_command(command):
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except FileNotFoundError as exc:
        return None, str(exc)
    except Exception as exc:
        return None, str(exc)
    if completed.returncode != 0:
        return None, completed.stderr.strip() or f"{command[0]} command failed"
    return completed.stdout, None


def _parse_arp_output(output, suspicious_ips):
    entries = []
    for line in output.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 5:
            continue
        ip = parts[0].strip("()")
        mac = parts[2]
        interface = parts[-1]
        entries.append({
            "ip": ip,
            "mac": mac,
            "interface": interface,
            "suspicious": ip in suspicious_ips,
        })
    return entries


def _parse_ip_neigh_output(output, suspicious_ips):
    entries = []
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        ip = parts[0]
        interface = parts[parts.index("dev") + 1] if "dev" in parts else ""
        mac = parts[parts.index("lladdr") + 1] if "lladdr" in parts else "incomplete"
        entries.append({
            "ip": ip,
            "mac": mac,
            "interface": interface,
            "suspicious": ip in suspicious_ips,
        })
    return entries


@alerts_bp.post("/network/block")
@require_api_key
def manual_block():
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not data.get("ip"):
        return jsonify({"error": "Body must contain an ip"}), 400
    duration = data.get("duration_minutes", 60)
    result = network_actions.block_ip(
        str(data["ip"]),
        duration_minutes=int(duration),
        direction="inbound",
        comment="Manual dashboard block",
        local_only=True,
    )
    status = 500 if str(result).startswith("ERROR:") else 200
    return jsonify({"status": "blocked" if status == 200 else "error", "result": result}), status


@alerts_bp.post("/network/unblock")
@require_api_key
def manual_unblock():
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not data.get("ip"):
        return jsonify({"error": "Body must contain an ip"}), 400
    result = network_actions.unblock_ip(str(data["ip"]))
    status = 500 if str(result).startswith("ERROR:") else 200
    return jsonify({"status": "unblocked" if status == 200 else "error", "result": result}), status


@alerts_bp.get("/health")
def health():
    detection = _detection_heartbeat()
    return (
        jsonify(
            {
                "status": "ok",
                "dry_run": Config.DRY_RUN,
                "playbooks_loaded": len(playbook_engine.playbooks),
                "detection_engine": detection["status"],
                "detection_heartbeat": detection,
            }
        ),
        200,
    )


def _execute_playbook_async(incident):
    try:
        playbook_engine.execute(incident)
    except Exception:
        logger.exception("Playbook execution failed for incident %s", incident.id)
        incident.status = "investigating"
        incident.add_action("playbook_execution", "ERROR: playbook execution failed", False)


def _read_device_registry_snapshot():
    path = Path(DEVICE_REGISTRY_SNAPSHOT_PATH)
    try:
        if not path.exists():
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    data.setdefault("devices", [])
    data.setdefault("spoof_claims", [])
    data.setdefault("gateway_ip", Config.GATEWAY_IP)
    data.setdefault("gateway_mac", Config.GATEWAY_MAC)
    return data


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _get_blocked_ips():
    try:
        completed = subprocess.run(
            ["sudo", "-n", "iptables", "-L", "INPUT", "-n"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except Exception:
        return []
    if completed.returncode != 0:
        return []
    blocked = []
    for line in completed.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0] == "DROP":
            source = parts[3]
            if source not in {"0.0.0.0/0", "anywhere"}:
                blocked.append(source)
    return sorted(set(blocked))


def _recent_arp_spoofing_sources():
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=10)
    sources = set()
    for incident in correlator.get_all_incidents():
        if incident.alert_type != "arp_spoofing":
            continue
        if _as_utc(incident.created_at) >= cutoff and incident.source_ip:
            sources.add(incident.source_ip)
    return sources


def _persist_playbook(alert_type: str, playbook: dict) -> bool:
    playbook_dir = Path(Config.PLAYBOOK_DIR)
    for path in sorted(playbook_dir.glob("*.yaml")):
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if isinstance(data, dict) and data.get("alert_type") == alert_type:
            data["enabled"] = playbook.get("enabled", True)
            try:
                path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
                return True
            except OSError:
                return False
    return False


def _detection_heartbeat():
    try:
        raw = HEARTBEAT_PATH.read_text(encoding="utf-8").strip()
        timestamp = datetime.fromisoformat(raw)
        timestamp = _as_utc(timestamp)
    except Exception:
        return {"status": "down", "last_seen": None, "age_seconds": None}
    age = (datetime.now(timezone.utc) - timestamp).total_seconds()
    return {
        "status": "up" if age <= 15 else "stale",
        "last_seen": timestamp.isoformat(),
        "age_seconds": round(age, 1),
    }
