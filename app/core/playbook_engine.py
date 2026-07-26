import logging
import threading
from pathlib import Path
from typing import Any, Dict

import yaml

from app.actions.capture import CaptureActions
from app.actions.network import NetworkActions
from app.actions.notify import NotifyActions
from app.reporting.generator import ReportGenerator
from config.settings import Config


logger = logging.getLogger(__name__)
SEVERITY_SCORE = {"low": 1, "medium": 3, "high": 7, "critical": 10}


class PlaybookEngine:
    def __init__(self) -> None:
        self.playbooks: Dict[str, Dict[str, Any]] = {}
        self.network = NetworkActions()
        self.capture = CaptureActions()
        self.notify = NotifyActions()
        self.reporter = ReportGenerator()
        self._load_playbooks()

    def _load_playbooks(self) -> None:
        playbook_dir = Path(Config.PLAYBOOK_DIR)
        for path in sorted(playbook_dir.glob("*.yaml")):
            try:
                data = yaml.safe_load(path.read_text(encoding="utf-8"))
                if isinstance(data, dict) and data.get("alert_type"):
                    self.playbooks[data["alert_type"]] = data
            except Exception:
                logger.exception("Unable to load playbook %s", path)

    def execute(self, incident):
        playbook = self.playbooks.get(incident.alert_type)
        if not playbook:
            incident.add_action("playbook_lookup", "No matching playbook", False)
            incident.status = "investigating"
            return incident
        incident.playbook_name = playbook.get("name", incident.playbook_name)
        if not playbook.get("enabled", True):
            return incident
        threshold = playbook.get("severity_threshold", "low")
        if SEVERITY_SCORE.get(incident.severity, 0) < SEVERITY_SCORE.get(threshold, 0):
            return incident

        all_succeeded = True
        incident.status = "contained"
        for action in playbook.get("actions", []):
            success = self._dispatch_action(action, incident)
            all_succeeded = all_succeeded and success
            if not success and action.get("on_failure", "continue") == "stop":
                incident.status = "investigating"
                return incident
        if not all_succeeded:
            incident.status = "investigating"
        return incident

    def _dispatch_action(self, action_def: Dict[str, Any], incident) -> bool:
        name = action_def.get("name", action_def.get("type", "unknown_action"))
        action_type = action_def.get("type")
        params = self._interpolate(action_def.get("parameters", {}), incident)
        try:
            if action_type == "network_block":
                if self._targets_monitor(incident):
                    params["local_only"] = True
                result = self.network.block_ip(incident.source_ip, **params)
            elif action_type == "network_rate_limit":
                result = self.network.rate_limit(incident.source_ip, **params)
            elif action_type == "arp_restore":
                result = self.network.restore_arp(
                    victim_ip=params.get("victim_ip", ""),
                    gateway_ip=params.get("gateway_ip", ""),
                    gateway_mac=params.get("gateway_mac", ""),
                )
            elif action_type == "pcap_capture":
                duration = params.pop("duration_seconds", 30)
                result = self.capture.start_capture(
                    incident.source_ip,
                    params.pop("interface", Config.SNIFF_INTERFACE),
                    duration,
                    incident.id,
                )
            elif action_type == "email_notification":
                result = self.notify.send_email(
                    params.get("subject", f"Security incident {incident.id}"),
                    incident,
                    params.get("template", "generic_alert"),
                )
            elif action_type == "incident_report":
                def generate_report_async():
                    try:
                        report_path = self.reporter.generate(incident, params.get("format", "pdf"))
                        if not str(report_path).startswith("ERROR:"):
                            incident.report_path = report_path
                            logger.info("Generated report: %s", report_path)
                        else:
                            logger.error("Report generation failed: %s", report_path)
                    except Exception as exc:
                        logger.exception("Async report generation failed")
                
                thread = threading.Thread(target=generate_report_async, daemon=True)
                thread.start()
                result = f"Report generation started in background for incident {incident.id}"
            else:
                result = f"ERROR: Unknown action type: {action_type}"
            success = not str(result).startswith("ERROR:")
        except Exception as exc:
            logger.exception("Playbook action %s failed", name)
            result = f"ERROR: {exc}"
            success = False
        incident.add_action(name, result, success)
        return success

    @staticmethod
    def _targets_monitor(incident) -> bool:
        if incident.destination_ip == Config.MONITOR_IP:
            return True
        for alert in incident.alerts:
            if alert.get("destination_ip") == Config.MONITOR_IP:
                return True
            raw_data = alert.get("raw_data") or {}
            if raw_data.get("destination_ip") == Config.MONITOR_IP:
                return True
            description = str(alert.get("description", "")).lower()
            if "against monitor" in description:
                return True
        return False

    def _interpolate(self, params: Dict[str, Any], incident) -> Dict[str, Any]:
        replacements = {
            "{source_ip}": incident.source_ip,
            "{incident_id}": incident.id,
            "{alert_type}": incident.alert_type,
        }
        interpolated = {}
        for key, value in params.items():
            if isinstance(value, str):
                for marker, replacement in replacements.items():
                    value = value.replace(marker, replacement)
            interpolated[key] = value
        return interpolated
