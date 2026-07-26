import ipaddress
import logging
import re
from typing import Any, Dict, Optional

from app.models.alert import Alert


logger = logging.getLogger(__name__)


class AlertNormalizer:
    SYSLOG_PATTERNS = (
        (
            "brute_force",
            "high",
            re.compile(
                r"Failed password for .* from (?P<ip>\d+\.\d+\.\d+\.\d+)",
                re.IGNORECASE,
            ),
        ),
        (
            "port_scan",
            "medium",
            re.compile(
                r"(?:nmap|port.?scan|SYN).*(?P<ip>\d+\.\d+\.\d+\.\d+)",
                re.IGNORECASE,
            ),
        ),
        (
            "malware",
            "critical",
            re.compile(
                r"(?:malware|trojan|virus|ransomware).*(?P<ip>\d+\.\d+\.\d+\.\d+)",
                re.IGNORECASE,
            ),
        ),
        (
            "ddos",
            "high",
            re.compile(
                r"(?:DDoS|flood|amplification).*(?P<ip>\d+\.\d+\.\d+\.\d+)",
                re.IGNORECASE,
            ),
        ),
        (
            "data_exfiltration",
            "critical",
            re.compile(
                r"(?:large.?transfer|exfil|unusual.?egress).*(?P<ip>\d+\.\d+\.\d+\.\d+)",
                re.IGNORECASE,
            ),
        ),
    )
    VALID_SEVERITIES = {"low", "medium", "high", "critical"}

    @staticmethod
    def _valid_ip(value: Any) -> bool:
        try:
            return ipaddress.ip_address(str(value)).version == 4
        except (ValueError, TypeError):
            return False

    def normalize_json(self, data: Dict[str, Any]) -> Optional[Alert]:
        try:
            if not isinstance(data, dict):
                return None
            if any(not data.get(field) for field in ("source_ip", "alert_type", "severity")):
                return None
            if not self._valid_ip(data["source_ip"]):
                return None

            severity = str(data["severity"]).strip().lower()
            if severity not in self.VALID_SEVERITIES:
                severity = "medium"

            destination_ip = data.get("destination_ip")
            if destination_ip and not self._valid_ip(destination_ip):
                destination_ip = None

            destination_port = data.get("destination_port")
            if destination_port is not None:
                destination_port = int(destination_port)
                if not 0 <= destination_port <= 65535:
                    destination_port = None

            return Alert(
                source_ip=str(data["source_ip"]),
                alert_type=str(data["alert_type"]).strip().lower().replace(" ", "_"),
                severity=severity,
                description=str(data.get("description", "Security alert detected")),
                raw_data=dict(data),
                destination_ip=destination_ip,
                destination_port=destination_port,
                protocol=str(data["protocol"]).lower() if data.get("protocol") else None,
                normalized=True,
            )
        except Exception:
            logger.exception("Unable to normalize JSON alert")
            return None

    def normalize_syslog(self, message: str) -> Optional[Alert]:
        try:
            if not isinstance(message, str):
                return None
            for alert_type, severity, pattern in self.SYSLOG_PATTERNS:
                match = pattern.search(message)
                if match and self._valid_ip(match.group("ip")):
                    return Alert(
                        source_ip=match.group("ip"),
                        alert_type=alert_type,
                        severity=severity,
                        description=message.strip(),
                        raw_data={"message": message},
                        normalized=True,
                    )
            return None
        except Exception:
            logger.exception("Unable to normalize syslog alert")
            return None

    def normalize_suricata(self, data: Dict[str, Any]) -> Optional[Alert]:
        try:
            alert_data = data.get("alert", {})
            signature = alert_data.get("signature", "Suricata alert")
            severity_map = {1: "critical", 2: "high", 3: "medium", 4: "low"}
            normalized = {
                "source_ip": data.get("src_ip"),
                "destination_ip": data.get("dest_ip"),
                "destination_port": data.get("dest_port"),
                "protocol": data.get("proto"),
                "alert_type": alert_data.get("category", signature),
                "severity": severity_map.get(alert_data.get("severity"), "medium"),
                "description": signature,
            }
            alert = self.normalize_json(normalized)
            if alert:
                alert.raw_data = dict(data)
            return alert
        except Exception:
            logger.exception("Unable to normalize compatibility alert")
            return None
