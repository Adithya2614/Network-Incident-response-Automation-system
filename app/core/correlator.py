import threading
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import DefaultDict, Dict, List, Optional

from app.models.alert import Alert
from app.models.incident import Incident
from config.settings import Config


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class CorrelationEngine:
    def __init__(self) -> None:
        self._incidents: Dict[str, Incident] = {}
        self._dedup_cache: Dict[str, datetime] = {}
        self._alert_counts: DefaultDict[str, List[datetime]] = defaultdict(list)
        self._lock = threading.RLock()

    def process(self, alert: Alert) -> Optional[Incident]:
        with self._lock:
            now = utcnow()
            dedup_key = f"{alert.source_ip}:{alert.alert_type}:{alert.description[:50]}"
            last_seen = self._dedup_cache.get(dedup_key)
            if last_seen and (now - last_seen).total_seconds() < Config.DEDUP_WINDOW_SECONDS:
                return None
            self._dedup_cache[dedup_key] = now
            self._prune_dedup(now)

            count_key = f"{alert.source_ip}:{alert.alert_type}"
            window_start = now - timedelta(seconds=Config.CORRELATION_WINDOW_SECONDS)
            counts = [seen for seen in self._alert_counts[count_key] if seen >= window_start]
            counts.append(now)
            self._alert_counts[count_key] = counts
            if alert.severity == "medium" and len(counts) >= 5:
                alert.severity = "high"

            incident = self._find_open_incident(alert, window_start)
            if incident:
                incident.alerts.append(alert.to_dict())
                incident.updated_at = now
                if alert.score > self._severity_score(incident.severity):
                    incident.severity = alert.severity
                return incident

            incident = Incident(
                alert_type=alert.alert_type,
                severity=alert.severity,
                source_ip=alert.source_ip,
                destination_ip=alert.destination_ip,
                playbook_name=f"{alert.alert_type}_playbook",
                alerts=[alert.to_dict()],
            )
            self._incidents[incident.id] = incident
            return incident

    def _find_open_incident(
        self, alert: Alert, window_start: datetime
    ) -> Optional[Incident]:
        for incident in self._incidents.values():
            if (
                incident.source_ip == alert.source_ip
                and incident.alert_type == alert.alert_type
                and incident.status in {"open", "investigating"}
                and incident.updated_at >= window_start
            ):
                return incident
        return None

    def _prune_dedup(self, now: datetime) -> None:
        cutoff = now - timedelta(seconds=Config.DEDUP_WINDOW_SECONDS)
        self._dedup_cache = {
            key: seen for key, seen in self._dedup_cache.items() if seen >= cutoff
        }

    @staticmethod
    def _severity_score(severity: str) -> int:
        return {"low": 1, "medium": 3, "high": 7, "critical": 10}.get(severity, 0)

    def get_all_incidents(self) -> List[Incident]:
        with self._lock:
            return sorted(
                self._incidents.values(), key=lambda item: item.created_at, reverse=True
            )

    def get_incident(self, incident_id: str) -> Optional[Incident]:
        with self._lock:
            return self._incidents.get(incident_id)
