from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Optional
from uuid import uuid4


SEVERITY_SCORES = {"low": 1, "medium": 3, "high": 7, "critical": 10}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class Alert:
    source_ip: str
    alert_type: str
    severity: str
    description: str
    raw_data: Dict[str, Any]
    id: str = field(default_factory=lambda: str(uuid4()))
    timestamp: datetime = field(default_factory=utcnow)
    destination_ip: Optional[str] = None
    destination_port: Optional[int] = None
    protocol: Optional[str] = None
    normalized: bool = False

    @property
    def score(self) -> int:
        return SEVERITY_SCORES.get(self.severity, 0)

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["timestamp"] = self.timestamp.isoformat()
        data["score"] = self.score
        return data
