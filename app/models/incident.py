from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import uuid4


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class Incident:
    alert_type: str
    severity: str
    source_ip: str
    playbook_name: str
    destination_ip: Optional[str] = None
    id: str = field(default_factory=lambda: str(uuid4()))
    alerts: List[Dict[str, Any]] = field(default_factory=list)
    created_at: datetime = field(default_factory=utcnow)
    updated_at: datetime = field(default_factory=utcnow)
    status: str = "open"
    actions_taken: List[Dict[str, Any]] = field(default_factory=list)
    analyst_notes: str = ""
    report_path: Optional[str] = None

    def add_action(self, name: str, result: Any, success: bool) -> None:
        self.actions_taken.append(
            {
                "name": name,
                "result": str(result),
                "success": success,
                "timestamp": utcnow().isoformat(),
            }
        )
        self.updated_at = utcnow()

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["created_at"] = self.created_at.isoformat()
        data["updated_at"] = self.updated_at.isoformat()
        return data
