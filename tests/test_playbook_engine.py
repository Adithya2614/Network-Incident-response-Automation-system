from app.core.playbook_engine import PlaybookEngine
from app.models.incident import Incident


def make_incident(alert_type="brute_force", severity="high"):
    return Incident(
        alert_type=alert_type,
        severity=severity,
        source_ip="203.0.113.20",
        playbook_name="",
    )


def test_all_playbooks_load():
    assert len(PlaybookEngine().playbooks) == 10


def test_brute_force_executes_all_actions():
    incident = PlaybookEngine().execute(make_incident())
    assert len(incident.actions_taken) == 4


def test_unknown_alert_type_is_handled():
    incident = PlaybookEngine().execute(make_incident("unknown"))
    assert incident.status == "investigating"
    assert incident.actions_taken[0]["success"] is False


def test_on_failure_stop_halts_execution(monkeypatch):
    engine = PlaybookEngine()
    monkeypatch.setattr(engine.network, "block_ip", lambda *args, **kwargs: "ERROR: no")
    incident = engine.execute(make_incident("malware", "critical"))
    assert len(incident.actions_taken) == 1
    assert incident.status == "investigating"


def test_full_completion_sets_contained():
    incident = PlaybookEngine().execute(make_incident())
    assert incident.status == "contained"
