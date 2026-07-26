from datetime import timedelta

from app.core.correlator import CorrelationEngine, utcnow
from app.models.alert import Alert
from config.settings import Config


def make_alert(alert_type="port_scan", description="scan", severity="medium"):
    return Alert(
        source_ip="203.0.113.10",
        alert_type=alert_type,
        severity=severity,
        description=description,
        raw_data={},
        normalized=True,
    )


def test_same_alert_within_dedup_window_returns_none():
    engine = CorrelationEngine()
    engine.process(make_alert())
    assert engine.process(make_alert()) is None


def test_same_alert_outside_dedup_is_processed():
    engine = CorrelationEngine()
    first = engine.process(make_alert())
    key = "203.0.113.10:port_scan:scan"
    engine._dedup_cache[key] = utcnow() - timedelta(
        seconds=Config.DEDUP_WINDOW_SECONDS + 1
    )
    second = engine.process(make_alert())
    assert second.id == first.id
    assert len(second.alerts) == 2


def test_same_ip_and_type_are_correlated():
    engine = CorrelationEngine()
    first = engine.process(make_alert(description="scan one"))
    second = engine.process(make_alert(description="scan two"))
    assert second.id == first.id


def test_five_medium_alerts_escalate_to_high():
    engine = CorrelationEngine()
    incident = None
    for index in range(5):
        incident = engine.process(make_alert(description=f"scan {index}"))
    assert incident.severity == "high"
    assert incident.alerts[-1]["severity"] == "high"


def test_different_alert_types_create_incidents():
    engine = CorrelationEngine()
    engine.process(make_alert("port_scan"))
    engine.process(make_alert("ddos"))
    assert len(engine.get_all_incidents()) == 2
