from app.core.normalizer import AlertNormalizer


def test_valid_json_alert_normalizes_correctly():
    alert = AlertNormalizer().normalize_json(
        {"source_ip": "10.0.0.2", "alert_type": "Port Scan", "severity": "high"}
    )
    assert alert is not None
    assert alert.source_ip == "10.0.0.2"
    assert alert.normalized is True


def test_invalid_ip_returns_none():
    assert AlertNormalizer().normalize_json(
        {"source_ip": "999.1.1.1", "alert_type": "scan", "severity": "low"}
    ) is None


def test_missing_required_fields_returns_none():
    assert AlertNormalizer().normalize_json({"source_ip": "10.0.0.1"}) is None


def test_invalid_severity_defaults_to_medium():
    alert = AlertNormalizer().normalize_json(
        {"source_ip": "10.0.0.1", "alert_type": "scan", "severity": "urgent"}
    )
    assert alert.severity == "medium"


def test_syslog_brute_force_extracts_ip():
    alert = AlertNormalizer().normalize_syslog(
        "sshd: Failed password for root from 203.0.113.5 port 4242"
    )
    assert alert.alert_type == "brute_force"
    assert alert.source_ip == "203.0.113.5"


def test_syslog_port_scan_pattern():
    alert = AlertNormalizer().normalize_syslog("nmap port scan from 198.51.100.9")
    assert alert.alert_type == "port_scan"


def test_unmatched_syslog_returns_none():
    assert AlertNormalizer().normalize_syslog("service started normally") is None


def test_alert_type_is_normalized():
    alert = AlertNormalizer().normalize_json(
        {"source_ip": "10.0.0.1", "alert_type": "DATA EXFIL", "severity": "high"}
    )
    assert alert.alert_type == "data_exfil"
