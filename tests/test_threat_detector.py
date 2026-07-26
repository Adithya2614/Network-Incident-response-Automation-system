from unittest.mock import Mock

from scapy.layers.inet import IP, TCP

from config.settings import Config
from ingestion.threat_detector import ThreatDetector


def syn_packet(port=80):
    return IP(src="198.51.100.8", dst="10.0.0.2") / TCP(
        sport=45000, dport=port, flags="S"
    )


def test_syn_threshold_triggers_ddos(monkeypatch):
    detector = ThreatDetector()
    sender = Mock()
    monkeypatch.setattr(detector, "_send_alert", sender)
    for index in range(Config.SYN_FLOOD_THRESHOLD):
        detector.analyze(syn_packet())
    assert any(call.args[1] == "ddos" for call in sender.call_args_list)


def test_below_syn_threshold_does_not_trigger_ddos(monkeypatch):
    detector = ThreatDetector()
    sender = Mock()
    monkeypatch.setattr(detector, "_send_alert", sender)
    for index in range(Config.SYN_FLOOD_THRESHOLD - 1):
        detector.analyze(syn_packet())
    assert not any(call.args[1] == "ddos" for call in sender.call_args_list)


def test_unique_ports_trigger_port_scan(monkeypatch):
    detector = ThreatDetector()
    sender = Mock()
    monkeypatch.setattr(detector, "_send_alert", sender)
    for port in range(1, Config.PORT_SCAN_THRESHOLD + 1):
        detector.analyze(syn_packet(port))
    assert any(call.args[1] == "port_scan" for call in sender.call_args_list)


def test_non_syn_does_not_trigger_syn_flood(monkeypatch):
    detector = ThreatDetector()
    sender = Mock()
    monkeypatch.setattr(detector, "_send_alert", sender)
    packet = IP(src="198.51.100.8", dst="10.0.0.2") / TCP(flags="A")
    for index in range(Config.SYN_FLOOD_THRESHOLD):
        detector.analyze(packet)
    assert not any(call.args[1] == "ddos" for call in sender.call_args_list)


def test_monitor_ip_is_ignored(monkeypatch):
    detector = ThreatDetector()
    detector.local_ip = "192.168.1.10"
    sender = Mock()
    monkeypatch.setattr(detector, "_send_alert", sender)
    packet = IP(src=detector.local_ip, dst="203.0.113.1") / TCP(flags="S")
    detector.analyze(packet)
    sender.assert_not_called()


def test_send_alert_uses_expected_request(monkeypatch):
    detector = ThreatDetector()
    post = Mock()
    post.return_value.raise_for_status = Mock()
    monkeypatch.setattr("ingestion.threat_detector.requests.post", post)
    detector._send_alert("198.51.100.8", "ddos", "high", "threshold")
    post.assert_called_once_with(
        Config.API_URL,
        json={
            "source_ip": "198.51.100.8",
            "alert_type": "ddos",
            "severity": "high",
            "description": "threshold",
        },
        headers={"X-API-Key": Config.API_KEY},
        timeout=5,
    )
