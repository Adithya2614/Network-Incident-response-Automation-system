from unittest.mock import Mock

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP

from config.settings import Config
from ingestion.threat_detector import ThreatDetector


def udp_packet(src="198.51.100.8", dst="10.0.0.2", dport=9999):
    return IP(src=src, dst=dst) / UDP(sport=45000, dport=dport)


def dns_response(src="8.8.8.8", qname="example.com", rdata="93.184.216.34", ttl=300):
    return (
        IP(src=src, dst="10.0.0.2")
        / UDP(sport=53, dport=53000)
        / DNS(
            id=1,
            qr=1,
            qd=DNSQR(qname=qname),
            an=DNSRR(rrname=qname, ttl=ttl, rdata=rdata),
        )
    )


def dns_query(src="198.51.100.8", qname="example.com"):
    return (
        IP(src=src, dst="8.8.8.8")
        / UDP(sport=53000, dport=53)
        / DNS(id=1, qr=0, qd=DNSQR(qname=qname))
    )


def syn_packet(src="198.51.100.8"):
    return IP(src=src, dst="10.0.0.2") / TCP(sport=45000, dport=80, flags="S")


def alert_types(sender):
    return [call.args[1] for call in sender.call_args_list]


def test_udp_flood_threshold_triggers_udp_flood(monkeypatch):
    detector = ThreatDetector()
    sender = Mock()
    monkeypatch.setattr(detector, "_send_alert", sender)

    for _ in range(Config.UDP_FLOOD_THRESHOLD):
        detector.analyze(udp_packet())

    assert "udp_flood" in alert_types(sender)


def test_udp_flood_below_threshold_does_not_trigger(monkeypatch):
    detector = ThreatDetector()
    sender = Mock()
    monkeypatch.setattr(detector, "_send_alert", sender)

    for _ in range(Config.UDP_FLOOD_THRESHOLD - 1):
        detector.analyze(udp_packet())

    assert "udp_flood" not in alert_types(sender)


def test_udp_flood_alert_type_is_not_ddos(monkeypatch):
    detector = ThreatDetector()
    sender = Mock()
    monkeypatch.setattr(detector, "_send_alert", sender)

    for _ in range(Config.UDP_FLOOD_THRESHOLD):
        detector.analyze(udp_packet())

    types = alert_types(sender)
    assert "udp_flood" in types
    assert "ddos" not in types


def test_tcp_syn_packets_do_not_trigger_udp_flood(monkeypatch):
    detector = ThreatDetector()
    sender = Mock()
    monkeypatch.setattr(detector, "_send_alert", sender)

    for _ in range(Config.SYN_FLOOD_THRESHOLD):
        detector.analyze(syn_packet())

    types = alert_types(sender)
    assert "udp_flood" not in types
    assert "ddos" in types


def test_dns_response_from_unconfigured_server_triggers_dns_spoofing(monkeypatch):
    detector = ThreatDetector()
    sender = Mock()
    monkeypatch.setattr(detector, "_send_alert", sender)

    detector.analyze(dns_response(src="203.0.113.53"))

    assert "dns_spoofing" in alert_types(sender)


def test_dns_response_from_configured_server_does_not_trigger(monkeypatch):
    detector = ThreatDetector()
    sender = Mock()
    monkeypatch.setattr(detector, "_send_alert", sender)

    detector.analyze(dns_response(src="8.8.8.8", ttl=300))

    assert "dns_spoofing" not in alert_types(sender)


def test_dns_answer_change_within_window_triggers_dns_spoofing(monkeypatch):
    detector = ThreatDetector()
    sender = Mock()
    monkeypatch.setattr(detector, "_send_alert", sender)

    detector.analyze(dns_response(src="8.8.8.8", rdata="93.184.216.34", ttl=300))
    detector.analyze(dns_response(src="8.8.8.8", rdata="203.0.113.10", ttl=300))

    assert "dns_spoofing" in alert_types(sender)


def test_dns_query_direction_does_not_trigger_dns_spoofing(monkeypatch):
    detector = ThreatDetector()
    sender = Mock()
    monkeypatch.setattr(detector, "_send_alert", sender)

    detector.analyze(dns_query())

    assert "dns_spoofing" not in alert_types(sender)
