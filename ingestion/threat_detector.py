import logging
import json
import os
import socket
import threading
import time
from collections import defaultdict
from datetime import datetime, timezone
from typing import DefaultDict, List, Tuple

import requests
from scapy.layers.dns import DNS, DNSRR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP

from config.settings import Config


logger = logging.getLogger(__name__)
_shared_detector_instance = None
DEVICE_REGISTRY_SNAPSHOT_PATH = "/tmp/network_device_registry.json"


class NetworkDeviceRegistry:
    """
    Builds a live picture of network devices from ARP traffic.
    More reliable than arp -n because it persists history
    and detects MAC changes even after the attacker cleans up.
    """

    def __init__(self):
        self._lock = threading.RLock()
        self._devices = {}
        self._mac_to_ips = defaultdict(set)
        self._gateway_ip = os.getenv("GATEWAY_IP", "")
        self._gateway_mac = os.getenv("GATEWAY_MAC", "").lower()

    def observe_arp(self, src_ip, src_mac, now):
        """
        Called for every ARP packet. Builds device history.
        Returns True if a MAC change was detected (suspicious).
        """
        if not src_ip or not src_mac:
            return False
        src_mac = src_mac.lower()
        timestamp = now.isoformat()
        with self._lock:
            if src_ip not in self._devices:
                self._mac_to_ips[src_mac].add(src_ip)
                self._devices[src_ip] = {
                    "mac": src_mac,
                    "first_seen": timestamp,
                    "last_seen": timestamp,
                    "mac_history": [src_mac],
                    "mac_history_details": [{"mac": src_mac, "seen_at": timestamp}],
                    "role": self._classify_role(src_ip),
                    "suspicious": False,
                }
                self._write_snapshot_locked()
                return False

            device = self._devices[src_ip]
            device["last_seen"] = timestamp
            if device["mac"] != src_mac:
                self._mac_to_ips[device["mac"]].discard(src_ip)
                self._mac_to_ips[src_mac].add(src_ip)
                if src_mac not in device["mac_history"]:
                    device["mac_history"].append(src_mac)
                    device.setdefault("mac_history_details", []).append(
                        {"mac": src_mac, "seen_at": timestamp}
                )
                device["mac"] = src_mac
                device["suspicious"] = True
                self._write_snapshot_locked()
                return True

            self._write_snapshot_locked()
            return False

    def _classify_role(self, ip):
        if ip == self._gateway_ip:
            return "gateway"
        if ip == os.getenv("MONITOR_IP", Config.MONITOR_IP):
            return "monitor"
        protected = os.getenv("PROTECTED_HOSTS", "").split(",")
        if ip in [host.strip() for host in protected]:
            return "victim"
        return "unknown"

    def get_all_devices(self):
        with self._lock:
            return {ip: dict(info) for ip, info in self._devices.items()}

    def get_ips_for_mac(self, mac):
        with self._lock:
            return sorted(self._mac_to_ips.get(str(mac).lower(), set()))

    def get_topology(self):
        """
        Returns topology suitable for dashboard visualization.
        Includes which IPs are claiming to be other IPs (spoofing).
        """
        with self._lock:
            devices = []
            spoof_claims = []
            spoofed_gateway_mac = None

            for ip, info in self._devices.items():
                devices.append({
                    "ip": ip,
                    "mac": info["mac"],
                    "role": info["role"],
                    "first_seen": info["first_seen"],
                    "last_seen": info["last_seen"],
                    "suspicious": info["suspicious"],
                    "mac_history": list(info["mac_history"]),
                    "mac_history_details": list(info.get("mac_history_details", [])),
                })
                if (
                    ip == self._gateway_ip
                    and self._gateway_mac
                    and info["mac"].lower() != self._gateway_mac
                ):
                    spoofed_gateway_mac = info["mac"]

            if spoofed_gateway_mac:
                for other_ip in sorted(self._mac_to_ips.get(spoofed_gateway_mac, set())):
                    if other_ip == self._gateway_ip:
                        continue
                    spoof_claims.append({
                        "attacker_ip": other_ip,
                        "claiming_to_be_ip": self._gateway_ip,
                        "real_mac": self._gateway_mac,
                        "spoofed_mac": spoofed_gateway_mac,
                    })

            return {
                "devices": devices,
                "spoof_claims": spoof_claims,
                "gateway_ip": self._gateway_ip,
                "gateway_mac": self._gateway_mac,
            }

    def _write_snapshot_locked(self):
        try:
            tmp_path = f"{DEVICE_REGISTRY_SNAPSHOT_PATH}.tmp"
            with open(tmp_path, "w", encoding="utf-8") as handle:
                json.dump(self.get_topology(), handle)
            os.replace(tmp_path, DEVICE_REGISTRY_SNAPSHOT_PATH)
        except Exception:
            logger.debug("Unable to write device registry snapshot", exc_info=True)

    def clear_suspicious(self, ip):
        """Called after playbook blocks the attacker."""
        with self._lock:
            if ip in self._devices:
                self._devices[ip]["suspicious"] = False


def get_shared_detector():
    return _shared_detector_instance


class ThreatDetector:
    def __init__(self) -> None:
        global _shared_detector_instance
        self.syn_packets: DefaultDict[str, List[float]] = defaultdict(list)
        self.local_syn_packets: DefaultDict[str, List[float]] = defaultdict(list)
        self.destination_ports: DefaultDict[str, List[Tuple[float, int]]] = defaultdict(list)
        self.local_destination_ports: DefaultDict[str, List[Tuple[float, int]]] = defaultdict(list)
        self.outbound_bytes: DefaultDict[str, List[Tuple[float, int]]] = defaultdict(list)
        self._udp_counts: DefaultDict[str, List[float]] = defaultdict(list)
        self._dns_response_cache = defaultdict(dict)
        self._dns_spoof_cooldown = defaultdict(float)
        self.arp_table = {}
        self._arp_requests = {}
        self.lock = threading.RLock()
        self.local_ip = self._get_local_ip()
        self.gateway_ip = os.getenv("GATEWAY_IP", "")
        self.gateway_mac = os.getenv("GATEWAY_MAC", "").lower()
        self.device_registry = NetworkDeviceRegistry()
        _shared_detector_instance = self

    def analyze(self, packet) -> None:
        try:
            if IP not in packet:
                return
            source_ip = packet[IP].src
            if source_ip == self.local_ip:
                return
            IGNORED_IPS = {
                "127.0.0.1",
                "0.0.0.0",
                "255.255.255.255",
                "192.168.0.1",
                "10.0.0.1",
            }
            if source_ip in IGNORED_IPS:
                return
            destination_ip = packet[IP].dst
            now = time.time()
            if TCP in packet:
                self._check_syn_flood(packet, source_ip, destination_ip, now)
            if TCP in packet or UDP in packet:
                self._check_port_scan(packet, source_ip, destination_ip, now)
            if UDP in packet:
                self._check_udp_flood(packet, source_ip, now)
                self._check_dns_spoofing(packet, source_ip, now)
            self._check_data_exfiltration(
                packet, source_ip, destination_ip, now
            )
        except Exception:
            logger.exception("Packet analysis failed")

    def analyze_arp(self, packet) -> None:
        try:
            if ARP not in packet:
                return
            src_ip = packet[ARP].psrc
            src_mac = packet[ARP].hwsrc
            now = datetime.now(timezone.utc)
            self.device_registry.observe_arp(src_ip, src_mac, now)
            self._check_arp_spoofing(packet, now)
        except Exception:
            logger.exception("ARP packet analysis failed")

    def _check_arp_spoofing(self, packet, now: datetime | None = None) -> None:
        if ARP not in packet:
            return
        now = now or datetime.now(timezone.utc)
        arp = packet[ARP]
        src_ip = arp.psrc
        src_mac = str(arp.hwsrc).lower()
        victim_ip = arp.pdst

        with self.lock:
            if int(arp.op) == 1:
                self._arp_requests[victim_ip] = now
                return
            if int(arp.op) != 2:
                return

            if self.gateway_ip and self.gateway_mac and src_ip == self.gateway_ip:
                if src_mac != self.gateway_mac:
                    attacker_ip = self._identify_arp_attacker(src_mac, victim_ip)
                    self._send_arp_alert(
                        attacker_ip=attacker_ip,
                        claimed_ip=src_ip,
                        old_mac=self.gateway_mac,
                        new_mac=src_mac,
                        victim_ip=victim_ip,
                        severity="critical",
                        first_change_time=now.isoformat(),
                    )
                    self.arp_table[src_ip] = src_mac
                    return

            old_mac = self.arp_table.get(src_ip)
            request_seen = self._arp_requests.get(victim_ip)
            unsolicited = request_seen is None or (now - request_seen).total_seconds() > 2
            mac_changed = bool(old_mac and old_mac != src_mac)
            self.arp_table[src_ip] = src_mac
            if not (mac_changed and unsolicited):
                return

        self._send_arp_alert(
            attacker_ip=self._identify_arp_attacker(src_mac, victim_ip),
            claimed_ip=src_ip,
            old_mac=old_mac,
            new_mac=src_mac,
            victim_ip=victim_ip,
            severity="critical" if src_ip == self.gateway_ip else "high",
            first_change_time=now.isoformat(),
        )

    def _identify_arp_attacker(self, spoofed_mac: str, fallback_ip: str) -> str:
        candidates = [
            ip for ip in self.device_registry.get_ips_for_mac(spoofed_mac)
            if ip != self.gateway_ip
        ]
        return candidates[0] if candidates else fallback_ip

    def _send_arp_alert(
        self,
        attacker_ip: str,
        claimed_ip: str,
        old_mac: str,
        new_mac: str,
        victim_ip: str,
        severity: str,
        first_change_time: str,
    ) -> None:
        description = (
            f"MITM attack via ARP spoofing: {attacker_ip} is claiming to be "
            f"{claimed_ip} (MAC changed from {old_mac} to {new_mac}). "
            f"All traffic from {victim_ip} may be intercepted."
        )
        self._send_alert(
            attacker_ip,
            "arp_spoofing",
            severity,
            description,
            dest_ip=victim_ip,
            raw_data={
                "affected_ip": claimed_ip,
                "original_mac": old_mac,
                "spoofed_mac": new_mac,
                "victim_ip": victim_ip,
                "first_mac_change": first_change_time,
                "spoofed_arp_packet_count": 1,
            },
        )

    def _check_syn_flood(
        self, packet, src_ip: str, dst_ip: str, now: float
    ) -> None:
        if TCP not in packet:
            return
        flags = int(packet[TCP].flags)
        if not (flags & 0x02) or flags & 0x10:
            return
        triggered = False
        local_triggered = False
        with self.lock:
            cutoff = now - Config.SYN_FLOOD_WINDOW_SECONDS
            entries = [seen for seen in self.syn_packets[src_ip] if seen >= cutoff]
            entries.append(now)
            if len(entries) >= Config.SYN_FLOOD_THRESHOLD:
                self.syn_packets[src_ip] = []
                triggered = True
            else:
                self.syn_packets[src_ip] = entries

            if dst_ip == self.local_ip:
                local_entries = [
                    seen for seen in self.local_syn_packets[src_ip] if seen >= cutoff
                ]
                local_entries.append(now)
                if len(local_entries) >= Config.SYN_FLOOD_THRESHOLD:
                    self.local_syn_packets[src_ip] = []
                    local_triggered = True
                else:
                    self.local_syn_packets[src_ip] = local_entries

        if triggered or local_triggered:
            if local_triggered:
                description = f"SYN flood threshold reached against monitor from {src_ip}"
            else:
                description = f"SYN flood threshold reached from {src_ip}"
            self._send_alert(
                src_ip,
                "ddos",
                "high",
                description,
                packet[TCP].dport,
                dst_ip,
            )

    def _check_udp_flood(self, packet, src_ip: str, now: float) -> None:
        """
        Detects UDP flood attacks with state separate from TCP SYN flood checks.
        """
        if UDP not in packet:
            return
        triggered = False
        count = 0
        with self.lock:
            cutoff = now - Config.UDP_FLOOD_WINDOW_SECONDS
            entries = [seen for seen in self._udp_counts[src_ip] if seen >= cutoff]
            entries.append(now)
            count = len(entries)
            if count >= Config.UDP_FLOOD_THRESHOLD:
                self._udp_counts[src_ip] = []
                triggered = True
            else:
                self._udp_counts[src_ip] = entries

        if triggered:
            logger.warning(
                "UDP flood detected: %s sent %s UDP packets in %ss",
                src_ip,
                count,
                Config.UDP_FLOOD_WINDOW_SECONDS,
            )
            self._send_alert(
                src_ip,
                "udp_flood",
                "high",
                (
                    f"UDP flood attack: {count} UDP packets from {src_ip} in "
                    f"{Config.UDP_FLOOD_WINDOW_SECONDS} seconds. Possible "
                    "bandwidth exhaustion attack."
                ),
            )

    def _check_port_scan(
        self, packet, src_ip: str, dst_ip: str, now: float
    ) -> None:
        if TCP in packet:
            destination_port = int(packet[TCP].dport)
        elif UDP in packet:
            destination_port = int(packet[UDP].dport)
        else:
            return
        triggered = False
        local_triggered = False
        with self.lock:
            cutoff = now - Config.PORT_SCAN_WINDOW_SECONDS
            entries = [
                item for item in self.destination_ports[src_ip] if item[0] >= cutoff
            ]
            entries.append((now, destination_port))
            if len({port for _, port in entries}) >= Config.PORT_SCAN_THRESHOLD:
                self.destination_ports[src_ip] = []
                triggered = True
            else:
                self.destination_ports[src_ip] = entries

            if dst_ip == self.local_ip:
                local_entries = [
                    item
                    for item in self.local_destination_ports[src_ip]
                    if item[0] >= cutoff
                ]
                local_entries.append((now, destination_port))
                if len({port for _, port in local_entries}) >= Config.PORT_SCAN_THRESHOLD:
                    self.local_destination_ports[src_ip] = []
                    local_triggered = True
                else:
                    self.local_destination_ports[src_ip] = local_entries

        if triggered or local_triggered:
            if local_triggered:
                description = f"Port scan threshold reached against monitor from {src_ip}"
            else:
                description = f"Port scan threshold reached from {src_ip}"
            self._send_alert(
                src_ip,
                "port_scan",
                "medium",
                description,
                destination_port,
                dst_ip,
            )

    def _check_dns_spoofing(self, packet, src_ip: str, now: float) -> None:
        """
        Detects DNS spoofing by watching DNS response packets.
        """
        if UDP not in packet or DNS not in packet:
            return
        if int(packet[UDP].sport) != 53:
            return
        dns = packet[DNS]
        if int(dns.qr) != 1:
            return

        legitimate_servers = Config.LEGITIMATE_DNS_SERVERS
        if legitimate_servers and src_ip not in legitimate_servers:
            cooldown_key = f"rogue_dns_{src_ip}"
            if now - self._dns_spoof_cooldown.get(cooldown_key, 0) > 60:
                logger.warning("DNS spoofing: response from unexpected server %s", src_ip)
                self._send_alert(
                    src_ip,
                    "dns_spoofing",
                    "high",
                    (
                        f"DNS spoofing detected: DNS response from {src_ip} "
                        "which is not a configured legitimate DNS server "
                        f"({', '.join(legitimate_servers)}). Possible rogue "
                        "DNS responder or MITM DNS interception."
                    ),
                )
                self._dns_spoof_cooldown[cooldown_key] = now
            return

        if dns.ancount == 0 or dns.an is None:
            return

        try:
            qname = ""
            if dns.qd and hasattr(dns.qd, "qname"):
                qname = dns.qd.qname.decode("utf-8", errors="replace").rstrip(".")

            answer = dns.an
            while isinstance(answer, DNSRR):
                ttl = int(answer.ttl)
                rdata = str(answer.rdata)

                if ttl <= Config.DNS_SPOOF_TTL_THRESHOLD and qname:
                    cooldown_key = f"low_ttl_{src_ip}_{qname}"
                    if now - self._dns_spoof_cooldown.get(cooldown_key, 0) > 120:
                        self._send_alert(
                            src_ip,
                            "dns_spoofing",
                            "medium",
                            (
                                f"Suspicious DNS response: {qname} resolved to "
                                f"{rdata} with TTL={ttl} seconds. Very low TTL "
                                "may indicate cache poisoning attempt."
                            ),
                        )
                        self._dns_spoof_cooldown[cooldown_key] = now

                if qname and rdata:
                    previous = self._dns_response_cache.get(qname)
                    if previous:
                        time_since = now - previous["seen_at"]
                        if previous["ip"] != rdata and time_since < 300:
                            cooldown_key = f"changed_{qname}"
                            if now - self._dns_spoof_cooldown.get(cooldown_key, 0) > 60:
                                self._send_alert(
                                    src_ip,
                                    "dns_spoofing",
                                    "critical",
                                    (
                                        f"DNS cache poisoning: {qname} previously "
                                        f"resolved to {previous['ip']} but now "
                                        f"resolves to {rdata} only {int(time_since)}s "
                                        "later. Active DNS spoofing attack."
                                    ),
                                )
                                self._dns_spoof_cooldown[cooldown_key] = now
                    self._dns_response_cache[qname] = {"ip": rdata, "seen_at": now}

                answer = answer.payload
        except Exception as exc:
            logger.debug("DNS spoofing check error: %s", exc)

    def _check_data_exfiltration(
        self, packet, src_ip: str, dst_ip: str, now: float
    ) -> None:
        if (
            src_ip not in Config.PROTECTED_HOSTS
            or dst_ip in Config.PROTECTED_HOSTS
        ):
            return
        triggered = False
        total_bytes = 0
        with self.lock:
            cutoff = now - Config.EXFIL_WINDOW_SECONDS
            entries = [
                item for item in self.outbound_bytes[src_ip] if item[0] >= cutoff
            ]
            entries.append((now, len(packet)))
            total_bytes = sum(size for _, size in entries)
            threshold = Config.EXFIL_THRESHOLD_MB * 1024 * 1024
            if total_bytes >= threshold:
                self.outbound_bytes[src_ip] = []
                triggered = True
            else:
                self.outbound_bytes[src_ip] = entries
        if triggered:
            self._send_alert(
                src_ip,
                "data_exfiltration",
                "critical",
                f"Outbound transfer exceeded {Config.EXFIL_THRESHOLD_MB:g} MB in "
                f"{Config.EXFIL_WINDOW_SECONDS} seconds",
            )

    def _send_alert(
        self,
        source_ip: str,
        alert_type: str,
        severity: str,
        description: str,
        dest_port=None,
        dest_ip=None,
        raw_data=None,
    ) -> None:
        payload = {
            "source_ip": source_ip,
            "alert_type": alert_type,
            "severity": severity,
            "description": description,
        }
        if dest_port is not None:
            payload["destination_port"] = int(dest_port)
        if dest_ip is not None:
            payload["destination_ip"] = dest_ip
        if raw_data is not None:
            payload["raw_data"] = raw_data
        try:
            response = requests.post(
                Config.API_URL,
                json=payload,
                headers={"X-API-Key": Config.API_KEY},
                timeout=5,
            )
            response.raise_for_status()
            logger.info("Sent %s alert for %s", alert_type, source_ip)
        except requests.RequestException:
            logger.exception("Unable to send %s alert for %s", alert_type, source_ip)

    @staticmethod
    def _get_local_ip() -> str:
        try:
            import fcntl
            import struct

            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                return socket.inet_ntoa(fcntl.ioctl(
                    s.fileno(), 0x8915,
                    struct.pack(
                        "256s",
                        Config.SNIFF_INTERFACE.encode()[:15]
                    )
                )[20:24])
        except Exception:
            return Config.MONITOR_IP
