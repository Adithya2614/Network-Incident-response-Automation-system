import logging

from scapy.layers.inet import IP
from scapy.layers.l2 import ARP
from scapy.sendrecv import sniff

from config.settings import Config


logger = logging.getLogger(__name__)


class PacketSniffer:
    def __init__(self, detector) -> None:
        self.detector = detector
        self.running = False

    def start(self) -> None:
        self.running = True
        logger.info("Starting packet capture on %s", Config.SNIFF_INTERFACE)
        sniff(
            iface=Config.SNIFF_INTERFACE,
            filter="ip or arp",
            store=False,
            prn=self._handle_packet,
            stop_filter=lambda _: not self.running,
        )

    def _handle_packet(self, packet) -> None:
        if not self.running:
            return
        if ARP in packet:
            self.detector.analyze_arp(packet)
        if IP in packet:
            self.detector.analyze(packet)

    def stop(self) -> None:
        self.running = False
