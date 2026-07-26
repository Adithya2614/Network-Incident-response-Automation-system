import logging
import socketserver
import sys
from pathlib import Path
from typing import Optional

import requests


if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.core.normalizer import AlertNormalizer
from config.settings import Config


logger = logging.getLogger(__name__)


class SyslogHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        try:
            message = self.request[0].decode("utf-8", errors="replace").strip()
            alert = AlertNormalizer().normalize_syslog(message)
            if alert is None:
                return
            response = requests.post(
                Config.API_URL,
                json=alert.to_dict(),
                headers={"X-API-Key": Config.API_KEY},
                timeout=10,
            )
            response.raise_for_status()
            logger.info("Forwarded syslog alert from %s", alert.source_ip)
        except requests.RequestException:
            logger.exception("Unable to forward syslog alert")
        except Exception:
            logger.exception("Unable to process syslog message")


class ReusableUDPServer(socketserver.UDPServer):
    allow_reuse_address = True


def create_server() -> ReusableUDPServer:
    return ReusableUDPServer(("0.0.0.0", Config.SYSLOG_PORT), SyslogHandler)


def serve(server: Optional[ReusableUDPServer] = None) -> None:
    active_server = server or create_server()
    logger.info("Listening for syslog on UDP port %s", Config.SYSLOG_PORT)
    active_server.serve_forever(poll_interval=0.5)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    try:
        serve()
    except KeyboardInterrupt:
        logger.info("Syslog listener stopped")
