import logging
import os
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path


if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ingestion.packet_sniffer import PacketSniffer
from ingestion.syslog_listener import create_server, serve
from ingestion.threat_detector import ThreatDetector


logger = logging.getLogger(__name__)
HEARTBEAT_PATH = Path("/tmp/detection_heartbeat.txt")


def write_heartbeat() -> None:
    while True:
        timestamp = datetime.now(timezone.utc).isoformat()
        try:
            HEARTBEAT_PATH.write_text(timestamp, encoding="utf-8")
        except PermissionError:
            try:
                HEARTBEAT_PATH.unlink(missing_ok=True)
                HEARTBEAT_PATH.write_text(timestamp, encoding="utf-8")
                os.chmod(HEARTBEAT_PATH, 0o666)
            except OSError:
                logger.exception("Unable to write detection heartbeat")
        except OSError:
            logger.exception("Unable to write detection heartbeat")
        time.sleep(5)


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    detector = ThreatDetector()
    sniffer = PacketSniffer(detector)
    syslog_server = create_server()
    threads = [
        threading.Thread(target=write_heartbeat, name="detection-heartbeat", daemon=True),
        threading.Thread(target=sniffer.start, name="packet-sniffer", daemon=True),
        threading.Thread(
            target=serve, args=(syslog_server,), name="syslog-listener", daemon=True
        ),
    ]
    for thread in threads:
        thread.start()
        logger.info("Started %s", thread.name)
    try:
        while all(thread.is_alive() for thread in threads):
            time.sleep(1)
    except KeyboardInterrupt:
        logger.info("Stopping detection services")
    finally:
        sniffer.stop()
        syslog_server.shutdown()
        syslog_server.server_close()
        for thread in threads:
            thread.join(timeout=2)


if __name__ == "__main__":
    main()
