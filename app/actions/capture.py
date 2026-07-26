import logging
import os
import shlex
import subprocess

from config.settings import Config


logger = logging.getLogger(__name__)


class CaptureActions:
    def start_capture(
        self, source_ip: str, interface: str, duration: int, incident_id: str
    ) -> str:
        try:
            os.makedirs(Config.PCAP_DIR, exist_ok=True)
            output = os.path.join(Config.PCAP_DIR, f"{incident_id}_{source_ip}.pcap")
            cmd = [
                "tcpdump", "-i", interface, "-n", "-w", output,
                "-G", str(duration), "-W", "1", "host", source_ip,
            ]
            if Config.DRY_RUN:
                result = f"DRY_RUN: would execute: {shlex.join(cmd)}"
                logger.info(result)
                return result
            subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            return output
        except FileNotFoundError:
            return "ERROR: tcpdump not installed"
        except PermissionError:
            return "ERROR: Need root for tcpdump"
        except Exception as exc:
            logger.exception("Packet capture failed")
            return f"ERROR: {exc}"
