import logging
import shlex
import subprocess
from datetime import datetime, timedelta, timezone
from typing import List, Tuple

from config.settings import Config


logger = logging.getLogger(__name__)


class NetworkActions:
    def __init__(self) -> None:
        self.victim_hosts = Config.VICTIM_HOSTS
        self.ssh_user = Config.VICTIM_SSH_USER
        self.ssh_key = Config.VICTIM_SSH_KEY

    def block_ip(
        self,
        ip: str,
        duration_minutes: int = 60,
        direction: str = "inbound",
        comment: str = "",
        local_only: bool = False,
    ) -> str:
        expiry = datetime.now(timezone.utc) + timedelta(minutes=int(duration_minutes))
        rule_comment = f"{comment} expires={expiry.isoformat()}".strip()
        rules = self._rules_for_direction(ip, direction)
        if not rules:
            return f"ERROR: Unsupported direction: {direction}"

        results = []
        if not local_only:
            for host in self.victim_hosts:
                result = self._remote_block(host, ip, rules, rule_comment)
                results.append(f"{host}: {result}")
        results.append(f"local: {self._local_block(ip, rules, rule_comment)}")
        return self._combine_results(results)

    def _local_block(
        self,
        ip: str,
        rules: List[Tuple[str, str]],
        comment: str,
    ) -> str:
        results = []
        for chain, flag in rules:
            command = ["sudo", "-n"] + self._iptables_command(chain, flag, ip, comment)
            result = self._run(command)
            results.append(f"{chain}:{result}")
        return self._combine_results(results, separator=",")

    def _remote_block(
        self,
        host: str,
        ip: str,
        rules: List[Tuple[str, str]],
        comment: str,
    ) -> str:
        results = []
        for chain, flag in rules:
            command = self._iptables_command(chain, flag, ip, comment)
            result = self._ssh_run(
                host, "sudo " + shlex.join(command), success=f"{chain}:BLOCKED"
            )
            results.append(result)
        return ",".join(results)

    def rate_limit(self, ip: str, rate: str = "10/min", burst: int = 20) -> str:
        allow = [
            "iptables", "-I", "INPUT", "1", "-s", ip, "-m", "limit",
            "--limit", rate, "--limit-burst", str(burst), "-j", "ACCEPT",
        ]
        drop = ["iptables", "-I", "INPUT", "2", "-s", ip, "-j", "DROP"]
        if not self.victim_hosts:
            results = (
                self._run(["sudo", "-n"] + allow),
                self._run(["sudo", "-n"] + drop),
            )
            return self._combine_results(results)

        remote_command = f"sudo {shlex.join(allow)} && sudo {shlex.join(drop)}"
        return " | ".join(
            f"{host}: {self._ssh_run(host, remote_command)}"
            for host in self.victim_hosts
        )

    def restore_arp(self, victim_ip: str, gateway_ip: str, gateway_mac: str) -> str:
        """
        Sends a corrective ARP reply to the victim to restore the real gateway MAC.
        Only runs if DRY_RUN=false.
        """
        if not victim_ip or not gateway_ip or not gateway_mac:
            return "ERROR: victim_ip, gateway_ip, and gateway_mac are required"
        if Config.DRY_RUN:
            logger.info(
                "[DRY_RUN] Would send corrective ARP to %s: %s is at %s",
                victim_ip,
                gateway_ip,
                gateway_mac,
            )
            return f"DRY_RUN: corrective ARP to {victim_ip}"

        try:
            from scapy.all import ARP, Ether, sendp

            packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(
                op=2,
                pdst=victim_ip,
                hwdst="ff:ff:ff:ff:ff:ff",
                psrc=gateway_ip,
                hwsrc=gateway_mac,
            )
            sendp(packet, iface=Config.SNIFF_INTERFACE, verbose=False, count=5)
            return f"Corrective ARP sent to {victim_ip}"
        except Exception as exc:
            logger.exception("Corrective ARP failed")
            return f"ERROR: {exc}"

    @staticmethod
    def _combine_results(results, separator: str = " | ") -> str:
        message = separator.join(results)
        if "ERROR:" in message:
            return f"ERROR:{message}"
        return message

    def unblock_ip(self, ip: str, chain: str = "INPUT") -> str:
        command = ["iptables", "-D", chain, "-s", ip, "-j", "DROP"]
        if not self.victim_hosts:
            return self._run(["sudo", "-n"] + command)
        return " | ".join(
            f"{host}: {self._ssh_run(host, 'sudo ' + shlex.join(command))}"
            for host in self.victim_hosts
        )

    def _ssh_run(self, host: str, remote_command: str, success: str = "OK") -> str:
        if Config.DRY_RUN:
            logger.info("[DRY_RUN] Would run on %s: %s", host, remote_command)
            return f"DRY_RUN: {remote_command}"
        ssh_command = [
            "ssh",
            "-i", self.ssh_key,
            "-o", "StrictHostKeyChecking=no",
            "-o", "ConnectTimeout=5",
            "-o", "BatchMode=yes",
            f"{self.ssh_user}@{host}",
            remote_command,
        ]
        try:
            completed = subprocess.run(
                ssh_command,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if completed.returncode == 0:
                return success
            message = completed.stderr.strip() or "remote command failed"
            logger.error("Remote command failed on %s: %s", host, message)
            return f"ERROR:{message}"
        except subprocess.TimeoutExpired:
            return "ERROR:TIMEOUT"
        except Exception as exc:
            logger.exception("Remote command failed on %s", host)
            return f"ERROR:{exc}"

    def _run(self, command: List[str]) -> str:
        rendered = shlex.join(command)
        if Config.DRY_RUN:
            return f"DRY_RUN: {rendered}"
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if completed.returncode == 0:
                return "OK"
            return f"ERROR:{completed.stderr.strip() or 'iptables failed'}"
        except PermissionError:
            return "ERROR: Need root"
        except FileNotFoundError:
            return "ERROR: iptables not found"
        except subprocess.TimeoutExpired:
            return "ERROR: Timeout"

    @staticmethod
    def _rules_for_direction(ip: str, direction: str) -> List[Tuple[str, str]]:
        rules = []
        if direction in {"inbound", "both"}:
            rules.append(("INPUT", "-s"))
        if direction in {"outbound", "both"}:
            rules.append(("OUTPUT", "-d"))
        return rules

    @staticmethod
    def _iptables_command(
        chain: str, address_flag: str, ip: str, comment: str
    ) -> List[str]:
        return [
            "iptables", "-I", chain, "1", address_flag, ip, "-j", "DROP",
            "-m", "comment", "--comment", comment,
        ]
