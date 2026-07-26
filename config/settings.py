import os
from pathlib import Path

try:
    from dotenv import load_dotenv
except ImportError:
    load_dotenv = None


BASE_DIR = Path(__file__).resolve().parent.parent
if load_dotenv:
    load_dotenv(BASE_DIR / ".env")


def _bool_env(name: str, default: str = "true") -> bool:
    return os.getenv(name, default).strip().lower() in {"1", "true", "yes", "on"}


def _path_env(name: str, default: str) -> str:
    value = os.getenv(name, default)
    path = Path(value)
    return str(path if path.is_absolute() else BASE_DIR / path)


def _csv_env(name: str, default: str) -> tuple[str, ...]:
    return tuple(
        value.strip() for value in os.getenv(name, default).split(",") if value.strip()
    )


class Config:
    SECRET_KEY = os.getenv("SECRET_KEY", "change-this-in-production")
    API_KEY = os.getenv("API_KEY", "dev-key-replace-me")
    DRY_RUN = _bool_env("DRY_RUN")
    DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///incidents.db")
    REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")
    SMTP_HOST = os.getenv("SMTP_HOST", "localhost")
    SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
    SMTP_USER = os.getenv("SMTP_USER", "")
    SMTP_PASS = os.getenv("SMTP_PASS", "")
    ALERT_EMAIL = os.getenv("ALERT_EMAIL", "soc@company.com")
    PLAYBOOK_DIR = _path_env("PLAYBOOK_DIR", "playbooks")
    REPORT_DIR = _path_env("REPORT_DIR", "reports")
    PCAP_DIR = os.getenv("PCAP_DIR", "/tmp/captures/")
    SYSLOG_PORT = int(os.getenv("SYSLOG_PORT", "5514"))
    SNIFF_INTERFACE = os.getenv("SNIFF_INTERFACE", "enp0s3")
    MONITOR_IP = os.getenv("MONITOR_IP", "10.10.10.10")
    GATEWAY_IP = os.getenv("GATEWAY_IP", "")
    GATEWAY_MAC = os.getenv("GATEWAY_MAC", "")
    CORRELATION_WINDOW_SECONDS = int(
        os.getenv("CORRELATION_WINDOW_SECONDS", "300")
    )
    DEDUP_WINDOW_SECONDS = int(os.getenv("DEDUP_WINDOW_SECONDS", "60"))
    LOCAL_NETWORK_PREFIX = os.getenv("LOCAL_NETWORK_PREFIX", "10.10.10.")
    VICTIM_HOSTS = _csv_env("VICTIM_HOSTS", "")
    VICTIM_SSH_USER = os.getenv("VICTIM_SSH_USER", "socagent")
    VICTIM_SSH_KEY = os.getenv(
        "VICTIM_SSH_KEY", "/home/akash/.ssh/soc_monitor_key"
    )
    PROTECTED_HOSTS = frozenset(
        _csv_env("PROTECTED_HOSTS", "")
    )
    API_URL = os.getenv("API_URL", "http://127.0.0.1:5000/api/v1/alerts")

    SYN_FLOOD_THRESHOLD = int(os.getenv("SYN_FLOOD_THRESHOLD", "100"))
    SYN_FLOOD_WINDOW_SECONDS = int(os.getenv("SYN_FLOOD_WINDOW_SECONDS", "30"))
    UDP_FLOOD_THRESHOLD = int(os.getenv("UDP_FLOOD_THRESHOLD", "500"))
    UDP_FLOOD_WINDOW_SECONDS = int(os.getenv("UDP_FLOOD_WINDOW_SECONDS", "10"))
    PORT_SCAN_THRESHOLD = int(os.getenv("PORT_SCAN_THRESHOLD", "15"))
    PORT_SCAN_WINDOW_SECONDS = int(os.getenv("PORT_SCAN_WINDOW_SECONDS", "30"))
    EXFIL_THRESHOLD_MB = float(os.getenv("EXFIL_THRESHOLD_MB", "10"))
    EXFIL_WINDOW_SECONDS = int(os.getenv("EXFIL_WINDOW_SECONDS", "60"))
    LEGITIMATE_DNS_SERVERS = [
        server.strip()
        for server in os.getenv(
            "LEGITIMATE_DNS_SERVERS",
            "8.8.8.8,8.8.4.4,1.1.1.1",
        ).split(",")
        if server.strip()
    ]
    DNS_SPOOF_TTL_THRESHOLD = int(os.getenv("DNS_SPOOF_TTL_THRESHOLD", "10"))
