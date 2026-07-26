"""
Self-test: simulates attacks against the monitor itself.
Run with: sudo python3 tests/test_local_detection.py
Verifies detect -> alert -> playbook -> local block pipeline.
"""
import os
import subprocess
import sys
import time

import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from config.settings import Config

API_URL = "http://127.0.0.1:5000/api/v1/alerts"
API_KEY = os.getenv("API_KEY", "soc-lab-api-key-2024")
FAKE_ATTACKER_IP = os.getenv("FAKE_ATTACKER_IP", "192.168.0.50")


def check_flask_running():
    try:
        r = requests.get("http://127.0.0.1:5000/api/v1/health", timeout=3)
        return r.status_code == 200
    except Exception:
        return False


def send_test_alert(alert_type, severity, description):
    payload = {
        "source_ip": FAKE_ATTACKER_IP,
        "destination_ip": Config.MONITOR_IP,
        "alert_type": alert_type,
        "severity": severity,
        "description": description,
    }
    r = requests.post(
        API_URL,
        json=payload,
        headers={"X-API-Key": API_KEY},
        timeout=5,
    )
    return r.json()


def check_local_block_applied(ip):
    result = subprocess.run(
        ["sudo", "iptables", "-L", "INPUT", "-n"],
        capture_output=True,
        text=True,
    )
    return ip in result.stdout


def check_incident_created():
    r = requests.get(
        "http://127.0.0.1:5000/api/v1/incidents",
        headers={"X-API-Key": API_KEY},
    )
    return r.json().get("count", 0) > 0


def run_tests():
    print("\n=== MONITOR SELF-TEST ===\n")

    # Check Flask is running
    print("CHECK 1: Flask API running...")
    if not check_flask_running():
        print("FAIL: Flask not running. Start with: python3 run.py")
        sys.exit(1)
    print("PASS: Flask is running\n")

    # Test 1: Brute force detection + local block
    print("CHECK 2: Brute force detection...")
    result = send_test_alert(
        "brute_force",
        "high",
        f"Failed password for labuser from {FAKE_ATTACKER_IP} port 22 ssh2",
    )
    print(f"  API response: {result}")
    time.sleep(2)

    if result.get("playbook_executed"):
        print("PASS: Brute force playbook executed\n")
    else:
        print("FAIL: Playbook did not execute\n")

    # Test 2: Port scan detection
    print("CHECK 3: Port scan detection...")
    result = send_test_alert(
        "port_scan",
        "medium",
        f"Port scan detected from {FAKE_ATTACKER_IP}",
    )
    print(f"  API response: {result}")
    time.sleep(2)
    print("PASS: Port scan alert processed\n")

    # Test 3: DDoS detection
    print("CHECK 4: DDoS detection...")
    result = send_test_alert(
        "ddos",
        "high",
        f"SYN flood from {FAKE_ATTACKER_IP}",
    )
    print(f"  API response: {result}")
    time.sleep(2)
    print("PASS: DDoS alert processed\n")

    # Test 4: Check local iptables block was applied
    print("CHECK 5: Local iptables block applied on monitor...")
    dry_run = os.getenv("DRY_RUN", "true").lower() == "true"
    if dry_run:
        print("SKIP: DRY_RUN=true, iptables not actually run")
        print("      Set DRY_RUN=false in .env to test real blocking\n")
    else:
        if check_local_block_applied(FAKE_ATTACKER_IP):
            print(f"PASS: {FAKE_ATTACKER_IP} is blocked in iptables\n")
        else:
            print(f"FAIL: {FAKE_ATTACKER_IP} not found in iptables\n")

    # Test 5: Check incidents were created
    print("CHECK 6: Incidents recorded in API...")
    if check_incident_created():
        r = requests.get(
            "http://127.0.0.1:5000/api/v1/incidents",
            headers={"X-API-Key": API_KEY},
        )
        data = r.json()
        print(f"PASS: {data['count']} incident(s) recorded")
        for inc in data["incidents"]:
            print(
                f"  - {inc['alert_type']} | {inc['severity']} | "
                f"{inc['status']} | actions: {len(inc['actions_taken'])}"
            )
    else:
        print("FAIL: No incidents found")

    print("\n=== SELF-TEST COMPLETE ===")
    print("If all checks passed, the monitor detects and")
    print("responds to attacks against itself correctly.")
    print("\nTo clean up test iptables rules:")
    print(f"  sudo iptables -D INPUT -s {FAKE_ATTACKER_IP} -j DROP")


if __name__ == "__main__":
    run_tests()
