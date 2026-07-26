#!/bin/bash
# Automated MITM detection demo helper
# Run on MONITOR machine during demo

set -u

echo "=== MITM Detection Demo ==="
echo ""
echo "PHASE 1: Verify clean ARP state"
echo "Current ARP table:"
arp -n
echo ""
echo "PHASE 2: Monitoring is active"
curl -s http://127.0.0.1:5000/api/v1/health | python3 -m json.tool
echo ""
echo "PHASE 3: Watching for ARP spoofing incidents..."
echo "Start the attack on the attacker machine now."
echo "Watching incidents endpoint..."
echo ""

PREV_COUNT=0
while true; do
    RESULT=$(curl -s http://127.0.0.1:5000/api/v1/incidents \
        -H "X-API-Key: soc-lab-api-key-2024")
    COUNT=$(echo "$RESULT" | python3 -c "
import sys, json
data = json.load(sys.stdin)
arp_incidents = [i for i in data.get('incidents', [])
                 if i.get('alert_type') == 'arp_spoofing']
print(len(arp_incidents))
")
    if [ "$COUNT" -gt "$PREV_COUNT" ]; then
        echo ""
        echo "!!! ARP SPOOFING DETECTED !!!"
        echo "New MITM incident created at $(date)"
        echo "Checking iptables for block..."
        sudo iptables -L INPUT -n | grep DROP
        echo ""
        echo "Checking victim ARP table has been corrected..."
        ssh -i /home/akash/.ssh/soc_monitor_key \
            socagent@10.10.10.21 "arp -n" 2>/dev/null
        PREV_COUNT=$COUNT
    fi
    sleep 2
done
