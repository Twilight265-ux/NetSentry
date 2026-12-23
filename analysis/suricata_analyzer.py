import json
import sys
from pathlib import Path
from collections import Counter

# Project root
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from alerts.alert_manager import add_alert

LOG_FILE = BASE_DIR / "suricata_logs" / "eve.json"

total_alerts = 0
alert_signatures = Counter()
alert_severity = Counter()

print("=" * 60)
print("       NetSentry - Suricata Alert Analyzer")
print("=" * 60)

with open(LOG_FILE, "r") as file:

    for line in file:

        if not line.strip():
            continue

        event = json.loads(line)

        if event.get("event_type") != "alert":
            continue

        total_alerts += 1

        alert = event["alert"]

        signature = alert.get("signature", "Unknown")
        severity = alert.get("severity", "Unknown")

        source_ip = event.get("src_ip", "Unknown")
        destination_ip = event.get("dest_ip", "Unknown")
        destination_port = event.get("dest_port", "Unknown")
        protocol = event.get("proto", "Unknown")

        alert_signatures[signature] += 1
        alert_severity[severity] += 1

        print("\nSECURITY ALERT")
        print(f"Signature: {signature}")
        print(f"Severity: {severity}")
        print(f"Source IP: {source_ip}")
        print(f"Destination IP: {destination_ip}")
        print(f"Destination Port: {destination_port}")
        print(f"Protocol: {protocol}")

        # Convert Suricata severity to our central severity labels.
        if str(severity) == "1":
            central_severity = "HIGH"
        elif str(severity) == "2":
            central_severity = "MEDIUM"
        else:
            central_severity = "LOW"

        add_alert(
            event_type="SURICATA_IDS_ALERT",
            severity=central_severity,
            source_ip=source_ip,
            destination_ip=destination_ip,
            description=(
                f"Suricata signature: {signature}. "
                f"Destination port: {destination_port}. "
                f"Protocol: {protocol}."
            )
        )

print("\n" + "=" * 60)
print("ALERT SUMMARY")
print("=" * 60)

print(f"Total alerts: {total_alerts}")

print("\nAlerts by signature:")

for signature, count in alert_signatures.items():
    print(f"{signature}: {count}")

print("\nAlerts by severity:")

for severity, count in alert_severity.items():
    print(f"Severity {severity}: {count}")

print("\nSuricata analysis completed!")