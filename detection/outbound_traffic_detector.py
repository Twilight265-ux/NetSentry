import csv
import sys
from pathlib import Path
from collections import defaultdict

# Project root
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from alerts.alert_manager import add_alert

CSV_FILE = BASE_DIR / "packets.csv"
TRAFFIC_THRESHOLD = 100

outbound_packets = defaultdict(int)

with open(CSV_FILE, "r") as file:
    reader = csv.DictReader(file)

    for packet in reader:
        source_ip = packet["Source IP"]
        destination_ip = packet["Destination IP"]

        if (
            source_ip.startswith("192.168.")
            and not destination_ip.startswith("192.168.")
        ):
            outbound_packets[source_ip] += 1

print("=" * 55)
print(" NetSentry - Outbound Traffic Detection")
print("=" * 55)

suspicious_activity = False

for source_ip, packet_count in outbound_packets.items():

    if packet_count >= TRAFFIC_THRESHOLD:

        suspicious_activity = True

        print("\nUNUSUAL OUTBOUND TRAFFIC DETECTED!")
        print(f"Source IP: {source_ip}")
        print(f"Outbound packets: {packet_count}")

        add_alert(
            event_type="HIGH_OUTBOUND_TRAFFIC",
            severity="MEDIUM",
            source_ip=source_ip,
            destination_ip="External Network",
            description=(
                f"{packet_count} outbound packets detected "
                f"from {source_ip}. Threshold: {TRAFFIC_THRESHOLD}."
            )
        )

if not suspicious_activity:
    print("\nNo unusual outbound traffic detected.")

print("\nAnalysis completed!")