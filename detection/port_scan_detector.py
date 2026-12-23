import csv
import sys
from pathlib import Path
from collections import defaultdict
from datetime import datetime, timedelta

# Make project root available for imports
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from alerts.alert_manager import add_alert

CSV_FILE = BASE_DIR / "packets.csv"
PORT_THRESHOLD = 10
TIME_WINDOW = 60

connection_data = defaultdict(list)

with open(CSV_FILE, "r") as file:
    reader = csv.DictReader(file)

    for packet in reader:
        if packet["Protocol"] != "TCP":
            continue

        flags = packet["TCP Flags"]

        if "S" not in flags or "A" in flags:
            continue

        source_ip = packet["Source IP"]
        destination_ip = packet["Destination IP"]
        destination_port = packet["Destination Port"]

        if destination_port == "N/A":
            continue

        timestamp = datetime.strptime(
            packet["Timestamp"],
            "%Y-%m-%d %H:%M:%S"
        )

        key = (source_ip, destination_ip)
        connection_data[key].append((timestamp, destination_port))

print("=" * 55)
print("       NetSentry - Advanced Port Scan Detection")
print("=" * 55)

suspicious_activity = False

for (source, destination), attempts in connection_data.items():

    for timestamp, port in attempts:

        start_time = timestamp - timedelta(seconds=TIME_WINDOW)

        recent_ports = {
            attempt_port
            for attempt_time, attempt_port in attempts
            if start_time <= attempt_time <= timestamp
        }

        if len(recent_ports) >= PORT_THRESHOLD:

            suspicious_activity = True

            print("\nPOTENTIAL PORT SCANNING DETECTED!")
            print(f"Source IP: {source}")
            print(f"Destination IP: {destination}")
            print(f"Unique ports: {len(recent_ports)}")
            print(f"Time window: {TIME_WINDOW} seconds")

            add_alert(
                event_type="PORT_SCAN",
                severity="HIGH",
                source_ip=source,
                destination_ip=destination,
                description=(
                    f"{len(recent_ports)} unique destination ports "
                    f"contacted within {TIME_WINDOW} seconds."
                )
            )

            break

if not suspicious_activity:
    print("\nNo potential port scanning detected.")

print("\nDetection analysis completed!")