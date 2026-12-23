import csv
import sys
from pathlib import Path
from collections import defaultdict

# Project root
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from alerts.alert_manager import add_alert

CSV_FILE = BASE_DIR / "packets.csv"
FAILURE_THRESHOLD = 5

connection_attempts = defaultdict(int)

with open(CSV_FILE, "r") as file:
    reader = csv.DictReader(file)

    for packet in reader:
        if packet["Protocol"] != "TCP":
            continue

        flags = packet["TCP Flags"]

        # Identify TCP reset packets
        if "R" in flags:
            source_ip = packet["Source IP"]
            destination_ip = packet["Destination IP"]

            key = (source_ip, destination_ip)
            connection_attempts[key] += 1

print("=" * 55)
print(" NetSentry - Connection Failure Detection")
print("=" * 55)

suspicious_activity = False

for (source, destination), failures in connection_attempts.items():

    if failures >= FAILURE_THRESHOLD:
        suspicious_activity = True

        print("\nREPEATED CONNECTION FAILURES DETECTED!")
        print(f"Source IP: {source}")
        print(f"Destination IP: {destination}")
        print(f"Reset packets: {failures}")

        add_alert(
            event_type="REPEATED_TCP_RESETS",
            severity="MEDIUM",
            source_ip=source,
            destination_ip=destination,
            description=(
                f"{failures} TCP reset packets detected "
                f"between the source and destination."
            )
        )

if not suspicious_activity:
    print("\nNo repeated TCP reset patterns detected.")

print("\nAnalysis completed!")