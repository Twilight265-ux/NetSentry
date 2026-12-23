import csv
import sys
from pathlib import Path
from collections import Counter, defaultdict

# Project root
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from alerts.alert_manager import add_alert

LOG_FILE = BASE_DIR / "zeek_logs" / "conn.log"

FAILURE_THRESHOLD = 5

total_connections = 0
source_ips = set()
destination_ips = set()
destination_ports = Counter()
connection_states = Counter()

# Track unsuccessful connections by source and destination
failed_connections = defaultdict(int)

print("=" * 60)
print("       NetSentry - Zeek Traffic Intelligence")
print("=" * 60)

with open(LOG_FILE, "r") as file:

    fields = None

    for line in file:
        if line.startswith("#fields"):
            fields = line.strip().split("\t")[1:]
            break

    if fields is None:
        raise ValueError("Zeek log fields not found.")

    reader = csv.DictReader(
        (line for line in file if not line.startswith("#")),
        fieldnames=fields,
        delimiter="\t"
    )

    for connection in reader:

        total_connections += 1

        source_ip = connection["id.orig_h"]
        destination_ip = connection["id.resp_h"]
        destination_port = connection["id.resp_p"]
        state = connection["conn_state"]

        source_ips.add(source_ip)
        destination_ips.add(destination_ip)

        destination_ports[destination_port] += 1
        connection_states[state] += 1

        # REJ = connection rejected
        # S0 = connection attempt seen, no reply observed
        if state in ["REJ", "S0"]:
            key = (source_ip, destination_ip)
            failed_connections[key] += 1

print("\nTRAFFIC SUMMARY")
print("-" * 60)

print(f"Total connections: {total_connections}")
print(f"Unique source IPs: {len(source_ips)}")
print(f"Unique destination IPs: {len(destination_ips)}")

print("\nTOP DESTINATION PORTS")

for port, count in destination_ports.most_common(5):
    print(f"Port {port}: {count} connections")

print("\nCONNECTION STATES")

for state, count in connection_states.items():
    print(f"{state}: {count}")

# Central alert generation
print("\nZEek SECURITY ANALYSIS")

suspicious_activity = False

for (source, destination), failures in failed_connections.items():

    if failures >= FAILURE_THRESHOLD:

        suspicious_activity = True

        print("\nREPEATED UNSUCCESSFUL CONNECTIONS DETECTED!")
        print(f"Source IP: {source}")
        print(f"Destination IP: {destination}")
        print(f"Unsuccessful connections: {failures}")

        add_alert(
            event_type="REPEATED_UNSUCCESSFUL_CONNECTIONS",
            severity="MEDIUM",
            source_ip=source,
            destination_ip=destination,
            description=(
                f"Zeek recorded {failures} REJ/S0 connection states "
                f"between these IP addresses."
            )
        )

if not suspicious_activity:
    print("No repeated unsuccessful connection patterns detected.")

print("\nZeek traffic analysis completed!")