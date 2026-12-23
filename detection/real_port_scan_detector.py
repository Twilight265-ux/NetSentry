import pandas as pd
from pathlib import Path
from collections import defaultdict

BASE_DIR = Path(__file__).resolve().parent.parent
CSV_FILE = BASE_DIR / "actual_packets.csv"

PORT_THRESHOLD = 10

df = pd.read_csv(CSV_FILE)

connection_data = defaultdict(set)

for _, packet in df.iterrows():

    if packet["Protocol"] != "TCP":
        continue

    flags = str(packet["TCP Flags"])

    # SYN without ACK indicates a connection attempt
    if "S" not in flags or "A" in flags:
        continue

    source = packet["Source IP"]
    destination = packet["Destination IP"]
    port = packet["Destination Port"]

    connection_data[(source, destination)].add(port)

print("=" * 55)
print(" NetSentry - Real Traffic Port Scan Detection")
print("=" * 55)

detected = False

for (source, destination), ports in connection_data.items():

    if len(ports) >= PORT_THRESHOLD:
        detected = True

        print("\nPOTENTIAL PORT SCANNING DETECTED!")
        print(f"Source IP: {source}")
        print(f"Destination IP: {destination}")
        print(f"Unique destination ports: {len(ports)}")

if not detected:
    print("\nNo potential port scanning detected.")
    print("No source contacted 10 or more unique ports.")

print("\nReal traffic detection completed!")