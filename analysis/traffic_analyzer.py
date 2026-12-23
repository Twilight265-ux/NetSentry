import csv
from collections import Counter

CSV_FILE = "packets.csv"

total_packets = 0
protocol_count = Counter()
destination_ips = Counter()
destination_ports = Counter()

with open(CSV_FILE, "r") as file:
    reader = csv.DictReader(file)

    for packet in reader:
        total_packets += 1

        protocol_count[packet["Protocol"]] += 1
        destination_ips[packet["Destination IP"]] += 1

        port = packet["Destination Port"]

        if port != "N/A":
            destination_ports[port] += 1

print("=" * 50)
print("       NetSentry - Traffic Analysis")
print("=" * 50)

print(f"\nTotal packets analysed: {total_packets}")

print("\nProtocol Distribution:")

for protocol, count in protocol_count.items():
    print(f"{protocol}: {count}")

print("\nTop Destination IP Addresses:")

for ip, count in destination_ips.most_common(5):
    print(f"{ip}: {count} packets")

print("\nTop Destination Ports:")

for port, count in destination_ports.most_common(5):
    print(f"Port {port}: {count} packets")

print("\nTraffic analysis completed!")