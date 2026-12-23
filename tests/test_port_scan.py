import csv
from datetime import datetime, timedelta

test_packets = []

start_time = datetime.now()

# Generate 10 simulated TCP SYN packets
for i, port in enumerate([21, 22, 23, 25, 53, 80, 110, 143, 443, 3389]):

    timestamp = (start_time + timedelta(seconds=i)).strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    test_packets.append([
        timestamp,
        "192.168.1.10",
        "192.168.1.20",
        "TCP",
        50000 + i,
        port,
        "S"
    ])

# Write simulated traffic into packets.csv
with open("packets.csv", "w", newline="") as file:

    writer = csv.writer(file)

    writer.writerow([
        "Timestamp",
        "Source IP",
        "Destination IP",
        "Protocol",
        "Source Port",
        "Destination Port",
        "TCP Flags"
    ])

    writer.writerows(test_packets)

print("10 simulated TCP SYN packets generated successfully!")