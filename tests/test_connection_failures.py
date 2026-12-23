import csv
from datetime import datetime, timedelta

test_packets = []
start_time = datetime.now()

for i in range(7):
    timestamp = (
        start_time + timedelta(seconds=i)
    ).strftime("%Y-%m-%d %H:%M:%S")

    test_packets.append([
        timestamp,
        "192.168.1.10",
        "192.168.1.20",
        "TCP",
        50000 + i,
        443,
        "R"
    ])

with open("packets.csv", "w", newline="") as file:
    writer = csv.writer(file)

    writer.writerow([
        "Timestamp",
        "Source IP",
        "Destination IP",
        "Protocol",
        "Source Port",
        "Destination Port",
        "TCP Flags",
        "DNS Query"
    ])

    writer.writerows(test_packets)

print("7 simulated TCP reset packets generated successfully!")
