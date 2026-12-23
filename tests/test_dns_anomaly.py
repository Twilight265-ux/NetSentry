import csv
from datetime import datetime, timedelta

test_packets = []
start_time = datetime.now()

for i in range(15):
    timestamp = (
        start_time + timedelta(seconds=i)
    ).strftime("%Y-%m-%d %H:%M:%S")

    test_packets.append([
        timestamp,
        "192.168.1.10",
        "192.168.1.1",
        "UDP",
        45000 + i,
        53,
        "N/A",
        "suspicious-test.example.com"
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

print("15 simulated DNS queries generated successfully!")