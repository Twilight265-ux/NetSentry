import csv

test_packets = []

for i in range(120):
    test_packets.append([
        "2026-12-23 02:00:00",
        "192.168.1.10",
        "8.8.8.8",
        "UDP",
        50000 + i,
        53,
        "N/A",
        "google.com"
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

print("120 simulated outbound packets generated successfully!")