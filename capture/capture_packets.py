
from scapy.all import sniff, IP, TCP, UDP, DNS, DNSQR
import csv
from datetime import datetime

CSV_FILE = "actual_packets.csv"
CAPTURE_DURATION = 60

packet_number = 0

# Create CSV file and write headers
with open(CSV_FILE, "w", newline="") as file:
    writer = csv.writer(file)
    writer.writerow([
        "Timestamp",
        "Source IP",
        "Destination IP",
        "Protocol",
        "Source Port",
        "Destination Port",
        "TCP Flags",
        "DNS Message Type",
        "DNS Query"
    ])


def inspect_packet(packet):
    global packet_number

    if IP not in packet:
        return

    packet_number += 1

    source_ip = packet[IP].src
    destination_ip = packet[IP].dst

    protocol = "Other"
    source_port = "N/A"
    destination_port = "N/A"
    tcp_flags = "N/A"
    dns_message_type = "N/A"
    dns_query = "N/A"

    if TCP in packet:
        protocol = "TCP"
        source_port = packet[TCP].sport
        destination_port = packet[TCP].dport
        tcp_flags = str(packet[TCP].flags)

    elif UDP in packet:
        protocol = "UDP"
        source_port = packet[UDP].sport
        destination_port = packet[UDP].dport

    elif packet[IP].proto == 1:
        protocol = "ICMP"

    # Identify DNS requests and responses
    if DNS in packet:
        if packet[DNS].qr == 0:
            dns_message_type = "QUERY"
        else:
            dns_message_type = "RESPONSE"

        if DNSQR in packet:
            query = packet[DNSQR].qname

            if isinstance(query, bytes):
                dns_query = query.decode(
                    "utf-8",
                    errors="replace"
                ).rstrip(".")

    timestamp = datetime.now().isoformat(timespec="seconds")

    packet_data = [
        timestamp,
        source_ip,
        destination_ip,
        protocol,
        source_port,
        destination_port,
        tcp_flags,
        dns_message_type,
        dns_query
    ]

    with open(CSV_FILE, "a", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(packet_data)

    print(
        f"Packet {packet_number}: "
        f"{source_ip} -> {destination_ip} | "
        f"{protocol} | DNS: {dns_message_type}"
    )


print("=" * 60)
print("       NetSentry - Timed Network Packet Collector")
print("=" * 60)

print(f"\nMonitoring interface: eth0")
print(f"Capture duration: {CAPTURE_DURATION} seconds")
print("\nCapture started. Generate some network activity!")

sniff(
    iface="eth0",
    filter="ip",
    timeout=CAPTURE_DURATION,
    prn=inspect_packet,
    store=False
)

print("\n" + "=" * 60)
print("CAPTURE SUMMARY")
print("=" * 60)

print(f"Packets recorded: {packet_number}")
print(f"Results saved to: {CSV_FILE}")
print("\nPacket collection completed!")
