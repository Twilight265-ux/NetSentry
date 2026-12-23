import csv
import sys
from pathlib import Path
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta

# Project root and alert manager
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from alerts.alert_manager import add_alert

CSV_FILE = BASE_DIR / "packets.csv"

QUERY_THRESHOLD = 10
TIME_WINDOW = 60
DOMAIN_LENGTH_THRESHOLD = 50
SUBDOMAIN_THRESHOLD = 10

dns_queries = Counter()
dns_timestamps = defaultdict(deque)

# Read DNS traffic
with open(CSV_FILE, "r") as file:
    reader = csv.DictReader(file)

    for packet in reader:
        query = packet["DNS Query"]

        if query == "N/A":
            continue

        timestamp = datetime.strptime(
            packet["Timestamp"],
            "%Y-%m-%d %H:%M:%S"
        )

        dns_queries[query] += 1
        dns_timestamps[query].append(timestamp)

print("=" * 55)
print("       NetSentry - DNS Anomaly Detection")
print("=" * 55)

print("\nDNS Query Frequency:")

for domain, count in dns_queries.most_common():
    print(f"{domain}: {count} queries")

# DNS flooding detection
print("\nSuspicious DNS Activity:")

suspicious_activity = False

for domain, timestamps in dns_timestamps.items():

    timestamps = sorted(timestamps)
    recent_queries = deque()

    for timestamp in timestamps:
        recent_queries.append(timestamp)

        while (
            recent_queries
            and timestamp - recent_queries[0] > timedelta(seconds=TIME_WINDOW)
        ):
            recent_queries.popleft()

        if len(recent_queries) >= QUERY_THRESHOLD:

            print("\nPOTENTIAL DNS FLOODING DETECTED!")
            print(f"Domain: {domain}")
            print(f"Queries: {len(recent_queries)}")
            print(f"Time window: {TIME_WINDOW} seconds")

            add_alert(
                event_type="DNS_FLOODING",
                severity="MEDIUM",
                source_ip="Unknown",
                destination_ip="DNS Server",
                description=(
                    f"{len(recent_queries)} queries for {domain} "
                    f"within {TIME_WINDOW} seconds."
                )
            )

            suspicious_activity = True
            break

if not suspicious_activity:
    print("No excessive DNS query activity detected.")

# Long domain detection
print("\nLong Domain Detection:")

long_domains = []

for domain in dns_queries:
    if len(domain) >= DOMAIN_LENGTH_THRESHOLD:
        long_domains.append(domain)

if long_domains:
    for domain in long_domains:

        print(f"POTENTIAL SUSPICIOUS DOMAIN: {domain}")
        print(f"Domain length: {len(domain)} characters")

        add_alert(
            event_type="LONG_DNS_DOMAIN",
            severity="MEDIUM",
            source_ip="Unknown",
            destination_ip="DNS Server",
            description=(
                f"DNS query contains an unusually long domain: {domain}"
            )
        )
else:
    print("No unusually long domains detected.")

# Unique subdomain detection
print("\nUnique Subdomain Detection:")

domain_groups = defaultdict(set)

for domain in dns_queries:
    parts = domain.split(".")

    if len(parts) > 2:
        parent_domain = ".".join(parts[-2:])
        domain_groups[parent_domain].add(domain)

for parent_domain, subdomains in domain_groups.items():

    if len(subdomains) >= SUBDOMAIN_THRESHOLD:

        print("\nPOTENTIAL DNS TUNNELLING ACTIVITY!")
        print(f"Parent domain: {parent_domain}")
        print(f"Unique subdomains: {len(subdomains)}")

        add_alert(
            event_type="POTENTIAL_DNS_TUNNELLING",
            severity="HIGH",
            source_ip="Unknown",
            destination_ip="DNS Server",
            description=(
                f"{len(subdomains)} unique subdomains detected "
                f"under {parent_domain}."
            )
        )

    else:
        print(f"{parent_domain}: {len(subdomains)} unique subdomains")

print("\nDNS analysis completed!")