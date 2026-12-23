import psutil
import time

print("=" * 50)
print("       NetSentry - Live Network Monitor")
print("=" * 50)

previous = psutil.net_io_counters(pernic=True)

try:
    while True:
        time.sleep(1)

        current = psutil.net_io_counters(pernic=True)

        print("\n--- Network Activity ---")

        for interface, stats in current.items():

            if interface not in previous:
                continue

            old_stats = previous[interface]

            sent = stats.bytes_sent - old_stats.bytes_sent
            received = stats.bytes_recv - old_stats.bytes_recv

            print(f"\nInterface: {interface}")
            print(f"Upload: {sent} bytes/sec")
            print(f"Download: {received} bytes/sec")

        previous = current

except KeyboardInterrupt:
    print("\nNetSentry monitoring stopped.")