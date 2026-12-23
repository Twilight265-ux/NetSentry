import psutil
import socket

print("=" * 50)
print("          NetSentry - Network Interface Monitor")
print("=" * 50)

interfaces = psutil.net_if_addrs()

for interface, addresses in interfaces.items():
    print(f"\nInterface: {interface}")

    for address in addresses:
        if address.family == socket.AF_INET:
            print(f"IPv4 Address: {address.address}")

        elif address.family == socket.AF_INET6:
            print(f"IPv6 Address: {address.address}")

        elif address.family == psutil.AF_LINK:
            print(f"MAC Address: {address.address}")