from scapy.all import *
from scapy.layers.inet6 import _ICMPv6

total_packets = 0
total_length = 0
IPv4_packets = 0
IPv6_packets = 0
TCP_packets = 0
UDP_packets = 0
ICMP_packets = 0
Unknown_packets = 0

ip_stats = {}

for packet in PcapReader(r'C:\Users\bartv\OneDrive\Cyber Project\pcap.pcapng'):

    total_packets += 1
    length = len(packet)
    total_length += length

    if packet.haslayer(IP):
        ip_layer = packet[IP]
        IPv4_packets += 1
        version = "IPv4"

    elif packet.haslayer(IPv6):
        ip_layer = packet[IPv6]
        IPv6_packets += 1
        version = "IPv6"

    else:
        continue

    src = ip_layer.src
    dst = ip_layer.dst

    if src in ip_stats:
        ip_stats[src]["packets"] += 1
        ip_stats[src]["bytes"] += length

    else:
        ip_stats[src] = {
            "packets": 1,
            "bytes": length,
            "ports": set()  # NEW
        }

    src_port = "N/A"
    dst_port = "N/A"

    if packet.haslayer(ICMP):
        protocol = "ICMP"
        ICMP_packets += 1

    elif packet.haslayer(_ICMPv6, _subclass=True):
        protocol = "ICMPv6"
        ICMP_packets += 1

    elif packet.haslayer(TCP):
        protocol = "TCP"
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
        TCP_packets += 1

    elif packet.haslayer(UDP):
        protocol = "UDP"
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport
        UDP_packets += 1

    else:
        protocol = "Unknown"
        Unknown_packets += 1

    if protocol == "TCP" or protocol == "UDP":
        ip_stats[src]["ports"].add(dst_port)

    print(f"{src} -> {dst} | {version} | {protocol} | "
          f"{src_port} -> {dst_port} | {length} bytes")

print(f"Total packets: {total_packets}")
print(f"Total bytes: {total_length}")
print(f"Total IPv4: {IPv4_packets}")
print(f"Total IPv6: {IPv6_packets}")
print(f"Total TCP: {TCP_packets}")
print(f"Total UDP: {UDP_packets}")
print(f"Total ICMP/ICMPv6: {ICMP_packets}")
print(f"Total unknown: {Unknown_packets}")
print(f"Non-IP packets: {total_packets - IPv4_packets - IPv6_packets}")

for ip, stats in ip_stats.items():
    average = stats["bytes"] / stats["packets"]

    print(f"\nIP address: {ip}")
    print(f"Packets: {stats['packets']}")
    print(f"Bytes: {stats['bytes']}")
    print(f"Average packet size: {average:.2f} bytes")

    print(f"Unique ports: {len(stats['ports'])}")
    print(f"Destination ports: {sorted(stats['ports'])}")


assert sum(stats["packets"] for stats in ip_stats.values()) == IPv4_packets + IPv6_packets