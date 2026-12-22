from scapy.all import rdpcap


packets = rdpcap("capture.pcap")

# Print a summary of the first five packets
for p in packets[:5]:
    print(p.summary())