from scapy.all import sniff, IP, TCP, UDP

# Function to process each captured packet
def process_packet(packet):
    # Check if the packet has an IP layer
    if packet.haslayer(IP):
        ip_layer = packet[IP]  # Extract IP layer
        src_ip = ip_layer.src  # Source IP
        dst_ip = ip_layer.dst  # Destination IP
        protocol = ip_layer.proto  # Protocol number (e.g., TCP=6, UDP=17)

        print(f"\n[+] Packet Captured:")
        print(f"    Source IP      : {src_ip}")
        print(f"    Destination IP : {dst_ip}")
        print(f"    Protocol       : {protocol}")

        # Check if it's TCP
        if packet.haslayer(TCP):
            tcp_layer = packet[TCP]
            print(f"    [TCP] Source Port      : {tcp_layer.sport}")
            print(f"    [TCP] Destination Port : {tcp_layer.dport}")

        # Check if it's UDP
        elif packet.haslayer(UDP):
            udp_layer = packet[UDP]
            print(f"    [UDP] Source Port      : {udp_layer.sport}")
            print(f"    [UDP] Destination Port : {udp_layer.dport}")

        # Print Raw Payload if available
        if packet.haslayer("Raw"):
            payload = packet["Raw"].load
            print(f"    Payload (Raw Data)     : {payload[:50]}")  # print only first 50 bytes


# Start sniffing packets (you may need to run as root/admin)
print("Starting packet sniffer... Press Ctrl+C to stop.")
sniff(prn=process_packet, count=10)  # Capture 10 packets then stop
