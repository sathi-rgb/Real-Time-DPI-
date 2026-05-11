from scapy.layers.inet import IP, TCP, UDP


def parse_packet(packet):

    if not packet.haslayer(IP):
        return None

    protocol = "OTHER"
    src_port = 0
    dst_port = 0

    if packet.haslayer(TCP):
        protocol = "TCP"
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport

    elif packet.haslayer(UDP):
        protocol = "UDP"
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport

    return {
        "src_ip": packet[IP].src,
        "dst_ip": packet[IP].dst,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol
    }