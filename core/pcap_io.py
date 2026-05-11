from scapy.all import rdpcap


class PcapReader:

    def __init__(self, filename):
        self.filename = filename

    def read_packets(self):
        packets = rdpcap(self.filename)
        return packets