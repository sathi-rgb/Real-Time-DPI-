from scapy.packet import Raw


def detect_http_host(packet):

    try:

        if packet.haslayer(Raw):

            payload = packet[Raw].load.decode(errors="ignore")

            if "Host:" in payload:

                for line in payload.split("\r\n"):

                    if line.startswith("Host:"):

                        return line.split(":")[1].strip()

    except:
        pass

    return None