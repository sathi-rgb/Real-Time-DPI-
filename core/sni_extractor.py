from scapy.all import *

def extract_sni(packet):

    try:

        if packet.haslayer(Raw):

            payload = bytes(packet[Raw].load)

            # Convert to readable text
            text = payload.decode(
                errors="ignore"
            ).lower()

            common_domains = [
                "youtube",
                "google",
                "facebook",
                "instagram",
                "netflix",
                "spotify",
                "github",
                "chatgpt",
                "openai",
                "discord"
            ]

            for domain in common_domains:

                if domain in text:

                    return domain

    except:
        pass

    return None