from scapy.layers.tls.all import TLSClientHello


def extract_sni(packet):

    try:

        if packet.haslayer(TLSClientHello):

            tls_layer = packet[TLSClientHello]

            if hasattr(tls_layer, "ext"):

                for ext in tls_layer.ext:

                    if hasattr(ext, "servernames"):

                        for server in ext.servernames:

                            return server.servername.decode()

    except:
        pass

    return None