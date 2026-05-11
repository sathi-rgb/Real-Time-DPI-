from collections import defaultdict

flows = defaultdict(lambda: {
    "packets": 0,
    "bytes": 0
})


def update_flow(packet_info, packet_size):

    key = (
        packet_info["src_ip"],
        packet_info["dst_ip"],
        packet_info["src_port"],
        packet_info["dst_port"],
        packet_info["protocol"]
    )

    flows[key]["packets"] += 1
    flows[key]["bytes"] += packet_size