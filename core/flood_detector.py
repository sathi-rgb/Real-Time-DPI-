# core/flood_detector.py

from collections import defaultdict

packet_counter = defaultdict(int)


def detect_flood(src_ip):

    packet_counter[src_ip] += 1

    if packet_counter[src_ip] > 100:
        return True

    return False