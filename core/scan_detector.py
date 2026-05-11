# core/scan_detector.py

from collections import defaultdict

scan_tracker = defaultdict(set)


def detect_port_scan(src_ip, dst_port):

    scan_tracker[src_ip].add(dst_port)

    if len(scan_tracker[src_ip]) > 15:
        return True

    return False