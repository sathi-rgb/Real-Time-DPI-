from scapy.all import AsyncSniffer
from collections import defaultdict, deque
import time
import os
from datetime import datetime

from core.parser import parse_packet
from core.flow import update_flow, flows
from core.sni_detector import extract_sni
from core.http_detector import detect_http_host
from core.malware_detector import detect_malware
from core.rule_engine import RuleEngine
from core.app_mapper import get_app_from_ip

# ============================================================
# REAL-TIME DPI / NIDS ENGINE
# ============================================================

print("=" * 70)
print("           REAL-TIME DPI / NIDS ENGINE")
print("=" * 70)

print("\n[INFO] Starting live packet capture...\n")

# ============================================================
# GLOBAL STATS
# ============================================================

tcp_count = 0
udp_count = 0
icmp_count = 0

packet_counter = 0

allowed_packets = 0
blocked_packets = 0

detected_apps = defaultdict(int)

threat_logs = deque(maxlen=10)

blocked_flows = set()

rules = RuleEngine()

start_time = time.time()

# ============================================================
# DASHBOARD
# ============================================================

def print_dashboard():

    runtime = int(time.time() - start_time)

    print("=" * 70)
    print("                  LIVE DPI DASHBOARD")
    print("=" * 70)

    print(f"Runtime            : {runtime} sec")
    print(f"Packets Captured   : {packet_counter}")

    print(f"TCP Packets        : {tcp_count}")
    print(f"UDP Packets        : {udp_count}")
    print(f"ICMP Packets       : {icmp_count}")

    print(f"Active Flows       : {len(flows)}")

    print(f"Allowed Packets    : {allowed_packets}")
    print(f"Blocked Packets    : {blocked_packets}")

    print("\nTOP DETECTED APPLICATIONS\n")

    if detected_apps:

        sorted_apps = sorted(
            detected_apps.items(),
            key=lambda x: x[1],
            reverse=True
        )

        for app, count in sorted_apps[:10]:
            print(f"{app}: {count}")

    else:
        print("No applications detected")

    print("\nRECENT THREATS\n")

    if threat_logs:

        for threat in threat_logs:

            print(
                f"[{threat['type']}] "
                f"{threat.get('src', '')} "
                f"-> "
                f"{threat.get('dst', '')}"
            )

    else:
        print("No threats detected")

    print("=" * 70)

# ============================================================
# PACKET PROCESSOR
# ============================================================

def process_packet(packet):

    global tcp_count
    global udp_count
    global icmp_count
    global packet_counter
    global allowed_packets
    global blocked_packets

    try:

        packet_info = parse_packet(packet)

        if not packet_info:
            return

        packet_counter += 1

        src_ip = packet_info["src_ip"]
        dst_ip = packet_info["dst_ip"]

        src_port = packet_info["src_port"]
        dst_port = packet_info["dst_port"]

        protocol = packet_info["protocol"]

        packet_size = len(packet)

        # ====================================================
        # PROTOCOL STATS
        # ====================================================

        if protocol == "TCP":
            tcp_count += 1

        elif protocol == "UDP":
            udp_count += 1

        elif protocol == "ICMP":
            icmp_count += 1

        # ====================================================
        # FLOW TRACKING
        # ====================================================

        update_flow(packet_info, packet_size)

        flow_key = (
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            protocol
        )

        flow_data = flows[flow_key]

        # ====================================================
        # HIGH BANDWIDTH DETECTION
        # ====================================================

        if flow_data["bytes"] > 200000:

            threat_logs.append({
                "type": "HIGH_BANDWIDTH",
                "src": src_ip,
                "dst": dst_ip
            })

        # ====================================================
        # APP DETECTION
        # ====================================================

        app = get_app_from_ip(dst_ip)

        if app:
            detected_apps[app] += 1

        # ====================================================
        # TLS SNI DETECTION
        # ====================================================

        sni = extract_sni(packet)

        if sni:

            detected_apps[f"SNI:{sni}"] += 1

        # ====================================================
        # HTTP HOST DETECTION
        # ====================================================

        host = detect_http_host(packet)

        if host:

            detected_apps[f"HTTP:{host}"] += 1

        # ====================================================
        # RULE ENGINE
        # ====================================================

        blocked = False

        if rules.is_blocked_ip(src_ip):

            blocked = True

            threat_logs.append({
                "type": "BLOCKED_IP",
                "src": src_ip,
                "dst": dst_ip
            })

        if sni and rules.is_blocked_domain(sni):

            blocked = True

            threat_logs.append({
                "type": "BLOCKED_DOMAIN",
                "src": src_ip,
                "dst": dst_ip
            })

        # ====================================================
        # MALWARE DETECTION
        # ====================================================

        malware = detect_malware(packet)

        if malware:

            blocked = True

            threat_logs.append({
                "type": "MALWARE",
                "src": src_ip,
                "dst": dst_ip
            })

        # ====================================================
        # FINAL ACTION
        # ====================================================

        if blocked:

            blocked_packets += 1
            blocked_flows.add(flow_key)

        else:

            allowed_packets += 1

    except Exception:
        pass

# ============================================================
# START SNIFFER
# ============================================================

sniffer = AsyncSniffer(
    prn=process_packet,
    store=False
)

sniffer.start()

print("[INFO] Capture running...")
print("[INFO] Press CTRL + C to stop.\n")

# ============================================================
# LIVE DASHBOARD LOOP
# ============================================================

try:

    while True:

        os.system("cls")

        print_dashboard()

        time.sleep(1)

except KeyboardInterrupt:

    print("\n[INFO] Stopping capture...")

    sniffer.stop()

# ============================================================
# FINAL REPORT
# ============================================================

runtime = int(time.time() - start_time)

print("\n" + "=" * 70)
print("FINAL DPI / NIDS REPORT")
print("=" * 70)

print(f"Runtime            : {runtime} sec")
print(f"Total Packets      : {packet_counter}")

print(f"TCP Packets        : {tcp_count}")
print(f"UDP Packets        : {udp_count}")
print(f"ICMP Packets       : {icmp_count}")

print(f"Total Flows        : {len(flows)}")

print(f"Allowed Packets    : {allowed_packets}")
print(f"Blocked Packets    : {blocked_packets}")

# ============================================================
# SAVE LOGS
# ============================================================

os.makedirs("logs", exist_ok=True)

timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

report_path = f"logs/dpi_report_{timestamp}.txt"

with open(report_path, "w") as f:

    f.write("REAL-TIME DPI / NIDS REPORT\n")
    f.write("=" * 50 + "\n\n")

    f.write(f"Runtime: {runtime} sec\n")
    f.write(f"Total Packets: {packet_counter}\n")

    f.write(f"TCP Packets: {tcp_count}\n")
    f.write(f"UDP Packets: {udp_count}\n")
    f.write(f"ICMP Packets: {icmp_count}\n")

    f.write(f"Total Flows: {len(flows)}\n")

    f.write(f"Allowed Packets: {allowed_packets}\n")
    f.write(f"Blocked Packets: {blocked_packets}\n\n")

    f.write("Detected Applications:\n")

    sorted_apps = sorted(
        detected_apps.items(),
        key=lambda x: x[1],
        reverse=True
    )

    for app, count in sorted_apps:

        f.write(f"{app}: {count}\n")

    f.write("\nThreat Logs:\n")

    for threat in threat_logs:

        f.write(str(threat) + "\n")

print(f"\n[INFO] Logs saved to: {report_path}")

print("\n[DPI ENGINE STOPPED]")