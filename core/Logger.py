# core/logger.py

import csv
import os
from datetime import datetime

LOG_FILE = "logs/traffic.csv"

os.makedirs("logs", exist_ok=True)

def log_packet(data):

    file_exists = os.path.isfile(LOG_FILE)

    with open(LOG_FILE, "a", newline="") as f:

        writer = csv.writer(f)

        if not file_exists:
            writer.writerow([
                "time",
                "src_ip",
                "dst_ip",
                "protocol",
                "app",
                "bytes"
            ])

        writer.writerow(data)