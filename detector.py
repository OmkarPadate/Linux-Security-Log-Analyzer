import re
from collections import Counter

LOG_FILE = "/var/log/auth.log"
THRESHOLD = 3

failed_attempts = []

with open(LOG_FILE, "r", errors="ignore") as file:
    for line in file:
        if "Failed password" in line:
            match = re.search(r"from (\d+\.\d+\.\d+\.\d+)", line)

            if match:
                ip_address = match.group(1)
                failed_attempts.append(ip_address)

ip_counts = Counter(failed_attempts)

print("\n========== SECURITY REPORT ==========")

print("Total failed attempts:", len(failed_attempts))

print("\nFailed attempts by IP:")

for ip, count in ip_counts.items():
    print(f"{ip} : {count} attempts")

print("\nSuspicious IP addresses:")

for ip, count in ip_counts.items():
    if count >= THRESHOLD:
        print(f"{ip} - {count} failed attempts")

print("=====================================")
