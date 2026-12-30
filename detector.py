import re
from collections import Counter

LOG_FILE = "/var/log/auth.log"
THRESHOLD = 3

failed_attempts = []
successful_logins = []

with open(LOG_FILE, "r", errors="ignore") as file:
    for line in file:

        if "Failed password" in line:
            match = re.search(r"from (\d+\.\d+\.\d+\.\d+)", line)

            if match:
                failed_attempts.append(match.group(1))

        elif "Accepted password" in line or "Accepted publickey" in line:
            match = re.search(r"from (\d+\.\d+\.\d+\.\d+)", line)

            if match:
                successful_logins.append(match.group(1))

failed_counts = Counter(failed_attempts)

print("\n========== SECURITY REPORT ==========")

print("Total failed attempts:", len(failed_attempts))
print("Total successful logins:", len(successful_logins))

print("\nFailed attempts by IP:")

for ip, count in failed_counts.items():
    print(f"{ip} : {count} attempts")

print("\nSuspicious IP addresses:")

for ip, count in failed_counts.items():
    if count >= THRESHOLD:
        print(f"{ip} - {count} failed attempts")

print("\nSuccessful login IP addresses:")

for ip in set(successful_logins):
    print(ip)

print("=====================================")
