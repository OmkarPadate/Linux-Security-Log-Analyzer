import re
from collections import Counter

LOG_FILE = "/var/log/auth.log"
THRESHOLD = 3

failed_attempts = []
failed_usernames = []
successful_logins = []

with open(LOG_FILE, "r", errors="ignore") as file:
    for line in file:

        if "Failed password" in line:
            username_match = re.search(
                r"Failed password for (?:invalid user )?(\S+)", line
            )
            ip_match = re.search(r"from (\d+\.\d+\.\d+\.\d+)", line)

            if username_match and ip_match:
                failed_usernames.append(username_match.group(1))
                failed_attempts.append(ip_match.group(1))

        elif "Accepted password" in line or "Accepted publickey" in line:
            match = re.search(r"from (\d+\.\d+\.\d+\.\d+)", line)

            if match:
                successful_logins.append(match.group(1))

failed_counts = Counter(failed_attempts)
username_counts = Counter(failed_usernames)

print("\n========== SECURITY REPORT ==========")

print("Total failed attempts:", len(failed_attempts))
print("Total successful logins:", len(successful_logins))

print("\nFailed attempts by IP:")

for ip, count in failed_counts.items():
    print(f"{ip} : {count} attempts")

print("\nFailed attempts by username:")

for username, count in username_counts.items():
    print(f"{username} : {count} attempts")

print("\nSuspicious IP addresses:")

for ip, count in failed_counts.items():
    if count >= THRESHOLD:
        print(f"{ip} - {count} failed attempts")

print("\nSuccessful login IP addresses:")

for ip in set(successful_logins):
    print(ip)

print("=====================================")
