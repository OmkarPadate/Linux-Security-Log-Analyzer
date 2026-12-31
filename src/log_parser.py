
import ipaddress
import re
from datetime import datetime, timedelta


SYSLOG_TIMESTAMP = re.compile(
    r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
)

ISO_TIMESTAMP = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}"
    r"(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)"
)

FAILED_PATTERN = re.compile(
    r"\bFailed\s+(\S+)\s+for\s+"
    r"(?:(invalid user)\s+)?(\S+)\s+from\s+(\S+)"
)

SUCCESS_PATTERN = re.compile(
    r"\bAccepted\s+(\S+)\s+for\s+(\S+)\s+from\s+(\S+)"
)


def parse_timestamp(line):
    """Extract a timestamp and return it in ISO format."""

    iso_match = ISO_TIMESTAMP.search(line)

    if iso_match:
        timestamp = datetime.fromisoformat(
            iso_match.group(1).replace("Z", "+00:00")
        )

        if timestamp.tzinfo is None:
            timestamp = timestamp.astimezone()

        return timestamp.isoformat()

    syslog_match = SYSLOG_TIMESTAMP.search(line)

    if not syslog_match:
        return None

    now = datetime.now().astimezone()

    timestamp = datetime.strptime(
    f"{now.year} {syslog_match.group(1)}",
    "%Y %b %d %H:%M:%S"

    )

    timestamp = timestamp.replace(
        year=now.year,
        tzinfo=now.tzinfo
    )

    if timestamp > now + timedelta(days=1):
        timestamp = timestamp.replace(year=now.year - 1)

    return timestamp.isoformat()


def parse_log(file_path):
    """Extract individual SSH authentication events."""

    events = []

    with open(
        file_path,
        "r",
        encoding="utf-8",
        errors="replace"
    ) as file:

        for line in file:

            failed_match = FAILED_PATTERN.search(line)
            success_match = SUCCESS_PATTERN.search(line)

            if failed_match:
                method, invalid_user, username, ip = (
                    failed_match.groups()
                )

                event_type = "failed_login"
                invalid = invalid_user is not None

            elif success_match:
                method, username, ip = success_match.groups()

                event_type = "successful_login"
                invalid = False

            else:
                continue

            try:
                ip = str(ipaddress.ip_address(ip))
            except ValueError:
                continue

            timestamp = parse_timestamp(line)

            if not timestamp:
                continue

            events.append({
                "timestamp": timestamp,
                "event_type": event_type,
                "username": username,
                "ip_address": ip,
                "auth_method": method,
                "invalid_user": invalid
            })

    return events

