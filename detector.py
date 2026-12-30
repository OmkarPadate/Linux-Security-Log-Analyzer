
import ipaddress
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone


def parse_timestamp(value):
    """Convert a datetime or ISO timestamp into UTC."""
    if isinstance(value, datetime):
        timestamp = value
    elif isinstance(value, str):
        timestamp = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )
    else:
        raise ValueError("Invalid timestamp")

    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)

    return timestamp.astimezone(timezone.utc)


def normalize_events(events):
    """Validate and normalize authentication events."""
    valid_events = []
    invalid_count = 0

    for event in events:
        try:
            event_type = event["event_type"]

            if event_type not in (
                "failed_login",
                "successful_login"
            ):
                raise ValueError("Unknown event type")

            username = str(event["username"]).strip()
            if not username:
                raise ValueError("Missing username")

            ip_address = str(
                ipaddress.ip_address(event["ip_address"])
            )

            timestamp = parse_timestamp(event["timestamp"])

            valid_events.append({
                "timestamp": timestamp.isoformat(),
                "_time": timestamp,
                "event_type": event_type,
                "username": username,
                "ip_address": ip_address,
                "auth_method": event.get(
                    "auth_method", "unknown"
                ),
                "invalid_user": bool(
                    event.get("invalid_user", False)
                )
            })

        except (KeyError, TypeError, ValueError):
            invalid_count += 1

    return valid_events, invalid_count


def load_trusted_networks(trusted_ips):
    """Support individual IP addresses and CIDR networks."""
    return [
        ipaddress.ip_network(str(value), strict=False)
        for value in trusted_ips
    ]


def is_trusted(ip_address, networks):
    address = ipaddress.ip_address(ip_address)
    return any(address in network for network in networks)


def detect_brute_force(failed_events, threshold, window_minutes,
                       trusted_networks):
    """Find IPs reaching the threshold within a time window."""
    grouped = defaultdict(list)

    for event in failed_events:
        ip = event["ip_address"]

        if not is_trusted(ip, trusted_networks):
            grouped[ip].append(event)

    alerts = []
    window = timedelta(minutes=window_minutes)

    for ip, events in grouped.items():
        events.sort(key=lambda item: item["_time"])

        left = 0
        best = None

        for right in range(len(events)):
            while (
                events[right]["_time"] - events[left]["_time"]
                > window
            ):
                left += 1

            count = right - left + 1

            if count >= threshold:
                if best is None or count > best["attempts"]:
                    best = {
                        "ip_address": ip,
                        "attempts": count,
                        "window_minutes": window_minutes,
                        "start": events[left]["timestamp"],
                        "end": events[right]["timestamp"]
                    }

        if best:
            alerts.append(best)

    return alerts


def analyze_events(events, threshold=3, window_minutes=5,
                   trusted_ips=None):

    """Analyze authentication events and return a security report."""

    if threshold < 1:
        raise ValueError("Threshold must be at least 1")

    if window_minutes <= 0:
        raise ValueError("Window must be greater than zero")

    trusted_networks = load_trusted_networks(
        trusted_ips or []
    )

    normalized, invalid_count = normalize_events(events)

    failed = [
        event for event in normalized
        if event["event_type"] == "failed_login"
    ]

    successful = [
        event for event in normalized
        if event["event_type"] == "successful_login"
    ]

    failed_ips = Counter(
        event["ip_address"] for event in failed
    )

    failed_users = Counter(
        event["username"] for event in failed
    )

    successful_ips = Counter(
        event["ip_address"] for event in successful
    )

    successful_users = Counter(
        event["username"] for event in successful
    )

    invalid_users = Counter(
        event["username"] for event in failed
        if event["invalid_user"]
    )

    suspicious_ips = [
        {"ip_address": ip, "attempts": count}
        for ip, count in failed_ips.most_common()
        if count >= threshold
        and not is_trusted(ip, trusted_networks)
    ]

    suspicious_users = [
        {"username": username, "attempts": count}
        for username, count in failed_users.most_common()
        if count >= threshold
    ]

    brute_force_alerts = detect_brute_force(
        failed,
        threshold,
        window_minutes,
        trusted_networks
    )

    recent_failed = sorted(
        failed,
        key=lambda item: item["_time"],
        reverse=True
    )[:5]

    def public_events(items):
        return [
            {key: value for key, value in item.items()
             if key != "_time"}
            for item in items
        ]

    return {
        "summary": {
            "total_failed_attempts": len(failed),
            "total_successful_logins": len(successful),
            "invalid_log_entries": invalid_count,
            "invalid_user_attempts": sum(invalid_users.values())
        },
        "failed_by_ip": dict(failed_ips),
        "failed_by_username": dict(failed_users),
        "successful_by_ip": dict(successful_ips),
        "successful_by_username": dict(successful_users),
        "invalid_usernames": dict(invalid_users),
        "suspicious_ips": suspicious_ips,
        "suspicious_usernames": suspicious_users,
        "brute_force_alerts": brute_force_alerts,
        "recent_failed_events": public_events(recent_failed)
    }

