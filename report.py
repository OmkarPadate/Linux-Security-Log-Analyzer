
import csv
import json
from pathlib import Path


def generate_txt(report):
    """Generate a readable text security report."""

    lines = [
        "========== LINUX SECURITY REPORT ==========",
        "",
        "AUTHENTICATION SUMMARY"
    ]

    for key, value in report.get("summary", {}).items():
        lines.append(
            f"{key.replace('_', ' ').title()}: {value}"
        )

    counter_sections = [
        ("Failed attempts by IP", "failed_by_ip"),
        ("Failed attempts by username", "failed_by_username"),
        ("Successful logins by IP", "successful_by_ip"),
        ("Successful logins by username", "successful_by_username"),
        ("Invalid usernames", "invalid_usernames")
    ]

    for title, key in counter_sections:
        lines.extend(["", title + ":"])
        values = report.get(key, {})

        if not values:
            lines.append("  None")
        else:
            for name, count in values.items():
                lines.append(f"  {name}: {count}")

    alert_sections = [
        ("Suspicious IP addresses", "suspicious_ips"),
        ("Suspicious usernames", "suspicious_usernames"),
        ("Brute-force alerts", "brute_force_alerts")
    ]

    for title, key in alert_sections:
        lines.extend(["", title + ":"])
        values = report.get(key, [])

        if not values:
            lines.append("  None detected")
        else:
            for item in values:
                lines.append("  " + json.dumps(item))

    lines.extend(["", "Five most recent failed events:"])

    events = report.get("recent_failed_events", [])

    if not events:
        lines.append("  None")
    else:
        for event in events:
            lines.append(
                f"  {event.get('timestamp')} | "
                f"Username: {event.get('username')} | "
                f"IP: {event.get('ip_address')}"
            )

    lines.extend([
        "",
        "============================================"
    ])

    return "\n".join(lines)


def generate_csv(report, writer):
    """Write security report data as CSV."""

    writer.writerow([
        "section",
        "item",
        "count",
        "details"
    ])

    for key, value in report.get("summary", {}).items():
        writer.writerow(["summary", key, value, ""])

    counter_sections = [
        "failed_by_ip",
        "failed_by_username",
        "successful_by_ip",
        "successful_by_username",
        "invalid_usernames"
    ]

    for section in counter_sections:
        for item, count in report.get(section, {}).items():
            writer.writerow([
                section,
                item,
                count,
                ""
            ])

    list_sections = [
        "suspicious_ips",
        "suspicious_usernames",
        "brute_force_alerts",
        "recent_failed_events"
    ]

    for section in list_sections:
        for item in report.get(section, []):
            writer.writerow([
                section,
                item.get(
                    "ip_address",
                    item.get("username", "")
                ),
                item.get("attempts", ""),
                json.dumps(item)
            ])


def export_report(report, output_path, file_format):
    """Export report as TXT, JSON or CSV."""

    file_format = file_format.lower()

    if file_format not in ("txt", "json", "csv"):
        raise ValueError(
            "Format must be txt, json or csv"
        )

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    if file_format == "txt":
        with path.open("w", encoding="utf-8") as file:
            file.write(generate_txt(report))

    elif file_format == "json":
        with path.open("w", encoding="utf-8") as file:
            json.dump(
                report,
                file,
                indent=4,
                ensure_ascii=False
            )

    elif file_format == "csv":
        with path.open(
            "w",
            encoding="utf-8",
            newline=""
        ) as file:
            writer = csv.writer(file)
            generate_csv(report, writer)

    return path

