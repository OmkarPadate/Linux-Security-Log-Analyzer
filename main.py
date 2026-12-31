
import argparse
import csv
import io
import json
import sys

from detector import analyze_events
from whitelist import load_trusted_ips
from report import generate_txt, generate_csv, export_report


def main():
    parser = argparse.ArgumentParser(
        description="Linux SSH Security Log Analyzer"
    )

    parser.add_argument(
        "--log-file",
        default="/var/log/auth.log"
    )

    parser.add_argument(
        "--threshold",
        type=int,
        default=3
    )

    parser.add_argument(
        "--window",
        type=int,
        default=5
    )

    parser.add_argument(
        "--whitelist",
        default="config/trusted_ips.txt"
    )

    parser.add_argument(
        "--format",
        choices=["txt", "json", "csv"],
        default="txt"
    )

    parser.add_argument("--output")

    args = parser.parse_args()

    if args.threshold < 1 or args.window < 1:
        parser.error("Threshold and window must be positive.")

    try:
        from src.log_parser import parse_log

        events = parse_log(args.log_file)

        trusted_ips = load_trusted_ips(args.whitelist)

        report = analyze_events(
            events,
            threshold=args.threshold,
            window_minutes=args.window,
            trusted_ips=trusted_ips
        )

        if args.output:
            path = export_report(
                report,
                args.output,
                args.format
            )
            print(f"Report saved to: {path}")

        elif args.format == "txt":
            print(generate_txt(report))

        elif args.format == "json":
            print(json.dumps(report, indent=4))

        elif args.format == "csv":
            buffer = io.StringIO()
            writer = csv.writer(buffer)
            generate_csv(report, writer)
            print(buffer.getvalue(), end="")

    except ImportError:
        print(
            "Error: log_parser.py is not available yet.",
            file=sys.stderr
        )
        return 1

    except FileNotFoundError as error:
        print(f"File not found: {error}", file=sys.stderr)
        return 1

    except PermissionError:
        print("Permission denied. Try running with sudo.", file=sys.stderr)
        return 1

    except (ValueError, OSError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())

