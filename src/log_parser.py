from pathlib import Path


def parse_log(file_path):
    results = {
        "successful_logins": 0,
        "failed_logins": 0,
    }

    with open(file_path, "r", encoding="utf-8") as file:
        for line in file:
            if "Accepted password" in line:
                results["successful_logins"] += 1
            elif "Failed password" in line:
                results["failed_logins"] += 1

    return results


if __name__ == "__main__":
    log_file = Path("sample_logs/auth.log")
    results = parse_log(log_file)

    print("Linux Security Log Analyzer")
    print("---------------------------")
    print(f"Successful logins: {results['successful_logins']}")
    print(f"Failed logins: {results['failed_logins']}")

