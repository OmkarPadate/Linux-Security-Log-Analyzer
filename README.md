# Linux-Security-Log-Analyzer

A Python-based Linux security tool that analyzes SSH authentication logs, detects suspicious login activity, and generates security reports.

## Features

- Detect failed and successful SSH login attempts.
- Extract usernames, timestamps, authentication methods and IP addresses.
- Support IPv4 and IPv6 addresses.
- Track failed login attempts by IP and username.
- Track successful logins by IP and username.
- Identify invalid username attempts.
- Detect suspicious IP addresses and usernames.
- Detect possible brute-force attacks using configurable time windows.
- Manage trusted IP addresses and CIDR networks.
- Display the five most recent failed login events.
- Export security reports in TXT, JSON and CSV formats.
- Handle missing log files and invalid command-line arguments.

## Project Structure

```text
Linux-Security-Log-Analyzer/
│
├── main.py
├── detector.py
├── whitelist.py
├── report.py
│
├── src/
│   └── log_parser.py
│
├── config/
│   └── trusted_ips.txt
│
├── sample_logs/
│   └── auth_sample.log
│
├── tests/
│   ├── test_analyzer.py
│   └── test_parser.py
│
├── README.md
├── LICENSE
└── .gitignore
```

## Requirements

- Linux operating system
- Python 3.10 or newer
- SSH authentication logs
- No external Python packages required

## Installation

Clone the repository:

```bash
git clone https://github.com/OmkarPadate/Linux-Security-Log-Analyzer.git
```

Navigate to the project directory:

```bash
cd Linux-Security-Log-Analyzer
```

Create the local whitelist configuration:

```bash
mkdir -p config
touch config/trusted_ips.txt
```

## Usage

### Analyze sample authentication logs

```bash
python3 main.py --log-file sample_logs/auth_sample.log
```

### Analyze actual Linux authentication logs

```bash
sudo python3 main.py --log-file /var/log/auth.log
```

### Configure detection threshold

```bash
python3 main.py --log-file sample_logs/auth_sample.log --threshold 5
```

### Configure brute-force detection time window

```bash
python3 main.py --log-file sample_logs/auth_sample.log --threshold 3 --window 5
```

### Use a trusted IP whitelist

```bash
python3 main.py --log-file sample_logs/auth_sample.log --whitelist config/trusted_ips.txt
```

Add trusted IP addresses or CIDR networks to `config/trusted_ips.txt`, one entry per line.

### Export reports

JSON:

```bash
python3 main.py --log-file sample_logs/auth_sample.log --format json --output reports/security_report.json
```

CSV:

```bash
python3 main.py --log-file sample_logs/auth_sample.log --format csv --output reports/security_report.csv
```

TXT:

```bash
python3 main.py --log-file sample_logs/auth_sample.log --format txt --output reports/security_report.txt
```

## Command-Line Options

| Option | Description | Default |
|---|---|---|
| `--log-file` | Authentication log path | `/var/log/auth.log` |
| `--threshold` | Failed attempts required for suspicious activity | `3` |
| `--window` | Brute-force detection window in minutes | `5` |
| `--whitelist` | Trusted IP configuration file | `config/trusted_ips.txt` |
| `--format` | Report format: txt, json or csv | `txt` |
| `--output` | Output report filename | Terminal output |

## Running Tests

Run all automated tests:

```bash
python3 -m unittest discover -s tests -v
```

Check Python syntax:

```bash
python3 -m py_compile main.py detector.py whitelist.py report.py src/log_parser.py
```

## Module Responsibilities

| Module | Responsibility |
|---|---|
| `log_parser.py` | Extract structured authentication events from raw logs |
| `detector.py` | Analyze authentication events and detect suspicious activity |
| `whitelist.py` | Manage trusted IP addresses and networks |
| `report.py` | Generate TXT, JSON and CSV reports |
| `main.py` | Connect modules and handle command-line arguments |

## How Detection Works

The analyzer identifies repeated failed login attempts and flags suspicious IP addresses and usernames based on a configurable threshold.

It also examines failed attempts within a configurable time window to identify possible brute-force activity.

Trusted IP addresses are excluded from suspicious-IP and brute-force alerts, but their authentication events remain visible in reports.

## Security Notes

- Use sanitized sample logs for testing and demonstrations.
- Do not upload real authentication logs containing potentially sensitive information.
- Keep personal trusted IP configurations out of public repositories.
- This tool detects suspicious activity but does not automatically block IP addresses.

## Future Improvements

- Real-time authentication log monitoring.
- Email security alerts.
- Graphical security dashboard.
- Advanced attack pattern analysis.
- Database integration.

## License

See the LICENSE file for licensing information.
