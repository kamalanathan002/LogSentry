# LogSentry - Authentication Log Analyzer

## Project Description

LogSentry is a beginner-friendly cybersecurity project developed using Python.

It parses authentication logs, converts timestamps into `datetime` objects, counts failed logins per IP and per user, and uses sliding time windows to detect potential brute-force and password-spraying attacks.

## Technologies Used

- Python 3
- Regular Expressions (`re`)
- `datetime` & `timedelta`
- `collections.Counter` & `defaultdict`
- `argparse` & `ipaddress`
- `pytest`

## Project Structure

```text
LogSentry/
├── logsentry.py
├── sample_auth.log
├── test_logsentry.py
└── README.md
```

## Configuration

Thresholds and the sliding time window are configured in one place at the top of `logsentry.py`:

```python
FAILURE_THRESHOLD = 5
TIME_WINDOW_MINUTES = 2
SPRAY_USER_THRESHOLD = 4
TOP_N = 5
```

## How to Run

```bash
python3 logsentry.py
```

To analyze a custom log file:

```bash
python3 logsentry.py another_auth.log
```

To run the automated tests:

```bash
pytest -v
```

## Features

- Parses authentication logs with Regex named groups and validates IP addresses and timestamps.
- Counts total failed logins per IP and per user with `collections.Counter` and prints the top 5.
- Sorts failed events by time and flags IPs or users with `>= 5` failures within `2` minutes using a sliding window.
- Avoids false positives for slow failures spread out over time (e.g., 5 failures across 1 hour).
- **Stretch goal:** Detects password spraying (single IP failing against `>= 4` distinct usernames within the window).
- Includes `pytest` tests covering bursts, boundary conditions, slow spread-out failures, out-of-order timestamps, configuration changes, and password spraying.

## Legal and Ethical Statement

This project uses only generated sample authentication logs (including RFC 5737 documentation IPs).

Scanning or attacking systems that you do not own or have explicit permission to test is illegal. Always follow ethical hacking principles and applicable laws when performing cybersecurity activities.
