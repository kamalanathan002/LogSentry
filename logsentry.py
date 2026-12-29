import re
import argparse
import ipaddress
from collections import Counter, defaultdict
from datetime import datetime, timedelta


# Detection configuration (adjust threshold and window in one place)
FAILURE_THRESHOLD = 5
TIME_WINDOW_MINUTES = 2
SPRAY_USER_THRESHOLD = 4
TOP_N = 5

TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"

# Regex pattern with named groups
LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} "
    r"\d{2}:\d{2}:\d{2}) "
    r"username=(?P<username>[A-Za-z0-9_.-]+) "
    r"ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3}) "
    r"status=(?P<status>SUCCESS|FAILED)$"
)


def parse_log_line(line):
    """Parse a single auth log line into a dictionary with a datetime timestamp."""
    line = line.strip()
    if not line:
        return None

    match = LOG_PATTERN.fullmatch(line)
    if not match:
        return None

    data = match.groupdict()

    # Validate IP address
    try:
        ipaddress.ip_address(data["ip"])
    except ValueError:
        return None

    # Convert timestamp string into a datetime object
    try:
        data["timestamp"] = datetime.strptime(data["timestamp"], TIMESTAMP_FORMAT)
    except ValueError:
        return None

    return data


def load_logs(file_path):
    """Read a log file and return (parsed_entries, stats)."""
    parsed_logs = []
    stats = {
        "total_lines": 0,
        "successful_logins": 0,
        "failed_logins": 0,
        "malformed_lines": 0,
    }

    with open(file_path, "r", encoding="utf-8") as file:
        for line in file:
            stats["total_lines"] += 1
            data = parse_log_line(line)

            if data is None:
                stats["malformed_lines"] += 1
                continue

            parsed_logs.append(data)

            if data["status"] == "SUCCESS":
                stats["successful_logins"] += 1
            elif data["status"] == "FAILED":
                stats["failed_logins"] += 1

    return parsed_logs, stats


def count_failed_logins(entries):
    """Count total failed logins per IP and per username using Counter."""
    failed_ips = Counter()
    failed_users = Counter()

    for entry in entries:
        if entry["status"] == "FAILED":
            failed_ips[entry["ip"]] += 1
            failed_users[entry["username"]] += 1

    return failed_ips, failed_users


def detect_bursts(entries, key, threshold=None, window_minutes=None):
    """Flag keys (e.g. 'ip' or 'username') with threshold+ failures in the window."""
    if threshold is None:
        threshold = FAILURE_THRESHOLD
    if window_minutes is None:
        window_minutes = TIME_WINDOW_MINUTES

    window = timedelta(minutes=window_minutes)
    failed_events = sorted(
        (entry for entry in entries if entry["status"] == "FAILED"),
        key=lambda entry: entry["timestamp"],
    )

    failure_times = defaultdict(list)
    flagged = {}

    for entry in failed_events:
        value = entry[key]
        timestamp = entry["timestamp"]
        times = failure_times[value]
        times.append(timestamp)

        # Keep only failure times inside the sliding window
        while times and (timestamp - times[0]) > window:
            times.pop(0)

        if len(times) >= threshold:
            existing = flagged.get(value)
            if existing is None or len(times) > existing["count"]:
                flagged[value] = {
                    "count": len(times),
                    "first_seen": times[0],
                    "last_seen": times[-1],
                }

    return flagged


def detect_password_spraying(entries, user_threshold=None, window_minutes=None):
    """Flag IPs that fail against many distinct usernames within the window."""
    if user_threshold is None:
        user_threshold = SPRAY_USER_THRESHOLD
    if window_minutes is None:
        window_minutes = TIME_WINDOW_MINUTES

    window = timedelta(minutes=window_minutes)
    failed_events = sorted(
        (entry for entry in entries if entry["status"] == "FAILED"),
        key=lambda entry: entry["timestamp"],
    )

    ip_attempts = defaultdict(list)
    flagged = {}

    for entry in failed_events:
        ip = entry["ip"]
        timestamp = entry["timestamp"]
        username = entry["username"]
        attempts = ip_attempts[ip]
        attempts.append((timestamp, username))

        # Keep only attempts inside the sliding window
        while attempts and (timestamp - attempts[0][0]) > window:
            attempts.pop(0)

        distinct_users = {user for _, user in attempts}
        if len(distinct_users) >= user_threshold:
            existing = flagged.get(ip)
            if existing is None or len(distinct_users) > existing["distinct_user_count"]:
                flagged[ip] = {
                    "distinct_user_count": len(distinct_users),
                    "usernames": sorted(distinct_users),
                    "first_seen": attempts[0][0],
                    "last_seen": attempts[-1][0],
                }

    return flagged


def analyze_logs(
    file_path,
    threshold=None,
    window_minutes=None,
    spray_user_threshold=None,
):
    """Parse, summarize, and run brute-force / spraying detection on a log file."""
    if threshold is None:
        threshold = FAILURE_THRESHOLD
    if window_minutes is None:
        window_minutes = TIME_WINDOW_MINUTES
    if spray_user_threshold is None:
        spray_user_threshold = SPRAY_USER_THRESHOLD

    try:
        parsed_logs, stats = load_logs(file_path)
    except FileNotFoundError:
        print(f"Error: File '{file_path}' not found.")
        return None
    except PermissionError:
        print(f"Error: Permission denied for '{file_path}'.")
        return None

    print("\n========== LOGSENTRY ==========\n")

    for data in parsed_logs:
        print(
            f"Time: {data['timestamp'].strftime(TIMESTAMP_FORMAT)} | "
            f"User: {data['username']} | "
            f"IP: {data['ip']} | "
            f"Result: {data['status']}"
        )

    failed_ips, failed_users = count_failed_logins(parsed_logs)
    flagged_ips = detect_bursts(parsed_logs, "ip", threshold, window_minutes)
    flagged_users = detect_bursts(parsed_logs, "username", threshold, window_minutes)
    spraying_ips = detect_password_spraying(
        parsed_logs, spray_user_threshold, window_minutes
    )

    # Display summary
    print("\n========== LOG SUMMARY ==========")
    print(f"Total Lines       : {stats['total_lines']}")
    print(f"Valid Entries     : {len(parsed_logs)}")
    print(f"Malformed Lines   : {stats['malformed_lines']}")
    print(f"Successful Logins : {stats['successful_logins']}")
    print(f"Failed Logins     : {stats['failed_logins']}")
    print("=================================")

    # Top failed login IPs
    print(f"\n=== TOP {TOP_N} FAILED LOGIN IPs ===")
    if failed_ips:
        for ip, count in failed_ips.most_common(TOP_N):
            print(f"{ip:<16} : {count} failed")
    else:
        print("None")

    # Top failed login users
    print(f"\n=== TOP {TOP_N} FAILED LOGIN USERS ===")
    if failed_users:
        for user, count in failed_users.most_common(TOP_N):
            print(f"{user:<16} : {count} failed")
    else:
        print("None")

    # Detection alerts
    print(
        f"\n=== DETECTION ALERTS "
        f"(>= {threshold} failures within {window_minutes} min) ==="
    )

    print("\n[Brute-Force IPs]")
    if flagged_ips:
        for ip, info in flagged_ips.items():
            start = info["first_seen"].strftime(TIMESTAMP_FORMAT)
            end = info["last_seen"].strftime(TIMESTAMP_FORMAT)
            print(
                f"ALERT: IP {ip} had {info['count']} failed logins "
                f"between {start} and {end}"
            )
    else:
        print("No suspicious IPs detected.")

    print("\n[Brute-Force Users]")
    if flagged_users:
        for user, info in flagged_users.items():
            start = info["first_seen"].strftime(TIMESTAMP_FORMAT)
            end = info["last_seen"].strftime(TIMESTAMP_FORMAT)
            print(
                f"ALERT: User {user} had {info['count']} failed logins "
                f"between {start} and {end}"
            )
    else:
        print("No suspicious users detected.")

    print(
        f"\n[Password Spraying IPs] "
        f"(>= {spray_user_threshold} distinct users within {window_minutes} min)"
    )
    if spraying_ips:
        for ip, info in spraying_ips.items():
            start = info["first_seen"].strftime(TIMESTAMP_FORMAT)
            end = info["last_seen"].strftime(TIMESTAMP_FORMAT)
            users = ", ".join(info["usernames"])
            print(
                f"ALERT: IP {ip} failed against {info['distinct_user_count']} "
                f"users ({users}) between {start} and {end}"
            )
    else:
        print("No password spraying detected.")

    print("\nAnalysis completed successfully!")

    return parsed_logs


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="LogSentry - Authentication Log Analyzer"
    )
    parser.add_argument(
        "file",
        nargs="?",
        default="sample_auth.log",
        help="Path to authentication log file",
    )

    args = parser.parse_args()
    analyze_logs(args.file)
