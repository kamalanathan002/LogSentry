
import re
import argparse
import ipaddress


# Regex pattern with named groups
LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} "
    r"\d{2}:\d{2}:\d{2}) "
    r"username=(?P<username>[A-Za-z0-9_.-]+) "
    r"ip=(?P<ip>\d{1,3}(?:\.\d{1,3}){3}) "
    r"status=(?P<status>SUCCESS|FAILED)$"
)


def analyze_logs(file_path):

    parsed_logs = []

    total_lines = 0
    successful_logins = 0
    failed_logins = 0
    malformed_lines = 0

    try:
        with open(file_path, "r", encoding="utf-8") as file:

            print("\n========== LOGSENTRY ==========\n")

            for line in file:

                total_lines += 1
                line = line.strip()

                # Skip empty lines
                if not line:
                    malformed_lines += 1
                    continue

                # Extract fields using Regex
                match = LOG_PATTERN.fullmatch(line)

                if match:

                    data = match.groupdict()

                    # Validate IP address
                    try:
                        ipaddress.ip_address(data["ip"])
                    except ValueError:
                        malformed_lines += 1
                        continue

                    # Store parsed information
                    parsed_logs.append(data)

                    # Count login results
                    if data["status"] == "SUCCESS":
                        successful_logins += 1
                    elif data["status"] == "FAILED":
                        failed_logins += 1

                    # Display extracted information
                    print(
                        f"Time: {data['timestamp']} | "
                        f"User: {data['username']} | "
                        f"IP: {data['ip']} | "
                        f"Result: {data['status']}"
                    )

                else:
                    malformed_lines += 1

    except FileNotFoundError:
        print(f"Error: File '{file_path}' not found.")
        return

    except PermissionError:
        print(f"Error: Permission denied for '{file_path}'.")
        return

    # Display summary
    print("\n========== LOG SUMMARY ==========")

    print(f"Total Lines       : {total_lines}")
    print(f"Valid Entries     : {len(parsed_logs)}")
    print(f"Malformed Lines   : {malformed_lines}")

    print(f"Successful Logins : {successful_logins}")
    print(f"Failed Logins     : {failed_logins}")

    print("=================================")

    print("\nAnalysis completed successfully!")

    return parsed_logs


# Main function
if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="LogSentry - Authentication Log Analyzer"
    )

    parser.add_argument(
        "file",
        nargs="?",
        default="sample_auth.log",
        help="Path to authentication log file"
    )

    args = parser.parse_args()

    analyze_logs(args.file)
