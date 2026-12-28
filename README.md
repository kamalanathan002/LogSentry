
# LogSentry - Authentication Log Analyzer

## Project Description

LogSentry is a beginner-friendly cybersecurity project
developed using Python.

It analyzes authentication logs and extracts important
information such as:

- Timestamp
- Username
- IP Address
- Login Status

It identifies successful and failed login attempts and
counts malformed log entries.

## Technologies Used

- Python 3
- Regular Expressions (re)
- File Handling
- Dictionaries and Lists
- Argparse
- IP Address Validation

## Project Structure

LogSentry/
├── sample_auth.log
├── logsentry.py
└── README.md

## How to Run

1. Install Python 3.
2. Open the project folder in VS Code or terminal.
3. Run:

python logsentry.py

To provide a custom log file:

python logsentry.py another_auth.log

## Features

- Reads authentication logs line by line.
- Extracts fields using Regex named groups.
- Stores parsed records in dictionaries.
- Counts successful login attempts.
- Counts failed login attempts.
- Detects and skips malformed entries.
- Validates IP addresses.
- Displays a final analysis summary.

## Learning Outcomes

- Python file handling
- Regular expressions
- Log analysis
- Data extraction
- Basic cybersecurity monitoring

## Legal and Ethical Statement

This project uses only generated sample authentication logs.

Scanning or attacking systems that you do not own or
have explicit permission to test is illegal.

Always follow ethical hacking principles and applicable
laws when performing cybersecurity activities.

## Author

Developed as a beginner cybersecurity learning project.
