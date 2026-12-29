# Project Report: Linux Log File Analyzer

## Abstract
The Linux Log File Analyzer is a Python-based defensive monitoring utility for Ubuntu. It reads system and authentication logs, classifies common event types, summarizes activity, flags repeated failed-login patterns, and exports reports.

## Problem Statement
Linux systems produce log entries that can be difficult for beginners and administrators to review manually. Important authentication failures, errors, and warnings may be overlooked.

## Objectives
1. Read authorized Linux log sources.
2. Identify authentication successes and failures.
3. Classify error, warning, and critical messages.
4. Extract and count IPv4 addresses.
5. Flag repeated failed-login patterns for human review.
6. Generate TXT and CSV reports.

## Technologies
Python 3, pathlib, regular expressions, collections.Counter, ipaddress, csv, datetime, subprocess, Ubuntu Linux.

## Methodology
The log reader loads a selected file or reads a limited systemd journal sample. The analyzer processes each line, assigns an event category, extracts available usernames and IPv4 addresses, and calculates statistics. The report generator exports results.

## Security and Ethics
The application uses read-only log access. It does not block addresses, change system settings, delete logs, or attempt unauthorized access. Synthetic sample data is provided for testing.

## Testing
Use `logs/sample_auth.log` to test successful logins, failed logins, repeated failures, warnings, and errors. Confirm that the dashboard statistics and generated reports match the sample data.

## Limitations
Pattern-based classification can produce false positives or miss unfamiliar log formats. Results require human interpretation and do not prove compromise.

## Conclusion
The project demonstrates practical Linux log handling and introductory Blue Team analysis. It provides a foundation for future additions such as IPv6 support, date filters, live monitoring, and a graphical dashboard.
