# Linux Log File Analyzer

A beginner-friendly, defensive cybersecurity project for Ubuntu. It reads local Linux logs, classifies events, flags repeated failed-login patterns, and exports TXT/CSV reports.

## Features
- Authentication success/failure analysis
- Error, warning, and critical event classification
- IPv4 extraction and validation
- Configurable repeated-failure threshold
- Terminal dashboard and text search
- TXT and CSV report generation
- Synthetic sample log for safe demonstrations
- Read-only handling of original logs

## Requirements
- Ubuntu Linux
- Python 3.10 or newer (no extra packages are needed)

## Setup
```bash
cd Linux-Log-Analyzer
python3 main.py
```

## First run (recommended)
Choose option `1`, then choose the sample authentication log. The sample uses documentation-only IP ranges and fictional events. Explore menu options 2–8 and generate reports.

## Analyze real Ubuntu logs
Choose option 1 and select `/var/log/auth.log`, `/var/log/syslog`, or `/var/log/kern.log` if present.

Some files require elevated read permission. Prefer asking an administrator to grant appropriate read-only access or use a permitted copy of the log. Do not run the entire application as root. The app never edits or deletes original logs.

## systemd journal
Choose option `1`, then the system journal entry. It reads up to the latest 1,000 entries through `journalctl` without modifying the journal.

## Configure detection threshold
Edit `FAILED_LOGIN_THRESHOLD` in `config.py`. Default: 5 failed events from the same IP in the analyzed input.

## Reports
Reports are saved in `reports/`:
- `security_report_*.txt`
- `log_events_*.csv`

## Project structure
```text
Linux-Log-Analyzer/
├── main.py
├── analyzer.py
├── log_reader.py
├── report_generator.py
├── config.py
├── logs/sample_auth.log
├── reports/
├── requirements.txt
├── README.md
└── PROJECT_REPORT.md
```

## Limitations
- Linux log formats differ between distributions and versions.
- Classification uses transparent keyword/pattern rules, not machine learning.
- A flagged IP is only a review indicator; it does not prove malicious activity.
- IPv4 extraction is supported; IPv6 extraction can be added later.
- Timestamp display currently preserves the leading timestamp text rather than normalizing every distro's format.

## Safety
Use only logs you are authorized to inspect. Treat log files as sensitive because they may contain usernames, IP addresses, hostnames, and other operational details. Keep reports local and share them only with permission.
