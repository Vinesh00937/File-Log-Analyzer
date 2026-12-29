from dataclasses import dataclass, asdict
from collections import Counter
from datetime import datetime
import ipaddress
import re
from config import FAILED_LOGIN_THRESHOLD

IP_PATTERN = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
USER_PATTERNS = [
    re.compile(r"Failed password for (?:invalid user )?([^\s]+)", re.I),
    re.compile(r"Accepted \S+ for ([^\s]+)", re.I),
    re.compile(r"authentication failure;.*?user=([^\s]+)", re.I),
]

@dataclass
class LogEvent:
    timestamp: str
    severity: str
    username: str
    ip: str
    message: str

@dataclass
class AnalysisResult:
    source: str
    analyzed_at: str
    events: list
    failed_logins: list
    successful_logins: list
    problems: list
    suspicious_ips: dict
    statistics: dict

class LogAnalyzer:
    def parse_line(self, line):
        text = line.strip()
        if not text:
            return None
        timestamp = text[:15] if len(text) >= 15 else ""
        low = text.lower()

        if any(term in low for term in ("failed password", "authentication failure", "invalid user")):
            severity = "FAILED_LOGIN"
        elif any(term in low for term in ("accepted password", "accepted publickey", "session opened")):
            severity = "SUCCESS_LOGIN"
        elif "critical" in low or " emerg " in f" {low} " or "alert" in low:
            severity = "CRITICAL"
        elif "error" in low or " failed " in f" {low} ":
            severity = "ERROR"
        elif "warning" in low or "warn" in low:
            severity = "WARNING"
        else:
            severity = "INFO"

        username = ""
        for pattern in USER_PATTERNS:
            match = pattern.search(text)
            if match:
                username = match.group(1)
                break

        ip = ""
        for candidate in IP_PATTERN.findall(text):
            try:
                ipaddress.ip_address(candidate)
                ip = candidate
                break
            except ValueError:
                continue

        return LogEvent(timestamp, severity, username, ip, text)

    def analyze(self, lines, source="unknown"):
        events = [event for line in lines if (event := self.parse_line(line))]
        failed = [e for e in events if e.severity == "FAILED_LOGIN"]
        successful = [e for e in events if e.severity == "SUCCESS_LOGIN"]
        problems = [e for e in events if e.severity in {"ERROR", "WARNING", "CRITICAL"}]

        ip_counts = Counter(e.ip for e in failed if e.ip)
        suspicious = {ip: count for ip, count in ip_counts.items()
                      if count >= FAILED_LOGIN_THRESHOLD}

        stats = {
            "total_entries": len(events),
            "failed_logins": len(failed),
            "successful_logins": len(successful),
            "errors": sum(e.severity == "ERROR" for e in events),
            "warnings": sum(e.severity == "WARNING" for e in events),
            "critical_events": sum(e.severity == "CRITICAL" for e in events),
            "unique_ips": len({e.ip for e in events if e.ip}),
            "flagged_ips": len(suspicious),
        }
        return AnalysisResult(
            source=source,
            analyzed_at=datetime.now().astimezone().isoformat(timespec="seconds"),
            events=events,
            failed_logins=failed,
            successful_logins=successful,
            problems=problems,
            suspicious_ips=suspicious,
            statistics=stats,
        )
