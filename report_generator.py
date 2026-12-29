from pathlib import Path
import csv
from datetime import datetime

class ReportGenerator:
    def __init__(self, output_dir="reports"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def generate(self, result):
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        txt_path = self.output_dir / f"security_report_{stamp}.txt"
        csv_path = self.output_dir / f"log_events_{stamp}.csv"

        with txt_path.open("w", encoding="utf-8") as f:
            f.write("LINUX LOG FILE ANALYZER - SECURITY REPORT\n")
            f.write("=" * 48 + "\n")
            f.write(f"Source: {result.source}\nAnalyzed at: {result.analyzed_at}\n\n")
            f.write("STATISTICS\n")
            for key, value in result.statistics.items():
                f.write(f"{key}: {value}\n")
            f.write("\nREPEATED FAILED-LOGIN IP PATTERNS\n")
            if result.suspicious_ips:
                for ip, count in result.suspicious_ips.items():
                    f.write(f"{ip}: {count} failed events (review recommended)\n")
            else:
                f.write("No IP crossed the configured threshold.\n")
            f.write("\nInterpretation: automated flags are indicators for human review, not proof of compromise.\n")

        with csv_path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=["timestamp", "severity", "username", "ip", "message"])
            writer.writeheader()
            for event in result.events:
                writer.writerow({
                    "timestamp": event.timestamp,
                    "severity": event.severity,
                    "username": event.username,
                    "ip": event.ip,
                    "message": event.message,
                })
        return txt_path, csv_path
