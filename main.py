from analyzer import LogAnalyzer
from log_reader import LogReader
from report_generator import ReportGenerator
from config import DEFAULT_LOG_FILES
from pathlib import Path

def banner():
    print("\n" + "=" * 58)
    print("             LINUX LOG FILE ANALYZER")
    print("                    VERSION 1.0")
    print("=" * 58)

def choose_log():
    print("\nAvailable log sources:")
    for i, (label, path) in enumerate(DEFAULT_LOG_FILES.items(), 1):
        print(f" {i}. {label}: {path}")
    print(f" {len(DEFAULT_LOG_FILES)+1}. Sample authentication log (recommended for demo)")
    print(f" {len(DEFAULT_LOG_FILES)+2}. System journal (journalctl, latest 1000 entries)")
    print(" 0. Back")
    choice = input("\nChoose source: ").strip()
    if choice == "0":
        return None
    if choice == str(len(DEFAULT_LOG_FILES)+1):
        return Path("logs/sample_auth.log")
    if choice == str(len(DEFAULT_LOG_FILES)+2):
        # The journal is read live with journalctl, it is not a file.
        return "journal"
    try:
        return list(DEFAULT_LOG_FILES.values())[int(choice)-1]
    except (ValueError, IndexError):
        print("Invalid selection.")
        return None

def show_events(title, events, limit=20):
    print(f"\n--- {title} ({len(events)} found) ---")
    if not events:
        print("No matching events found.")
        return
    for event in events[:limit]:
        print(f"[{event.severity}] {event.timestamp or 'Unknown time'} | "
              f"{event.username or '-'} | {event.ip or '-'}")
        print(f"  {event.message[:180]}")
    if len(events) > limit:
        print(f"... {len(events)-limit} more entries not shown.")

def main():
    reader = LogReader()
    analyzer = LogAnalyzer()
    reporter = ReportGenerator()
    current = None
    while True:
        banner()
        print(" 1. Analyze a log file")
        print(" 2. View failed login attempts")
        print(" 3. View successful login events")
        print(" 4. View errors and warnings")
        print(" 5. View suspicious IP patterns")
        print(" 6. View analysis statistics")
        print(" 7. Generate TXT and CSV reports")
        print(" 8. Search log messages")
        print(" 0. Exit")
        choice = input("\nSelect an option: ").strip()

        if choice == "0":
            print("Goodbye. Original log files were not modified.")
            break
        elif choice == "1":
            path = choose_log()
            if path is None:
                continue
            try:
                lines, source_name = reader.read(path)
                current = analyzer.analyze(lines, source_name)
                print(f"\nAnalyzed {len(current.events)} entries from: {source_name}")
                print("Analysis completed.")
            except (OSError, RuntimeError, ValueError) as exc:
                print(f"Could not read log source: {exc}")
        elif choice in {"2", "3", "4", "5", "6", "7", "8"}:
            if current is None:
                print("\nPlease analyze a log file first (option 1).")
                input("Press Enter to continue...")
                continue
            if choice == "2":
                show_events("Failed login attempts", current.failed_logins)
            elif choice == "3":
                show_events("Successful login events", current.successful_logins)
            elif choice == "4":
                show_events("Errors and warnings", current.problems)
            elif choice == "5":
                print("\n--- Repeated failed-login IP patterns ---")
                if not current.suspicious_ips:
                    print("No IPs crossed the configured threshold.")
                for ip, count in current.suspicious_ips.items():
                    print(f"{ip}: {count} failed login events")
                print("\nNote: This is a review flag, not proof of an attack.")
            elif choice == "6":
                print("\n--- Analysis Statistics ---")
                for key, value in current.statistics.items():
                    print(f"{key.replace('_', ' ').title():30} {value}")
            elif choice == "7":
                txt_path, csv_path = reporter.generate(current)
                print(f"\nReports created:\n TXT: {txt_path}\n CSV: {csv_path}")
            elif choice == "8":
                term = input("Enter search text: ").strip().lower()
                if not term:
                    print("Please enter search text.")
                else:
                    matches = [e for e in current.events if term in e.message.lower()]
                    show_events(f"Search results for '{term}'", matches)
        else:
            print("Invalid option.")
        input("\nPress Enter to return to menu...")

if __name__ == "__main__":
    main()
