from pathlib import Path
import shutil
import subprocess

class LogReader:
    """Read local log files or systemd journal without modifying either."""

    def read(self, source):
        source = Path(source)
        if source.exists() and source.is_file():
            try:
                with source.open("r", encoding="utf-8", errors="replace") as handle:
                    return handle.readlines(), str(source)
            except PermissionError as exc:
                raise PermissionError(
                    f"Permission denied for {source}. Try a readable log or ask an administrator "
                    "to grant read access. Do not run the whole app as root."
                ) from exc

        if str(source) == "journal":
            if not shutil.which("journalctl"):
                raise RuntimeError("journalctl is not installed or not in PATH.")
            result = subprocess.run(
                ["journalctl", "--no-pager", "-n", "1000", "-o", "short-iso"],
                capture_output=True, text=True, check=False, timeout=20
            )
            if result.returncode != 0:
                raise RuntimeError(result.stderr.strip() or "journalctl returned an error.")
            return result.stdout.splitlines(True), "systemd journal (latest 1000 entries)"

        raise FileNotFoundError(f"Log file not found: {source}")
