from pathlib import Path

FAILED_LOGIN_THRESHOLD = 5

DEFAULT_LOG_FILES = {
    "Authentication log": Path("/var/log/auth.log"),
    "System log": Path("/var/log/syslog"),
    "Kernel log": Path("/var/log/kern.log"),
}
