#!/usr/bin/env python3
"""
Automated SSH Brute Force Detection and Mitigation Script.

Monitors Linux authentication logs for repeated failed SSH login attempts
and blocks offending IP addresses using firewalld.
"""

import json
import logging
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

# Regex matching standard RHEL /var/log/secure failed SSH password entries
FAILED_SSH_PATTERN = re.compile(
    r"Failed password for (?:invalid user )?\S+ from (\d{1,3}(?:\.\d{1,3}){3})"
)


def load_config(config_path: str = "config.json") -> dict:
    """Load configuration settings from a JSON file."""
    path = Path(config_path)
    if not path.exists():
        raise FileNotFoundError(f"Configuration file not found: {config_path}")

    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def setup_logging(audit_log_path: str) -> None:
    """Configure audit logging to both a file and the console."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        handlers=[
            logging.FileHandler(audit_log_path, encoding="utf-8"),
            logging.StreamHandler(sys.stdout),
        ],
    )


def block_ip(ip_address: str, dry_run: bool = True) -> bool:
    """Block an IP address using firewalld rich rules."""
    if dry_run:
        logging.info("[DRY RUN] Would block IP: %s", ip_address)
        return True

    cmd = [
        "firewall-cmd",
        "--permanent",
        f"--add-rich-rule=rule family='ipv4' source address='{ip_address}' reject",
    ]
    try:
        subprocess.run(cmd, check=True, capture_output=True, text=True)
        subprocess.run(
            ["firewall-cmd", "--reload"],
            check=True,
            capture_output=True,
            text=True,
        )
        logging.info("Blocked IP via firewalld: %s", ip_address)
        return True
    except subprocess.CalledProcessError as err:
        logging.error("Failed to block %s: %s", ip_address, err.stderr.strip())
        return False


def analyze_log(config: dict) -> None:
    """Parse the SSH log file and mitigate IPs exceeding the failure threshold."""
    log_path = Path(config["log_file"])
    threshold = int(config["failed_threshold"])
    whitelist = set(config.get("whitelist", []))
    dry_run = bool(config.get("dry_run", True))

    if not log_path.exists():
        logging.error("Log file not found: %s", log_path)
        return

    failed_attempts = defaultdict(int)
    blocked_ips = set()

    with log_path.open("r", encoding="utf-8", errors="ignore") as log_file:
        for line in log_file:
            match = FAILED_SSH_PATTERN.search(line)
            if not match:
                continue

            ip_address = match.group(1)
            if ip_address in whitelist or ip_address in blocked_ips:
                continue

            failed_attempts[ip_address] += 1
            if failed_attempts[ip_address] >= threshold:
                logging.warning(
                    "Threshold reached (%d attempts) for IP: %s",
                    failed_attempts[ip_address],
                    ip_address,
                )
                if block_ip(ip_address, dry_run=dry_run):
                    blocked_ips.add(ip_address)


def main() -> None:
    """Entry point for the SSH brute-force mitigator."""
    try:
        config = load_config()
    except (FileNotFoundError, json.JSONDecodeError) as err:
        print(f"Configuration error: {err}", file=sys.stderr)
        sys.exit(1)

    setup_logging(config.get("audit_log", "blocked_ips.log"))
    logging.info("Starting SSH brute-force log analysis (dry_run=%s)", config.get("dry_run", True))
    analyze_log(config)
    logging.info("Log analysis complete.")


if __name__ == "__main__":
    main()