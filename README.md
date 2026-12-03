# Automated SSH Brute-Force Detection and Mitigation

## Project Objectives
This project automates the detection and mitigation of SSH brute-force login attempts on Red Hat Enterprise Linux (RHEL) systems. By parsing system authentication logs (`/var/log/secure`) and integrating directly with `firewalld`, the script reduces incident response time from manual log review to automated, threshold-based IP blocking.

## Features
- **Automated Log Parsing:** Uses regular expressions to identify failed SSH password attempts (`Failed password`) in `/var/log/secure`.
- **Configurable Thresholds & Whitelisting:** Reads settings from an external `config.json` file so administrators can adjust the failure threshold, log paths, and trusted IPs (e.g., `127.0.0.1`, `::1`) without modifying source code.
- **Dry-Run Testing Mode:** Supports a `dry_run` flag to safely validate log parsing and threshold detection before applying live firewall rules.
- **Automated Firewall Mitigation:** Executes `firewall-cmd` rich rules to permanently reject offending IPv4 addresses and reloads `firewalld` automatically.
- **Audit Logging:** Records all threshold alerts, dry-run simulations, and live firewall blocks with timestamps to both the console and a local audit log (`blocked_ips.log`).

## Prerequisites & Dependencies
- **Operating System:** Red Hat Enterprise Linux (RHEL) 9 (or compatible Linux distribution using `/var/log/secure` and `firewalld`).
- **Python:** Python 3.8 or higher (uses only Python standard library modules: `json`, `logging`, `re`, `subprocess`, `sys`, `collections`, `pathlib`).
- **System Services:** Active `sshd` and `firewalld` services.
- **Privileges:** Root or `sudo` privileges (required to read `/var/log/secure` and modify `firewalld` rules).

## Setup & Installation
1. Clone the repository onto your RHEL system:
   ```bash
   git clone [https://github.com/brucewaynethebat/CYB333-Final-Project.git](https://github.com/brucewaynethebat/CYB333-Final-Project.git)
   cd CYB333-Final-Project