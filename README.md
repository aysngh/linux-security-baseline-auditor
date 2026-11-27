# Linux Security Baseline Auditor

> A **CIS-inspired** security auditing tool for RHEL 8/9 and Ubuntu Linux servers.

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://python.org)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Platform: Linux](https://img.shields.io/badge/platform-Linux-lightgrey.svg)](https://kernel.org)

> ⚠️ **Disclaimer**: This tool is **CIS-inspired** and provides security recommendations based on common hardening best practices. It is **not** a certified CIS Benchmark compliance scanner and should not be used as a substitute for formal compliance auditing.

---

## 📋 Features

| Security Check | What Is Verified |
|---|---|
| **SSH Security** | Root login, password auth, X11 forwarding, idle timeouts, max auth tries |
| **User Management** | UID 0 accounts, duplicate UIDs/names, system account shells |
| **Password Policy** | Max/min age, warning days, PAM complexity, SHA-512 hashing |
| **Sudo Security** | NOPASSWD entries, wildcard access, logging, `use_pty` |
| **Firewall** | `firewalld` / `ufw` / `iptables` status and policy |
| **SELinux / AppArmor** | Enforcing mode (RHEL), AppArmor enabled (Ubuntu) |
| **Services** | 20+ unnecessary/risky services checked |
| **File Permissions** | World-writable files, sensitive file perms, SUID/SGID binaries |
| **Audit Logging** | `auditd` status, rules configured, `rsyslog`/`syslog-ng` |
| **OS Information** | Distribution, kernel, architecture, uptime |

---

## 🚀 Quick Start

### Requirements
- Python 3.10 or later
- Linux (RHEL 8/9 or Ubuntu 20.04+)
- **Root / sudo privileges** for complete results

### Install

```bash
# Clone the repository
git clone https://github.com/yourusername/linux-security-baseline-auditor.git
cd linux-security-baseline-auditor

# Install Python dependencies
pip install -r requirements.txt

# (Optional) Install system audit tools
sudo bash scripts/install_deps.sh
```

### Run

```bash
# Default: terminal output
sudo python3 audit.py

# Generate HTML report
sudo python3 audit.py --output html

# Generate JSON report (for CI/CD integration)
sudo python3 audit.py --output json

# Generate all formats at once
sudo python3 audit.py --output all

# Use strict security policy
sudo python3 audit.py --config config/strict_policy.yaml

# Verbose output (show details for PASS checks too)
sudo python3 audit.py --verbose
```

### Convenience Script

```bash
chmod +x scripts/quick_audit.sh
sudo ./scripts/quick_audit.sh           # terminal output
sudo ./scripts/quick_audit.sh --html    # HTML report
sudo ./scripts/quick_audit.sh --json    # JSON report
sudo ./scripts/quick_audit.sh --all     # all formats
sudo ./scripts/quick_audit.sh --strict  # strict policy
```

---

## 📊 Sample Output

```
=======================================================
            LINUX SECURITY BASELINE AUDITOR
=======================================================
  Hostname : server01
  OS       : Red Hat Enterprise Linux 9.3
  Kernel   : 5.14.0-362.8.1.el9_3.x86_64
  Arch     : x86_64
  Uptime   : up 2 days, 4 hours
  Date     : 2024-11-27 10:30:00
=======================================================

  Security Assessment:

  ── SSH Security
  [PASS] SSH Root Login Disabled
  [FAIL] SSH Password Authentication Disabled
           PasswordAuthentication = yes
           Ref: CIS 5.2.11
  [PASS] SSH Empty Passwords Disallowed
  [WARN] SSH X11 Forwarding Disabled

  ── Password Policy
  [PASS] Password Maximum Age
  [FAIL] Password Complexity Configured
           pam_pwquality / pam_cracklib not found in PAM config

  ...

-------------------------------------------------------
  Total Checks : 32
  Passed       : 24
  Failed       : 5
  Warnings     : 3

  Security Posture : NEEDS ATTENTION
-------------------------------------------------------
```

---

## 📁 Project Structure

```
linux-security-baseline-auditor/
├── audit.py                    # Main CLI entry point
├── pyproject.toml              # Project metadata
├── requirements.txt            # Runtime dependencies
├── requirements-dev.txt        # Development dependencies
│
├── auditor/                    # Core package
│   ├── runner.py               # Orchestrates all checks
│   ├── checks/                 # Security check modules
│   │   ├── ssh.py              # SSH configuration checks
│   │   ├── users.py            # User management checks
│   │   ├── password.py         # Password policy checks
│   │   ├── sudo.py             # Sudo security checks
│   │   ├── firewall.py         # Firewall status checks
│   │   ├── selinux.py          # SELinux / AppArmor checks
│   │   ├── services.py         # Service enumeration checks
│   │   ├── file_permissions.py # File permission checks
│   │   └── audit_logging.py    # Audit & logging checks
│   ├── reporters/              # Output formatters
│   │   ├── terminal.py         # Coloured terminal output
│   │   ├── json_reporter.py    # JSON output
│   │   └── html_reporter.py    # Self-contained HTML report
│   └── utils/                  # Shared utilities
│       ├── helpers.py          # subprocess / file I/O helpers
│       └── os_info.py          # OS information collector
│
├── config/                     # Security policy configs
│   ├── default_policy.yaml     # Standard CIS-inspired policy
│   └── strict_policy.yaml      # Stricter Level-2 inspired policy
│
├── scripts/                    # Helper shell scripts
│   ├── quick_audit.sh          # Convenience wrapper
│   └── install_deps.sh         # Dependency installer
│
├── tests/                      # Test suite
│   ├── test_checks.py          # Unit tests for check modules
│   ├── test_runner.py          # Integration tests for runner
│   └── test_utils.py           # Tests for utility functions
│
└── reports/                    # Generated reports (git-ignored)
```

---

## ⚙️ Configuration

Security policy thresholds are fully configurable via YAML:

```yaml
# config/default_policy.yaml

ssh_max_auth_tries: 4       # CIS 5.2.6
password_max_days: 90       # CIS 5.4.1.1
password_min_days: 7        # CIS 5.4.1.2
password_min_length: 12     # CIS 5.3.1
inactive_account_days: 30   # CIS 5.4.1.4

# Allow specific SUID binaries
allowed_suid_binaries:
  - /usr/bin/sudo
  - /usr/bin/passwd

# Allow specific services (e.g. if running a mail server)
allowed_services:
  - postfix
```

Pass a custom config file:
```bash
sudo python3 audit.py --config /path/to/my_policy.yaml
```

---

## 🧪 Running Tests

```bash
# Install dev dependencies
pip install -r requirements-dev.txt

# Run all tests
pytest

# Run with coverage
pytest --cov=auditor --cov-report=term-missing

# Run a specific test module
pytest tests/test_checks.py -v
```

---

## 📤 Output Formats

| Format | Use Case |
|--------|----------|
| **Terminal** | Interactive audits with ANSI colour |
| **JSON** | CI/CD pipeline integration, SIEM ingestion |
| **HTML** | Management reports, documentation |

Reports are saved to the `reports/` directory with auto-generated timestamped filenames.

---

## 🏗️ Supported Platforms

| Distribution | Versions | Status |
|---|---|---|
| Red Hat Enterprise Linux | 8, 9 | ✅ Supported |
| Rocky Linux / AlmaLinux | 8, 9 | ✅ Supported |
| Ubuntu | 20.04, 22.04, 24.04 | ✅ Supported |
| Debian | 11, 12 | ✅ Supported |
| CentOS Stream | 8, 9 | ✅ Supported |

---

## 🔐 CIS Control Mapping

| CIS Section | Coverage |
|---|---|
| 1.x – Initial Setup | SELinux / AppArmor, filesystem mounts |
| 2.x – Services | 20+ risky service checks |
| 3.x – Network | Firewall rules and policy |
| 4.x – Logging | auditd, rsyslog, log file permissions |
| 5.x – Access / Auth | SSH, sudo, password policy, accounts |
| 6.x – System Maintenance | File permissions, SUID/SGID binaries |

---

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/my-check`
3. Add your check module in `auditor/checks/`
4. Add corresponding tests in `tests/`
5. Submit a pull request

---

## 📄 License

MIT License – see [LICENSE](LICENSE) for details.

---

> Built as a portfolio project demonstrating Linux security knowledge, Python tooling, and CIS-inspired hardening practices.
