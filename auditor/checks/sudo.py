"""
Sudo Security checks.

CIS-inspired controls verified:
  - sudo is installed                        (CIS 5.3.1)
  - No NOPASSWD entries in sudoers           (CIS 5.3.4)
  - No wildcard commands                     (CIS 5.3.5)
  - sudo logs to syslog                      (CIS 5.3.6)
  - Use_pty is set                           (CIS 5.3.7)
"""

import re
from pathlib import Path
from typing import Any, Dict, List

from auditor.utils.helpers import read_file_lines, run_cmd


def _all_sudoers_lines() -> List[str]:
    """Collect all effective sudoers lines from /etc/sudoers and /etc/sudoers.d/."""
    lines: List[str] = []
    main = read_file_lines("/etc/sudoers")
    if main:
        lines.extend(main)

    sudoers_d = Path("/etc/sudoers.d")
    if sudoers_d.is_dir():
        for f in sudoers_d.iterdir():
            if f.is_file() and not f.name.endswith("~"):
                extra = read_file_lines(str(f))
                if extra:
                    lines.extend(extra)
    return lines


def check_sudo_security(config: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Run all sudo-related security checks."""
    results = []

    # ── 1. sudo installed ────────────────────────────────────────────────────
    sudo_path = run_cmd("which sudo")
    sudo_installed = bool(sudo_path and sudo_path.strip())
    results.append({
        "check":  "sudo Installed",
        "status": "PASS" if sudo_installed else "FAIL",
        "detail": f"sudo path: {sudo_path.strip() if sudo_path else 'not found'}",
        "reference": "CIS 5.3.1",
    })

    if not sudo_installed:
        return results

    # ── 2. NOPASSWD entries ──────────────────────────────────────────────────
    all_lines = _all_sudoers_lines()
    nopasswd_entries = []
    wildcard_entries = []
    logfile_ok = False
    syslog_ok  = False
    use_pty_ok = False

    for line in all_lines:
        stripped = line.strip()
        if stripped.startswith("#") or not stripped:
            continue

        if "NOPASSWD" in stripped:
            nopasswd_entries.append(stripped)
        if re.search(r"ALL\s*=\s*\(.*\)\s*ALL", stripped) and "NOPASSWD" in stripped:
            wildcard_entries.append(stripped)
        if re.match(r"Defaults.*logfile\s*=", stripped, re.IGNORECASE):
            logfile_ok = True
        if re.match(r"Defaults.*syslog\s*=", stripped, re.IGNORECASE):
            syslog_ok = True
        if re.match(r"Defaults.*use_pty", stripped, re.IGNORECASE):
            use_pty_ok = True

    results.append({
        "check":  "Sudo No NOPASSWD Entries",
        "status": "PASS" if not nopasswd_entries else "FAIL",
        "detail": (
            f"NOPASSWD found in: {nopasswd_entries[:5]}"
            if nopasswd_entries
            else "No NOPASSWD entries found"
        ),
        "reference": "CIS 5.3.4",
    })

    # ── 3. Wildcard sudo ALL ─────────────────────────────────────────────────
    # Flag entries that grant NOPASSWD ALL
    results.append({
        "check":  "Sudo No Unrestricted Wildcard Access",
        "status": "PASS" if not wildcard_entries else "FAIL",
        "detail": (
            f"Dangerous entries: {wildcard_entries[:3]}"
            if wildcard_entries
            else "No unrestricted NOPASSWD ALL entries"
        ),
        "reference": "CIS 5.3.5",
    })

    # ── 4. sudo logging ──────────────────────────────────────────────────────
    results.append({
        "check":  "Sudo Logging Configured",
        "status": "PASS" if (logfile_ok or syslog_ok) else "WARN",
        "detail": (
            f"logfile={logfile_ok}, syslog={syslog_ok}"
        ),
        "reference": "CIS 5.3.6",
    })

    # ── 5. use_pty ───────────────────────────────────────────────────────────
    results.append({
        "check":  "Sudo use_pty Configured",
        "status": "PASS" if use_pty_ok else "WARN",
        "detail": (
            "Defaults use_pty is set"
            if use_pty_ok
            else "Defaults use_pty not found in sudoers"
        ),
        "reference": "CIS 5.3.7",
    })

    return results
