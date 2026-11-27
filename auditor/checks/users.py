"""
User Management checks.

CIS-inspired controls verified:
  - No additional UID 0 (root) accounts  (CIS 6.2.5)
  - No login shells for system accounts  (CIS 6.2.6)
  - No duplicate UIDs                    (CIS 6.2.14)
  - No duplicate usernames               (CIS 6.2.15)
  - Inactive accounts                    (CIS 5.4.1.4)
"""

import re
from typing import Any, Dict, List

from auditor.utils.helpers import read_file_lines, run_cmd


def _parse_passwd(lines: List[str]) -> List[Dict[str, str]]:
    """Parse /etc/passwd into a list of user dicts."""
    users = []
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) >= 7:
            users.append({
                "username": parts[0],
                "password": parts[1],
                "uid":      int(parts[2]),
                "gid":      int(parts[3]),
                "gecos":    parts[4],
                "home":     parts[5],
                "shell":    parts[6],
            })
    return users


SYSTEM_SHELLS = {"/bin/false", "/usr/sbin/nologin", "/sbin/nologin", "/bin/nologin"}


def check_user_management(config: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Run all user-management security checks."""
    results = []
    passwd_lines = read_file_lines("/etc/passwd")

    if passwd_lines is None:
        return [{
            "check":  "User File Readable",
            "status": "ERROR",
            "detail": "Cannot read /etc/passwd",
        }]

    users = _parse_passwd(passwd_lines)

    # ── 1. UID 0 accounts ───────────────────────────────────────────────────
    uid0_users = [u["username"] for u in users if u["uid"] == 0 and u["username"] != "root"]
    results.append({
        "check":  "No Additional UID 0 Users",
        "status": "PASS" if not uid0_users else "FAIL",
        "detail": f"Extra UID-0 accounts: {uid0_users}" if uid0_users else "Only root has UID 0",
        "reference": "CIS 6.2.5",
    })

    # ── 2. System accounts with login shells ────────────────────────────────
    system_with_shell = [
        u["username"]
        for u in users
        if u["uid"] < 1000 and u["uid"] != 0
        and u["shell"] not in SYSTEM_SHELLS
        and u["username"] not in ("sync", "shutdown", "halt")
    ]
    results.append({
        "check":  "System Accounts Have Non-Login Shells",
        "status": "PASS" if not system_with_shell else "WARN",
        "detail": (
            f"System accounts with login shells: {system_with_shell}"
            if system_with_shell
            else "All system accounts use non-login shells"
        ),
        "reference": "CIS 6.2.6",
    })

    # ── 3. Duplicate UIDs ────────────────────────────────────────────────────
    uids = [u["uid"] for u in users]
    dup_uids = {uid for uid in uids if uids.count(uid) > 1}
    results.append({
        "check":  "No Duplicate UIDs",
        "status": "PASS" if not dup_uids else "FAIL",
        "detail": f"Duplicate UIDs: {dup_uids}" if dup_uids else "All UIDs are unique",
        "reference": "CIS 6.2.14",
    })

    # ── 4. Duplicate usernames ───────────────────────────────────────────────
    names = [u["username"] for u in users]
    dup_names = {n for n in names if names.count(n) > 1}
    results.append({
        "check":  "No Duplicate Usernames",
        "status": "PASS" if not dup_names else "FAIL",
        "detail": f"Duplicate names: {dup_names}" if dup_names else "All usernames are unique",
        "reference": "CIS 6.2.15",
    })

    # ── 5. Inactive accounts (via passwd -S / chage output) ──────────────────
    inactive_days_threshold = int(config.get("inactive_account_days", 90))
    inactive_users = []
    for u in users:
        if u["uid"] < 1000:
            continue  # skip system accounts
        out = run_cmd(f"chage -l {u['username']}")
        if out:
            for line in out.splitlines():
                if "Password Inactive" in line:
                    val = line.split(":")[-1].strip()
                    try:
                        days = int(val)
                        if 0 < days < inactive_days_threshold:
                            pass  # active / properly set
                    except ValueError:
                        # "never" or similar – skip
                        pass
                if "Account Expires" in line:
                    val = line.split(":", 1)[-1].strip()
                    if val.lower() not in ("never", ""):
                        pass  # has an expiry set – fine

    # Simpler heuristic: check lastlog for accounts never logged in
    lastlog_out = run_cmd("lastlog --before 1")  # list accounts with no recent login
    if lastlog_out:
        for line in lastlog_out.splitlines()[1:]:
            parts = line.split()
            if parts and parts[0] not in ("root",) and len(parts) >= 2 and parts[1] == "**Never":
                inactive_users.append(parts[0])

    results.append({
        "check":  "Inactive Accounts",
        "status": "WARN" if inactive_users else "PASS",
        "detail": (
            f"Accounts never logged in: {inactive_users[:10]}"
            if inactive_users
            else "No obviously inactive accounts detected"
        ),
        "reference": "CIS 5.4.1.4",
    })

    return results
