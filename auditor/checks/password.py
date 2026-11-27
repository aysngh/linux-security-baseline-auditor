"""
Password Policy checks.

CIS-inspired controls verified:
  - Maximum password age           (CIS 5.4.1.1)
  - Minimum password age           (CIS 5.4.1.2)
  - Minimum password length        (CIS 5.4.1.3)
  - Password warning days          (CIS 5.4.1.4)
  - Password complexity (PAM)      (CIS 5.3.1)
  - SHA-512 password hashing       (CIS 5.3.4)
"""

import re
from typing import Any, Dict, List

from auditor.utils.helpers import read_file_lines, run_cmd


def _get_login_defs_value(key: str, lines: List[str]) -> str | None:
    for line in lines:
        line = line.strip()
        if line.startswith("#") or not line:
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[0].upper() == key.upper():
            return parts[1]
    return None


def check_password_policy(config: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Run all password-policy security checks."""
    results = []
    login_defs = read_file_lines("/etc/login.defs")

    if login_defs is None:
        return [{
            "check":  "Login Defs Readable",
            "status": "ERROR",
            "detail": "Cannot read /etc/login.defs",
        }]

    policy_max_days  = int(config.get("password_max_days", 90))
    policy_min_days  = int(config.get("password_min_days", 7))
    policy_warn_days = int(config.get("password_warn_days", 7))
    policy_min_len   = int(config.get("password_min_length", 12))

    # ── 1. Max password age ──────────────────────────────────────────────────
    max_days_str = _get_login_defs_value("PASS_MAX_DAYS", login_defs)
    if max_days_str:
        try:
            max_days = int(max_days_str)
            results.append({
                "check":  "Password Maximum Age",
                "status": "PASS" if max_days <= policy_max_days else "FAIL",
                "detail": f"PASS_MAX_DAYS = {max_days} (policy ≤ {policy_max_days})",
                "reference": "CIS 5.4.1.1",
            })
        except ValueError:
            results.append({
                "check": "Password Maximum Age",
                "status": "WARN",
                "detail": f"Cannot parse PASS_MAX_DAYS: {max_days_str}",
                "reference": "CIS 5.4.1.1",
            })
    else:
        results.append({
            "check":  "Password Maximum Age",
            "status": "FAIL",
            "detail": "PASS_MAX_DAYS not set in /etc/login.defs",
            "reference": "CIS 5.4.1.1",
        })

    # ── 2. Min password age ──────────────────────────────────────────────────
    min_days_str = _get_login_defs_value("PASS_MIN_DAYS", login_defs)
    if min_days_str:
        try:
            min_days = int(min_days_str)
            results.append({
                "check":  "Password Minimum Age",
                "status": "PASS" if min_days >= policy_min_days else "FAIL",
                "detail": f"PASS_MIN_DAYS = {min_days} (policy ≥ {policy_min_days})",
                "reference": "CIS 5.4.1.2",
            })
        except ValueError:
            pass
    else:
        results.append({
            "check":  "Password Minimum Age",
            "status": "FAIL",
            "detail": "PASS_MIN_DAYS not set in /etc/login.defs",
            "reference": "CIS 5.4.1.2",
        })

    # ── 3. Warning days ──────────────────────────────────────────────────────
    warn_days_str = _get_login_defs_value("PASS_WARN_AGE", login_defs)
    if warn_days_str:
        try:
            warn_days = int(warn_days_str)
            results.append({
                "check":  "Password Warning Days",
                "status": "PASS" if warn_days >= policy_warn_days else "FAIL",
                "detail": f"PASS_WARN_AGE = {warn_days} (policy ≥ {policy_warn_days})",
                "reference": "CIS 5.4.1.4",
            })
        except ValueError:
            pass

    # ── 4. PAM complexity / pwquality ────────────────────────────────────────
    pwquality_files = [
        "/etc/security/pwquality.conf",
        "/etc/pam.d/common-password",
        "/etc/pam.d/system-auth",
    ]
    complexity_configured = False
    min_len_ok = False

    for path in pwquality_files:
        lines = read_file_lines(path)
        if lines is None:
            continue
        for line in lines:
            line = line.strip()
            if line.startswith("#"):
                continue
            # minlen directive
            m = re.search(r"minlen\s*=\s*(\d+)", line)
            if m:
                complexity_configured = True
                try:
                    if int(m.group(1)) >= policy_min_len:
                        min_len_ok = True
                except ValueError:
                    pass
            # pam_pwquality or pam_cracklib present means complexity configured
            if "pam_pwquality" in line or "pam_cracklib" in line:
                complexity_configured = True

    results.append({
        "check":  "Password Complexity Configured",
        "status": "PASS" if complexity_configured else "FAIL",
        "detail": (
            f"PAM password complexity is configured (minlen ≥ {policy_min_len}: {'yes' if min_len_ok else 'check minlen'})"
            if complexity_configured
            else "pam_pwquality / pam_cracklib not found in PAM config"
        ),
        "reference": "CIS 5.3.1",
    })

    # ── 5. SHA-512 hashing ───────────────────────────────────────────────────
    encrypt_method = _get_login_defs_value("ENCRYPT_METHOD", login_defs)
    pam_sha512 = False
    for path in ["/etc/pam.d/common-password", "/etc/pam.d/system-auth"]:
        lines = read_file_lines(path)
        if lines:
            if any("sha512" in l.lower() for l in lines):
                pam_sha512 = True

    sha512_ok = (
        (encrypt_method and encrypt_method.upper() == "SHA512")
        or pam_sha512
    )
    results.append({
        "check":  "Password Hashing Uses SHA-512",
        "status": "PASS" if sha512_ok else "FAIL",
        "detail": f"ENCRYPT_METHOD = {encrypt_method or 'not set'}; PAM sha512 = {pam_sha512}",
        "reference": "CIS 5.3.4",
    })

    return results
