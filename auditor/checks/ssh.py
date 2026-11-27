"""
SSH Security checks.

CIS-inspired controls verified:
  - Root login disabled            (CIS 5.2.8)
  - Password authentication off    (CIS 5.2.11)
  - Protocol version               (CIS 5.2.1)
  - Permitted empty passwords      (CIS 5.2.9)
  - X11 forwarding disabled        (CIS 5.2.4)
  - Max auth tries                 (CIS 5.2.6)
  - SSH idle timeout               (CIS 5.2.14)
"""

import re
from typing import Any, Dict, List

from auditor.utils.helpers import read_file_lines, run_cmd

# Default SSH config path
SSH_CONFIG = "/etc/ssh/sshd_config"


def _get_effective_value(key: str, lines: List[str]) -> str | None:
    """Return the last (effective) uncommented value for a config key."""
    value = None
    pattern = re.compile(rf"^\s*{re.escape(key)}\s+(\S+)", re.IGNORECASE)
    for line in lines:
        m = pattern.match(line)
        if m:
            value = m.group(1)
    return value


def check_ssh_security(config: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Run all SSH-related security checks."""
    ssh_config_path = config.get("ssh_config_path", SSH_CONFIG)
    lines = read_file_lines(ssh_config_path)
    results = []

    if lines is None:
        return [{
            "check":  "SSH Config Readable",
            "status": "ERROR",
            "detail": f"Cannot read {ssh_config_path}. Run as root.",
        }]

    # ── 1. Root Login ────────────────────────────────────────────────────────
    root_login = _get_effective_value("PermitRootLogin", lines) or "yes"
    results.append({
        "check":  "SSH Root Login Disabled",
        "status": "PASS" if root_login.lower() in ("no", "without-password", "prohibit-password") else "FAIL",
        "detail": f"PermitRootLogin = {root_login}",
        "reference": "CIS 5.2.8",
    })

    # ── 2. Password Authentication ───────────────────────────────────────────
    pwd_auth = _get_effective_value("PasswordAuthentication", lines) or "yes"
    results.append({
        "check":  "SSH Password Authentication Disabled",
        "status": "PASS" if pwd_auth.lower() == "no" else "FAIL",
        "detail": f"PasswordAuthentication = {pwd_auth}",
        "reference": "CIS 5.2.11",
    })

    # ── 3. Empty Passwords ───────────────────────────────────────────────────
    empty_pwd = _get_effective_value("PermitEmptyPasswords", lines) or "no"
    results.append({
        "check":  "SSH Empty Passwords Disallowed",
        "status": "PASS" if empty_pwd.lower() == "no" else "FAIL",
        "detail": f"PermitEmptyPasswords = {empty_pwd}",
        "reference": "CIS 5.2.9",
    })

    # ── 4. X11 Forwarding ───────────────────────────────────────────────────
    x11 = _get_effective_value("X11Forwarding", lines) or "yes"
    results.append({
        "check":  "SSH X11 Forwarding Disabled",
        "status": "PASS" if x11.lower() == "no" else "WARN",
        "detail": f"X11Forwarding = {x11}",
        "reference": "CIS 5.2.4",
    })

    # ── 5. Max Auth Tries ────────────────────────────────────────────────────
    max_tries_str = _get_effective_value("MaxAuthTries", lines) or "6"
    try:
        max_tries = int(max_tries_str)
        threshold = int(config.get("ssh_max_auth_tries", 4))
        results.append({
            "check":  "SSH Max Auth Tries",
            "status": "PASS" if max_tries <= threshold else "FAIL",
            "detail": f"MaxAuthTries = {max_tries} (policy ≤ {threshold})",
            "reference": "CIS 5.2.6",
        })
    except ValueError:
        results.append({
            "check":  "SSH Max Auth Tries",
            "status": "WARN",
            "detail": f"Could not parse MaxAuthTries value: {max_tries_str}",
            "reference": "CIS 5.2.6",
        })

    # ── 6. Idle Timeout ─────────────────────────────────────────────────────
    client_alive_interval = _get_effective_value("ClientAliveInterval", lines) or "0"
    client_alive_max      = _get_effective_value("ClientAliveCountMax",  lines) or "3"
    try:
        idle_ok = int(client_alive_interval) > 0 and int(client_alive_max) <= 3
        results.append({
            "check":  "SSH Idle Timeout Configured",
            "status": "PASS" if idle_ok else "WARN",
            "detail": f"ClientAliveInterval = {client_alive_interval}, ClientAliveCountMax = {client_alive_max}",
            "reference": "CIS 5.2.14",
        })
    except ValueError:
        pass

    # ── 7. Protocol (sshd ≥ 7.4 ignores 'Protocol'; flag only if explicitly 1)
    protocol = _get_effective_value("Protocol", lines)
    if protocol is not None:
        results.append({
            "check":  "SSH Protocol Version",
            "status": "PASS" if protocol == "2" else "FAIL",
            "detail": f"Protocol = {protocol}",
            "reference": "CIS 5.2.1",
        })

    return results
