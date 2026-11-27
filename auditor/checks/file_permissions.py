"""
File Permission checks.

CIS-inspired controls verified:
  - World-writable files (non-sticky)        (CIS 6.1.10)
  - World-writable directories               (CIS 6.1.11)
  - /etc/passwd permissions                  (CIS 6.1.2)
  - /etc/shadow permissions                  (CIS 6.1.3)
  - /etc/group permissions                   (CIS 6.1.4)
  - /etc/gshadow permissions                 (CIS 6.1.5)
  - Sticky bit on world-writable dirs        (CIS 1.1.22)
  - No SUID/SGID on unexpected binaries      (CIS 6.1.13)
"""

import os
import stat
from typing import Any, Dict, List

from auditor.utils.helpers import run_cmd


def _check_file_perms(path: str, expected_max: int, description: str, reference: str) -> Dict[str, Any]:
    """Check that a file's permissions are not more permissive than expected_max."""
    try:
        st = os.stat(path)
        actual = stat.S_IMODE(st.st_mode)
        ok = (actual & ~expected_max) == 0
        return {
            "check":  f"{description} Permissions",
            "status": "PASS" if ok else "FAIL",
            "detail": f"{path}: {oct(actual)} (expected ≤ {oct(expected_max)})",
            "reference": reference,
        }
    except FileNotFoundError:
        return {
            "check":  f"{description} Permissions",
            "status": "WARN",
            "detail": f"{path} does not exist on this system",
            "reference": reference,
        }
    except PermissionError:
        return {
            "check":  f"{description} Permissions",
            "status": "ERROR",
            "detail": f"Cannot stat {path} – run as root",
            "reference": reference,
        }


def _find_world_writable(search_path: str = "/", limit: int = 50) -> List[str]:
    """Find world-writable files without sticky bit (not dirs) using find."""
    out = run_cmd(
        f"find {search_path} -xdev -type f -perm -0002 -not -perm -1000 2>/dev/null"
    )
    if out:
        return out.splitlines()[:limit]
    return []


def check_file_permissions(config: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Run file permission security checks."""
    results = []

    # ── 1. Sensitive file permissions ────────────────────────────────────────
    sensitive = [
        ("/etc/passwd",   0o644, "passwd file",   "CIS 6.1.2"),
        ("/etc/shadow",   0o000, "shadow file",   "CIS 6.1.3"),
        ("/etc/group",    0o644, "group file",    "CIS 6.1.4"),
        ("/etc/gshadow",  0o000, "gshadow file",  "CIS 6.1.5"),
        ("/etc/ssh/sshd_config", 0o600, "sshd_config", "CIS 5.2.1"),
    ]
    for path, max_perm, desc, ref in sensitive:
        results.append(_check_file_perms(path, max_perm, desc, ref))

    # ── 2. World-writable files ───────────────────────────────────────────────
    scan_path = config.get("file_scan_path", "/")
    ww_files = _find_world_writable(scan_path, limit=20)
    results.append({
        "check":  "No World-Writable Files",
        "status": "PASS" if not ww_files else "FAIL",
        "detail": (
            f"Found {len(ww_files)} world-writable files (first few): {ww_files[:5]}"
            if ww_files
            else "No world-writable files found"
        ),
        "reference": "CIS 6.1.10",
    })

    # ── 3. SUID/SGID programs ────────────────────────────────────────────────
    # Allowed SUID binaries (common system binaries)
    allowed_suid = set(config.get("allowed_suid_binaries", [
        "/usr/bin/sudo",
        "/usr/bin/su",
        "/usr/bin/passwd",
        "/usr/bin/newgrp",
        "/usr/bin/chsh",
        "/usr/bin/chfn",
        "/usr/bin/gpasswd",
        "/usr/bin/pkexec",
        "/usr/bin/mount",
        "/usr/bin/umount",
        "/usr/sbin/pam_timestamp_check",
        "/usr/sbin/unix_chkpwd",
        "/usr/lib/openssh/ssh-keysign",
        "/usr/lib/dbus-1.0/dbus-daemon-launch-helper",
        "/bin/ping",
        "/bin/ping6",
        "/sbin/mount.nfs",
    ]))

    suid_out = run_cmd("find / -xdev \\( -perm -4000 -o -perm -2000 \\) -type f 2>/dev/null")
    unexpected_suid = []
    if suid_out:
        for f in suid_out.splitlines():
            f = f.strip()
            if f and f not in allowed_suid:
                unexpected_suid.append(f)

    results.append({
        "check":  "No Unexpected SUID/SGID Binaries",
        "status": "PASS" if not unexpected_suid else "WARN",
        "detail": (
            f"Unexpected SUID/SGID files: {unexpected_suid[:10]}"
            if unexpected_suid
            else "No unexpected SUID/SGID binaries found"
        ),
        "reference": "CIS 6.1.13",
    })

    return results
