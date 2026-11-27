"""
SELinux / AppArmor checks.

CIS-inspired controls verified:
  - SELinux installed and enforcing   (CIS 1.6.1 – RHEL)
  - AppArmor enabled and enforcing    (CIS 1.6.1 – Ubuntu/Debian)
"""

from typing import Any, Dict, List

from auditor.utils.helpers import read_file_lines, run_cmd


def _check_selinux() -> List[Dict[str, Any]]:
    results = []
    # getenforce is the canonical command
    ge_out = run_cmd("getenforce")
    if ge_out:
        mode = ge_out.strip()
        results.append({
            "check":  "SELinux Status",
            "status": "PASS" if mode == "Enforcing" else "FAIL",
            "detail": f"SELinux mode: {mode}",
            "reference": "CIS 1.6.1.2",
        })

        # Also validate /etc/selinux/config
        cfg_lines = read_file_lines("/etc/selinux/config")
        if cfg_lines:
            configured_mode = None
            for line in cfg_lines:
                line = line.strip()
                if line.startswith("SELINUX=") and not line.startswith("SELINUXTYPE="):
                    configured_mode = line.split("=", 1)[1].strip()
            if configured_mode:
                results.append({
                    "check":  "SELinux Configured Mode",
                    "status": "PASS" if configured_mode.lower() == "enforcing" else "FAIL",
                    "detail": f"/etc/selinux/config SELINUX={configured_mode}",
                    "reference": "CIS 1.6.1.3",
                })
    return results


def _check_apparmor() -> List[Dict[str, Any]]:
    results = []
    aa_status = run_cmd("aa-status --enabled")
    if aa_status is not None:
        enabled = aa_status.strip() == "0" or "apparmor module is loaded" in (run_cmd("aa-status") or "").lower()
        results.append({
            "check":  "AppArmor Status",
            "status": "PASS" if enabled else "FAIL",
            "detail": f"AppArmor is {'enabled' if enabled else 'disabled'}",
            "reference": "CIS 1.6.1",
        })

        # Count profiles in enforce mode
        aa_full = run_cmd("aa-status")
        if aa_full:
            for line in aa_full.splitlines():
                if "profiles are in enforce mode" in line:
                    try:
                        count = int(line.strip().split()[0])
                        results.append({
                            "check":  "AppArmor Enforce Mode Profiles",
                            "status": "PASS" if count > 0 else "WARN",
                            "detail": f"{count} profiles in enforce mode",
                            "reference": "CIS 1.6.1",
                        })
                    except (ValueError, IndexError):
                        pass
    return results


def check_selinux(config: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Check SELinux (RHEL) or AppArmor (Ubuntu) status."""
    # Try SELinux first
    results = _check_selinux()
    if results:
        return results

    # Fall back to AppArmor
    results = _check_apparmor()
    if results:
        return results

    return [{
        "check":  "MAC Framework (SELinux / AppArmor)",
        "status": "FAIL",
        "detail": "Neither SELinux nor AppArmor appears to be active",
        "reference": "CIS 1.6.1",
    }]
