"""
Audit Logging checks.

CIS-inspired controls verified:
  - auditd service is active and enabled      (CIS 4.1.1.1)
  - auditd rules configured                   (CIS 4.1.1.2)
  - rsyslog / syslog-ng active                (CIS 4.2.1.1)
  - Log file permissions                      (CIS 4.2.1.3)
"""

import os
from typing import Any, Dict, List

from auditor.utils.helpers import read_file_lines, run_cmd, service_is_active


def check_audit_logging(config: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Run audit and logging security checks."""
    results = []

    # ── 1. auditd service ────────────────────────────────────────────────────
    auditd_active = service_is_active("auditd")
    results.append({
        "check":  "Auditd Service Running",
        "status": "PASS" if auditd_active else "FAIL",
        "detail": f"auditd is {'active' if auditd_active else 'inactive / not running'}",
        "reference": "CIS 4.1.1.1",
    })

    # ── 2. auditd rules present ──────────────────────────────────────────────
    if auditd_active:
        rules_out = run_cmd("auditctl -l 2>/dev/null || ausearch --start today -i 2>/dev/null | head -1")
        auditctl_out = run_cmd("auditctl -l 2>/dev/null")
        has_rules = bool(auditctl_out and "-w" in auditctl_out)
        results.append({
            "check":  "Auditd Rules Configured",
            "status": "PASS" if has_rules else "WARN",
            "detail": f"{'Rules present' if has_rules else 'No audit rules detected – check /etc/audit/rules.d/'}",
            "reference": "CIS 4.1.1.2",
        })

    # ── 3. rsyslog / syslog-ng active ────────────────────────────────────────
    rsyslog_active  = service_is_active("rsyslog")
    syslogng_active = service_is_active("syslog-ng")
    syslog_ok = rsyslog_active or syslogng_active

    results.append({
        "check":  "Syslog Service Running",
        "status": "PASS" if syslog_ok else "FAIL",
        "detail": (
            f"rsyslog={rsyslog_active}, syslog-ng={syslogng_active}"
        ),
        "reference": "CIS 4.2.1.1",
    })

    # ── 4. /var/log/messages or /var/log/syslog permissions ──────────────────
    log_paths = ["/var/log/messages", "/var/log/syslog", "/var/log/secure", "/var/log/auth.log"]
    for log_path in log_paths:
        try:
            st = os.stat(log_path)
            import stat
            mode = stat.S_IMODE(st.st_mode)
            world_readable = bool(mode & 0o004)
            results.append({
                "check":  f"Log File Permissions: {log_path}",
                "status": "PASS" if not world_readable else "WARN",
                "detail": f"{log_path} permissions: {oct(mode)} ({'world-readable!' if world_readable else 'OK'})",
                "reference": "CIS 4.2.1.3",
            })
        except FileNotFoundError:
            pass  # skip files not present on this distro
        except PermissionError:
            results.append({
                "check":  f"Log File Permissions: {log_path}",
                "status": "ERROR",
                "detail": f"Cannot stat {log_path} – run as root",
                "reference": "CIS 4.2.1.3",
            })

    return results
