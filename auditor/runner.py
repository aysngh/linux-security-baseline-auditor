"""
Core runner: orchestrates all security checks and collects results.
"""

import subprocess
import platform
import socket
from typing import List, Dict, Any

from auditor.checks.ssh import check_ssh_security
from auditor.checks.users import check_user_management
from auditor.checks.password import check_password_policy
from auditor.checks.sudo import check_sudo_security
from auditor.checks.firewall import check_firewall
from auditor.checks.selinux import check_selinux
from auditor.checks.services import check_services
from auditor.checks.file_permissions import check_file_permissions
from auditor.checks.audit_logging import check_audit_logging
from auditor.utils.os_info import get_os_info


class SecurityAuditor:
    """Main auditor class that runs all security checks."""

    def __init__(self, config: Dict[str, Any] = None):
        self.config = config or {}
        self.results: List[Dict[str, Any]] = []
        self.os_info: Dict[str, str] = {}

    def run(self) -> Dict[str, Any]:
        """
        Run all security checks and return a consolidated report.

        Returns:
            dict: A report containing OS info, check results, and summary stats.
        """
        self.os_info = get_os_info()
        self.results = []

        # Define check functions and their display names
        checks = [
            ("SSH Security",         check_ssh_security),
            ("User Management",      check_user_management),
            ("Password Policy",      check_password_policy),
            ("Sudo Security",        check_sudo_security),
            ("Firewall",             check_firewall),
            ("SELinux / AppArmor",   check_selinux),
            ("Services",             check_services),
            ("File Permissions",     check_file_permissions),
            ("Audit Logging",        check_audit_logging),
        ]

        for category, check_fn in checks:
            try:
                findings = check_fn(self.config)
                for finding in findings:
                    finding.setdefault("category", category)
                    self.results.append(finding)
            except Exception as exc:  # noqa: BLE001
                self.results.append({
                    "category": category,
                    "check": f"{category} check",
                    "status": "ERROR",
                    "detail": f"Check failed: {exc}",
                })

        passed  = sum(1 for r in self.results if r["status"] == "PASS")
        failed  = sum(1 for r in self.results if r["status"] == "FAIL")
        errors  = sum(1 for r in self.results if r["status"] == "ERROR")
        warnings = sum(1 for r in self.results if r["status"] == "WARN")
        total   = len(self.results)

        if failed == 0 and errors == 0:
            posture = "SECURE"
        elif failed <= total * 0.25:
            posture = "NEEDS ATTENTION"
        else:
            posture = "HIGH RISK"

        return {
            "os_info":  self.os_info,
            "results":  self.results,
            "summary": {
                "total":    total,
                "passed":   passed,
                "failed":   failed,
                "warnings": warnings,
                "errors":   errors,
                "posture":  posture,
            },
        }
