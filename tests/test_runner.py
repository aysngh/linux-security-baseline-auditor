"""
Integration tests for the SecurityAuditor runner.
Tests that the runner collects results from all check modules.
"""

import unittest
from unittest.mock import patch, MagicMock


class TestSecurityAuditorRunner(unittest.TestCase):
    """Integration tests for the main SecurityAuditor runner."""

    def _make_mock_checks(self, check_results):
        """Helper to patch all check modules to return controlled results."""
        return check_results

    @patch("auditor.checks.audit_logging.check_audit_logging")
    @patch("auditor.checks.file_permissions.check_file_permissions")
    @patch("auditor.checks.services.check_services")
    @patch("auditor.checks.selinux.check_selinux")
    @patch("auditor.checks.firewall.check_firewall")
    @patch("auditor.checks.sudo.check_sudo_security")
    @patch("auditor.checks.password.check_password_policy")
    @patch("auditor.checks.users.check_user_management")
    @patch("auditor.checks.ssh.check_ssh_security")
    @patch("auditor.utils.os_info.get_os_info")
    def test_runner_collects_all_check_results(
        self,
        mock_os,
        mock_ssh, mock_users, mock_pwd, mock_sudo,
        mock_fw, mock_sel, mock_svc, mock_fp, mock_audit
    ):
        mock_os.return_value = {
            "hostname": "testserver", "os": "Test OS", "kernel": "5.x",
            "arch": "x86_64", "uptime": "1 day", "cpu_cores": "4", "total_ram": "8G",
            "os_version": "1.0", "distro_id": "test",
        }
        pass_result  = [{"check": "Test Check", "status": "PASS", "detail": "OK"}]
        fail_result  = [{"check": "Fail Check", "status": "FAIL", "detail": "Bad"}]

        mock_ssh.return_value   = pass_result
        mock_users.return_value = pass_result
        mock_pwd.return_value   = fail_result
        mock_sudo.return_value  = pass_result
        mock_fw.return_value    = pass_result
        mock_sel.return_value   = pass_result
        mock_svc.return_value   = pass_result
        mock_fp.return_value    = pass_result
        mock_audit.return_value = pass_result

        from auditor.runner import SecurityAuditor
        auditor = SecurityAuditor()
        report = auditor.run()

        self.assertIn("os_info", report)
        self.assertIn("results", report)
        self.assertIn("summary", report)

        summary = report["summary"]
        self.assertEqual(summary["total"], 9)
        self.assertEqual(summary["passed"], 8)
        self.assertEqual(summary["failed"], 1)

    @patch("auditor.checks.audit_logging.check_audit_logging")
    @patch("auditor.checks.file_permissions.check_file_permissions")
    @patch("auditor.checks.services.check_services")
    @patch("auditor.checks.selinux.check_selinux")
    @patch("auditor.checks.firewall.check_firewall")
    @patch("auditor.checks.sudo.check_sudo_security")
    @patch("auditor.checks.password.check_password_policy")
    @patch("auditor.checks.users.check_user_management")
    @patch("auditor.checks.ssh.check_ssh_security")
    @patch("auditor.utils.os_info.get_os_info")
    def test_runner_handles_check_exceptions(
        self, mock_os,
        mock_ssh, mock_users, mock_pwd, mock_sudo,
        mock_fw, mock_sel, mock_svc, mock_fp, mock_audit
    ):
        """Runner should catch check exceptions and emit ERROR results."""
        mock_os.return_value = {
            "hostname": "testserver", "os": "Test OS", "kernel": "5.x",
            "arch": "x86_64", "uptime": "up", "cpu_cores": "2", "total_ram": "4G",
            "os_version": "1.0", "distro_id": "test",
        }

        def raise_exc(_):
            raise RuntimeError("simulated check failure")

        mock_ssh.side_effect   = raise_exc
        mock_users.return_value = []
        mock_pwd.return_value   = []
        mock_sudo.return_value  = []
        mock_fw.return_value    = []
        mock_sel.return_value   = []
        mock_svc.return_value   = []
        mock_fp.return_value    = []
        mock_audit.return_value = []

        from auditor.runner import SecurityAuditor
        auditor = SecurityAuditor()
        report = auditor.run()

        error_results = [r for r in report["results"] if r["status"] == "ERROR"]
        self.assertEqual(len(error_results), 1)
        self.assertIn("simulated check failure", error_results[0]["detail"])


class TestReporters(unittest.TestCase):
    """Tests for report formatters."""

    def _sample_report(self):
        return {
            "os_info": {
                "hostname": "testhost", "os": "Test Linux 1.0", "kernel": "5.15",
                "arch": "x86_64", "uptime": "1 day",
            },
            "results": [
                {"category": "SSH Security", "check": "Root Login", "status": "PASS", "detail": "OK", "reference": "CIS 5.2.8"},
                {"category": "SSH Security", "check": "Password Auth", "status": "FAIL", "detail": "Enabled", "reference": "CIS 5.2.11"},
            ],
            "summary": {
                "total": 2, "passed": 1, "failed": 1,
                "warnings": 0, "errors": 0, "posture": "NEEDS ATTENTION",
            },
        }

    def test_json_reporter_produces_valid_json(self):
        import json
        from auditor.reporters.json_reporter import render_json
        result = render_json(self._sample_report())
        parsed = json.loads(result)
        self.assertEqual(parsed["summary"]["total"], 2)
        self.assertIn("generated_at", parsed)
        self.assertIn("tool", parsed)

    def test_html_reporter_produces_html(self):
        from auditor.reporters.html_reporter import render_html
        result = render_html(self._sample_report())
        self.assertIn("<!DOCTYPE html>", result)
        self.assertIn("testhost", result)
        self.assertIn("NEEDS ATTENTION", result)
        self.assertIn("Root Login", result)

    def test_terminal_reporter_does_not_raise(self):
        import io
        import sys
        from auditor.reporters.terminal import render_terminal
        captured = io.StringIO()
        sys.stdout = captured
        try:
            render_terminal(self._sample_report(), verbose=False)
        finally:
            sys.stdout = sys.__stdout__
        output = captured.getvalue()
        self.assertIn("testhost", output)
        self.assertIn("FAIL", output)


if __name__ == "__main__":
    unittest.main()
