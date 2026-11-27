"""
Unit tests for SSH security checks.
"""

import unittest
from unittest.mock import patch, MagicMock
from auditor.checks.ssh import check_ssh_security, _get_effective_value


class TestSSHChecks(unittest.TestCase):
    """Tests for SSH security check functions."""

    def test_get_effective_value_returns_last_match(self):
        lines = [
            "PermitRootLogin yes\n",
            "# comment\n",
            "PermitRootLogin no\n",
        ]
        result = _get_effective_value("PermitRootLogin", lines)
        self.assertEqual(result, "no")

    def test_get_effective_value_case_insensitive(self):
        lines = ["PASSWORDAUTHENTICATION no\n"]
        result = _get_effective_value("PasswordAuthentication", lines)
        self.assertEqual(result, "no")

    def test_get_effective_value_missing(self):
        lines = ["# no relevant keys\n"]
        result = _get_effective_value("PermitRootLogin", lines)
        self.assertIsNone(result)

    @patch("auditor.checks.ssh.read_file_lines")
    def test_root_login_disabled_pass(self, mock_read):
        mock_read.return_value = ["PermitRootLogin no\n"]
        results = check_ssh_security({})
        root_check = next(r for r in results if r["check"] == "SSH Root Login Disabled")
        self.assertEqual(root_check["status"], "PASS")

    @patch("auditor.checks.ssh.read_file_lines")
    def test_root_login_enabled_fail(self, mock_read):
        mock_read.return_value = ["PermitRootLogin yes\n"]
        results = check_ssh_security({})
        root_check = next(r for r in results if r["check"] == "SSH Root Login Disabled")
        self.assertEqual(root_check["status"], "FAIL")

    @patch("auditor.checks.ssh.read_file_lines")
    def test_password_auth_disabled_pass(self, mock_read):
        mock_read.return_value = ["PasswordAuthentication no\n"]
        results = check_ssh_security({})
        pwd_check = next(r for r in results if r["check"] == "SSH Password Authentication Disabled")
        self.assertEqual(pwd_check["status"], "PASS")

    @patch("auditor.checks.ssh.read_file_lines")
    def test_max_auth_tries_fail(self, mock_read):
        mock_read.return_value = ["MaxAuthTries 10\n"]
        results = check_ssh_security({"ssh_max_auth_tries": 4})
        tries_check = next(r for r in results if r["check"] == "SSH Max Auth Tries")
        self.assertEqual(tries_check["status"], "FAIL")

    @patch("auditor.checks.ssh.read_file_lines")
    def test_config_unreadable_returns_error(self, mock_read):
        mock_read.return_value = None
        results = check_ssh_security({})
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["status"], "ERROR")


class TestUserChecks(unittest.TestCase):
    """Tests for user management checks."""

    @patch("auditor.checks.users.run_cmd")
    @patch("auditor.checks.users.read_file_lines")
    def test_no_extra_uid0_pass(self, mock_read, mock_run):
        mock_read.return_value = [
            "root:x:0:0:root:/root:/bin/bash\n",
            "alice:x:1000:1000::/home/alice:/bin/bash\n",
        ]
        mock_run.return_value = None
        from auditor.checks.users import check_user_management
        results = check_user_management({})
        uid0_check = next(r for r in results if r["check"] == "No Additional UID 0 Users")
        self.assertEqual(uid0_check["status"], "PASS")

    @patch("auditor.checks.users.run_cmd")
    @patch("auditor.checks.users.read_file_lines")
    def test_extra_uid0_fail(self, mock_read, mock_run):
        mock_read.return_value = [
            "root:x:0:0:root:/root:/bin/bash\n",
            "baduser:x:0:0::/home/bad:/bin/bash\n",
        ]
        mock_run.return_value = None
        from auditor.checks.users import check_user_management
        results = check_user_management({})
        uid0_check = next(r for r in results if r["check"] == "No Additional UID 0 Users")
        self.assertEqual(uid0_check["status"], "FAIL")


class TestPasswordPolicyChecks(unittest.TestCase):
    """Tests for password policy checks."""

    @patch("auditor.checks.password.read_file_lines")
    def test_max_days_within_policy_pass(self, mock_read):
        mock_read.return_value = ["PASS_MAX_DAYS 90\n"]
        from auditor.checks.password import check_password_policy
        results = check_password_policy({"password_max_days": 90})
        check = next(r for r in results if r["check"] == "Password Maximum Age")
        self.assertEqual(check["status"], "PASS")

    @patch("auditor.checks.password.read_file_lines")
    def test_max_days_exceeds_policy_fail(self, mock_read):
        mock_read.return_value = ["PASS_MAX_DAYS 365\n"]
        from auditor.checks.password import check_password_policy
        results = check_password_policy({"password_max_days": 90})
        check = next(r for r in results if r["check"] == "Password Maximum Age")
        self.assertEqual(check["status"], "FAIL")


if __name__ == "__main__":
    unittest.main()
