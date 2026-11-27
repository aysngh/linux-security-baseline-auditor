"""
Tests for utility functions (helpers and os_info).
"""

import unittest
from unittest.mock import patch, mock_open, MagicMock


class TestHelpers(unittest.TestCase):
    """Tests for auditor.utils.helpers."""

    @patch("subprocess.run")
    def test_run_cmd_returns_stdout(self, mock_run):
        from auditor.utils.helpers import run_cmd
        mock_run.return_value = MagicMock(
            stdout=b"hello\n", stderr=b"", returncode=0
        )
        result = run_cmd("echo hello")
        self.assertEqual(result, "hello")

    @patch("subprocess.run")
    def test_run_cmd_returns_none_on_empty(self, mock_run):
        from auditor.utils.helpers import run_cmd
        mock_run.return_value = MagicMock(stdout=b"", stderr=b"", returncode=0)
        result = run_cmd("true")
        self.assertIsNone(result)

    @patch("subprocess.run")
    def test_run_cmd_handles_timeout(self, mock_run):
        import subprocess
        from auditor.utils.helpers import run_cmd
        mock_run.side_effect = subprocess.TimeoutExpired(cmd="sleep", timeout=15)
        result = run_cmd("sleep 100")
        self.assertIsNone(result)

    def test_read_file_lines_returns_lines(self):
        from auditor.utils.helpers import read_file_lines
        content = "line1\nline2\nline3\n"
        with patch("builtins.open", mock_open(read_data=content)):
            result = read_file_lines("/etc/passwd")
        self.assertEqual(result, ["line1\n", "line2\n", "line3\n"])

    def test_read_file_lines_missing_file(self):
        from auditor.utils.helpers import read_file_lines
        with patch("builtins.open", side_effect=FileNotFoundError):
            result = read_file_lines("/nonexistent/file")
        self.assertIsNone(result)

    def test_read_file_lines_permission_error(self):
        from auditor.utils.helpers import read_file_lines
        with patch("builtins.open", side_effect=PermissionError):
            result = read_file_lines("/etc/shadow")
        self.assertIsNone(result)

    @patch("auditor.utils.helpers.run_cmd")
    def test_service_is_active_returns_true(self, mock_run):
        from auditor.utils.helpers import service_is_active
        mock_run.return_value = "active"
        self.assertTrue(service_is_active("sshd"))

    @patch("auditor.utils.helpers.run_cmd")
    def test_service_is_active_returns_false(self, mock_run):
        from auditor.utils.helpers import service_is_active
        mock_run.return_value = "inactive"
        self.assertFalse(service_is_active("telnet"))


class TestOsInfo(unittest.TestCase):
    """Tests for auditor.utils.os_info."""

    @patch("auditor.utils.os_info.run_cmd")
    @patch("auditor.utils.os_info.read_file_lines")
    def test_get_os_info_returns_dict(self, mock_read, mock_run):
        from auditor.utils.os_info import get_os_info
        mock_read.return_value = [
            'NAME="Test Linux"\n',
            'VERSION="1.0"\n',
            'ID=testlinux\n',
            'PRETTY_NAME="Test Linux 1.0"\n',
        ]
        mock_run.return_value = "up 1 day"
        info = get_os_info()
        self.assertIn("hostname", info)
        self.assertIn("os", info)
        self.assertIn("kernel", info)
        self.assertEqual(info["os"], "Test Linux 1.0")


if __name__ == "__main__":
    unittest.main()
