"""
Shared utility helpers – subprocess execution and file I/O.
"""

import subprocess
import os
from typing import List, Optional


def run_cmd(command: str, timeout: int = 15) -> Optional[str]:
    """
    Run a shell command and return its combined stdout/stderr output.

    Returns None if the command is not found or raises an exception.
    """
    try:
        result = subprocess.run(
            command,
            shell=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
        )
        output = result.stdout.decode("utf-8", errors="replace").strip()
        return output if output else None
    except FileNotFoundError:
        return None
    except subprocess.TimeoutExpired:
        return None
    except Exception:  # noqa: BLE001
        return None


def read_file_lines(path: str) -> Optional[List[str]]:
    """
    Read a text file and return its non-empty lines.

    Returns None if the file is not readable (missing / permission error).
    """
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.readlines()
    except (FileNotFoundError, IsADirectoryError):
        return None
    except PermissionError:
        return None
    except Exception:  # noqa: BLE001
        return None


def service_is_active(service_name: str) -> bool:
    """Return True if a systemd service is currently active."""
    out = run_cmd(f"systemctl is-active {service_name} 2>/dev/null")
    return out is not None and out.strip() == "active"
