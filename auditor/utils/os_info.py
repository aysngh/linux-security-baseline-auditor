"""
OS Information collector.

Gathers distribution, kernel version, hostname, and architecture.
"""

import platform
import socket
from typing import Dict

from auditor.utils.helpers import read_file_lines, run_cmd


def _parse_os_release() -> Dict[str, str]:
    """Parse /etc/os-release for distribution details."""
    info = {}
    lines = read_file_lines("/etc/os-release")
    if not lines:
        lines = read_file_lines("/etc/redhat-release") or []
        if lines:
            return {"PRETTY_NAME": lines[0].strip()}
        return {}

    for line in lines:
        line = line.strip()
        if "=" in line and not line.startswith("#"):
            key, _, value = line.partition("=")
            info[key.strip()] = value.strip().strip('"')
    return info


def get_os_info() -> Dict[str, str]:
    """Return a dict of OS / system information."""
    os_release = _parse_os_release()

    # Hostname
    try:
        hostname = socket.gethostname()
    except Exception:
        hostname = "unknown"

    # Kernel
    kernel = platform.release()

    # Architecture
    arch = platform.machine()

    # Distro name / version
    distro = os_release.get("PRETTY_NAME") or os_release.get("NAME", "Unknown Linux")
    version = os_release.get("VERSION", os_release.get("VERSION_ID", ""))
    distro_id = os_release.get("ID", "unknown").lower()

    # Uptime
    uptime_out = run_cmd("uptime -p")
    uptime = uptime_out if uptime_out else "unknown"

    # CPU / memory (optional)
    cpu_info = run_cmd("nproc")
    mem_info = run_cmd("free -h | awk 'NR==2{print $2}'")

    return {
        "hostname":   hostname,
        "os":         distro,
        "os_version": version,
        "distro_id":  distro_id,
        "kernel":     kernel,
        "arch":       arch,
        "uptime":     uptime,
        "cpu_cores":  cpu_info or "unknown",
        "total_ram":  mem_info or "unknown",
    }
