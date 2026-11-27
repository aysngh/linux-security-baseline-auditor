"""
Terminal (console) report formatter.
Renders a coloured, human-readable audit report to stdout.
"""

from datetime import datetime
from typing import Any, Dict

# ANSI colour codes
GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
RESET  = "\033[0m"


def _status_badge(status: str) -> str:
    badges = {
        "PASS":  f"{GREEN}[PASS]{RESET}",
        "FAIL":  f"{RED}[FAIL]{RESET}",
        "WARN":  f"{YELLOW}[WARN]{RESET}",
        "ERROR": f"{YELLOW}[ERROR]{RESET}",
    }
    return badges.get(status, f"[{status}]")


def _posture_colour(posture: str) -> str:
    if posture == "SECURE":
        return f"{GREEN}{BOLD}{posture}{RESET}"
    if posture == "NEEDS ATTENTION":
        return f"{YELLOW}{BOLD}{posture}{RESET}"
    return f"{RED}{BOLD}{posture}{RESET}"


def render_terminal(report: Dict[str, Any], verbose: bool = False) -> None:
    """Print a formatted terminal report."""
    os_info = report.get("os_info", {})
    results = report.get("results", [])
    summary = report.get("summary", {})

    width = 55

    print()
    print("=" * width)
    print(f"{BOLD}{'LINUX SECURITY BASELINE AUDITOR':^{width}}{RESET}")
    print("=" * width)
    print(f"  {CYAN}Hostname{RESET} : {os_info.get('hostname', 'unknown')}")
    print(f"  {CYAN}OS      {RESET} : {os_info.get('os', 'unknown')}")
    print(f"  {CYAN}Kernel  {RESET} : {os_info.get('kernel', 'unknown')}")
    print(f"  {CYAN}Arch    {RESET} : {os_info.get('arch', 'unknown')}")
    print(f"  {CYAN}Uptime  {RESET} : {os_info.get('uptime', 'unknown')}")
    print(f"  {CYAN}Date    {RESET} : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * width)

    # Group results by category
    categories: Dict[str, list] = {}
    for r in results:
        cat = r.get("category", "General")
        categories.setdefault(cat, []).append(r)

    print(f"\n{BOLD}  Security Assessment:{RESET}\n")

    for category, checks in categories.items():
        print(f"  {CYAN}── {category}{RESET}")
        for r in checks:
            badge  = _status_badge(r["status"])
            check  = r.get("check", "")
            detail = r.get("detail", "")
            ref    = r.get("reference", "")
            line = f"  {badge} {check}"
            print(line)
            if verbose or r["status"] in ("FAIL", "ERROR"):
                print(f"           {detail}")
                if ref:
                    print(f"           {CYAN}Ref: {ref}{RESET}")
        print()

    # Summary
    print("-" * width)
    total   = summary.get("total", 0)
    passed  = summary.get("passed", 0)
    failed  = summary.get("failed", 0)
    warnings = summary.get("warnings", 0)
    errors  = summary.get("errors", 0)
    posture = summary.get("posture", "UNKNOWN")

    print(f"  Total Checks : {total}")
    print(f"  {GREEN}Passed{RESET}       : {passed}")
    print(f"  {RED}Failed{RESET}       : {failed}")
    print(f"  {YELLOW}Warnings{RESET}     : {warnings}")
    if errors:
        print(f"  {YELLOW}Errors{RESET}       : {errors}")
    print(f"\n  Security Posture : {_posture_colour(posture)}")
    print("-" * width)
    print()
