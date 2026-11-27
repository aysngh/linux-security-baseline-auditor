#!/usr/bin/env python3
"""
Linux Security Baseline Auditor – CLI entry point.

Usage:
    sudo python audit.py [OPTIONS]

Options:
    -c, --config   Path to YAML policy config file  (default: config/default_policy.yaml)
    -o, --output   Output format: terminal, json, html, all  (default: terminal)
    -f, --file     Output file path for json/html reports
    -v, --verbose  Show details for PASS checks too
    -h, --help     Show this help message
"""

import argparse
import os
import sys

# Allow running from the project root without installation
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:
    import yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False

from auditor.runner import SecurityAuditor
from auditor.reporters import render_terminal, render_json, render_html


def load_config(config_path: str) -> dict:
    """Load a YAML policy configuration file."""
    if not os.path.isfile(config_path):
        return {}
    if not HAS_YAML:
        print(
            "[WARN] PyYAML not installed – using default policy.\n"
            "       Install with: pip install pyyaml",
            file=sys.stderr,
        )
        return {}
    with open(config_path, "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="audit.py",
        description=(
            "Linux Security Baseline Auditor – CIS-inspired security checks\n"
            "for RHEL 8/9 and Ubuntu servers.\n\n"
            "IMPORTANT: Run with sudo / root privileges for complete results."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "-c", "--config",
        default="config/default_policy.yaml",
        metavar="FILE",
        help="Path to YAML policy file (default: config/default_policy.yaml)",
    )
    parser.add_argument(
        "-o", "--output",
        choices=["terminal", "json", "html", "all"],
        default="terminal",
        help="Output format (default: terminal)",
    )
    parser.add_argument(
        "-f", "--file",
        metavar="FILE",
        help="Output file path for json/html report (auto-named if not specified)",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Show details for all checks, including PASS",
    )
    return parser.parse_args()


def auto_filename(fmt: str, hostname: str) -> str:
    """Generate a timestamped output filename."""
    from datetime import datetime
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    ext = "json" if fmt == "json" else "html"
    return f"reports/audit_{hostname}_{ts}.{ext}"


def main():
    args = parse_args()
    config = load_config(args.config)

    print("  Running Linux Security Baseline Auditor …")
    auditor = SecurityAuditor(config=config)
    report  = auditor.run()

    hostname = report["os_info"].get("hostname", "server")
    fmt = args.output

    if fmt in ("terminal", "all"):
        render_terminal(report, verbose=args.verbose)

    if fmt in ("json", "all"):
        out_file = args.file or auto_filename("json", hostname)
        os.makedirs(os.path.dirname(out_file) or ".", exist_ok=True)
        render_json(report, output_file=out_file)

    if fmt in ("html", "all"):
        out_file = args.file or auto_filename("html", hostname)
        os.makedirs(os.path.dirname(out_file) or ".", exist_ok=True)
        render_html(report, output_file=out_file)

    # Exit code reflects posture
    posture = report["summary"]["posture"]
    sys.exit(0 if posture == "SECURE" else 1)


if __name__ == "__main__":
    main()
