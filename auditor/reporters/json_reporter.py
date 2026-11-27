"""
JSON report formatter.
Outputs the full audit report as pretty-printed JSON.
"""

import json
from datetime import datetime
from typing import Any, Dict


def render_json(report: Dict[str, Any], output_file: str = None) -> str:
    """
    Serialise the report to JSON.

    Args:
        report: The report dict from SecurityAuditor.run().
        output_file: Optional file path to write the JSON to.

    Returns:
        The JSON string.
    """
    # Stamp it
    report_copy = dict(report)
    report_copy["generated_at"] = datetime.now().isoformat()
    report_copy["tool"] = "linux-security-baseline-auditor"
    report_copy["version"] = "1.0.0"

    json_str = json.dumps(report_copy, indent=2, default=str)

    if output_file:
        with open(output_file, "w", encoding="utf-8") as fh:
            fh.write(json_str)
        print(f"[JSON] Report saved to: {output_file}")

    return json_str
