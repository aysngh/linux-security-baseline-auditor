"""
Firewall checks (firewalld / ufw / iptables).

CIS-inspired controls verified:
  - Firewall service is active / enabled       (CIS 3.5.1)
  - Default deny policy (iptables fallback)    (CIS 3.5.2)
"""

from typing import Any, Dict, List

from auditor.utils.helpers import run_cmd, service_is_active


def _detect_firewall() -> str | None:
    """Return the detected firewall solution name or None."""
    if run_cmd("which firewall-cmd"):
        return "firewalld"
    if run_cmd("which ufw"):
        return "ufw"
    if run_cmd("which iptables"):
        return "iptables"
    return None


def _check_firewalld() -> Dict[str, Any]:
    active = service_is_active("firewalld")
    return {
        "check":  "Firewall Active (firewalld)",
        "status": "PASS" if active else "FAIL",
        "detail": f"firewalld is {'active' if active else 'inactive / not running'}",
        "reference": "CIS 3.5.1",
    }


def _check_ufw() -> Dict[str, Any]:
    out = run_cmd("ufw status")
    if out:
        active = "Status: active" in out
        return {
            "check":  "Firewall Active (ufw)",
            "status": "PASS" if active else "FAIL",
            "detail": f"ufw status: {'active' if active else 'inactive'}",
            "reference": "CIS 3.5.1",
        }
    return {
        "check":  "Firewall Active (ufw)",
        "status": "ERROR",
        "detail": "Could not query ufw status",
        "reference": "CIS 3.5.1",
    }


def _check_iptables() -> Dict[str, Any]:
    out = run_cmd("iptables -L INPUT --line-numbers -n")
    if out:
        # Look for a DROP / REJECT default policy in the header
        policy_drop = "policy DROP" in out or "policy REJECT" in out
        return {
            "check":  "Firewall Active (iptables)",
            "status": "PASS" if policy_drop else "WARN",
            "detail": f"iptables INPUT chain has {'DROP/REJECT' if policy_drop else 'ACCEPT'} default policy",
            "reference": "CIS 3.5.2",
        }
    return {
        "check":  "Firewall Active (iptables)",
        "status": "WARN",
        "detail": "Could not query iptables rules",
        "reference": "CIS 3.5.2",
    }


def check_firewall(config: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Detect and check the active firewall solution."""
    results = []
    fw = _detect_firewall()

    if fw == "firewalld":
        results.append(_check_firewalld())
    elif fw == "ufw":
        results.append(_check_ufw())
    elif fw == "iptables":
        results.append(_check_iptables())
    else:
        results.append({
            "check":  "Firewall Active",
            "status": "FAIL",
            "detail": "No supported firewall (firewalld / ufw / iptables) detected",
            "reference": "CIS 3.5.1",
        })

    return results
