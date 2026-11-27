"""
Services checks.

CIS-inspired controls verified:
  - Unnecessary / risky services not running   (CIS 2.x)
"""

from typing import Any, Dict, List

from auditor.utils.helpers import service_is_active, run_cmd


# Services that should NOT be running on a hardened server
RISKY_SERVICES = [
    ("telnet",         "Telnet (unencrypted remote shell)"),
    ("rsh",            "RSH (remote shell, no encryption)"),
    ("rlogin",         "Rlogin (remote login, no encryption)"),
    ("rexec",          "Rexec"),
    ("ypbind",         "NIS / YP client"),
    ("ypserv",         "NIS / YP server"),
    ("tftp",           "TFTP (trivial file transfer)"),
    ("vsftpd",         "VSFTPD (FTP server)"),
    ("xinetd",         "Xinetd (super-server)"),
    ("chargen",        "Chargen"),
    ("daytime",        "Daytime"),
    ("echo",           "Echo"),
    ("discard",        "Discard"),
    ("time",           "Time protocol"),
    ("talk",           "Talk"),
    ("ntalk",          "NTalk"),
    ("snmpd",          "SNMP daemon (verify need)"),
    ("squid",          "Squid proxy"),
    ("dovecot",        "Dovecot (mail server)"),
    ("sendmail",       "Sendmail"),
    ("postfix",        "Postfix (mail relay)"),
    ("named",          "BIND DNS server"),
    ("cups",           "CUPS print server"),
    ("nfs",            "NFS server"),
    ("rpcbind",        "RPC bind"),
    ("autofs",         "Automount daemon"),
    ("avahi-daemon",   "Avahi / mDNS (CIS 2.2.3)"),
]


def check_services(config: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Check that unnecessary/risky services are not running."""
    results = []
    extra_allowed = set(config.get("allowed_services", []))

    for svc_name, description in RISKY_SERVICES:
        if svc_name in extra_allowed:
            continue

        active = service_is_active(svc_name)
        results.append({
            "check":  f"Service Not Running: {svc_name}",
            "status": "PASS" if not active else "FAIL",
            "detail": f"{description} – {'RUNNING (review required)' if active else 'not active'}",
            "reference": "CIS 2.x",
        })

    # ── Also check: auditd, sshd, crond should be RUNNING ───────────────────
    essential_services = [
        ("sshd",   "SSH Daemon"),
        ("crond",  "Cron Daemon"),
        ("cron",   "Cron Daemon"),
    ]
    seen = set()
    for svc_name, description in essential_services:
        if svc_name in seen:
            continue
        active = service_is_active(svc_name)
        if active:
            seen.add("crond"); seen.add("cron")  # mark both cron names
            results.append({
                "check":  f"Essential Service Running: {svc_name}",
                "status": "PASS",
                "detail": f"{description} is active",
                "reference": "CIS 5.1.1",
            })

    return results
