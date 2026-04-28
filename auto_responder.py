"""
auto_responder.py — Automated threat response for the AI NIDS.

- Block malicious IPs via Windows Firewall (netsh)
- Unblock IPs
- List active NIDS firewall rules
"""

import subprocess
import logging
import database

logger = logging.getLogger("nids.responder")


def block_ip_windows(ip):
    """Add a Windows Firewall rule to block inbound traffic from the specified IP."""
    rule_name = f"NIDS_Block_{ip}"

    cmd = [
        "netsh", "advfirewall", "firewall", "add", "rule",
        f"name={rule_name}",
        "dir=in",
        "action=block",
        f"remoteip={ip}"
    ]

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        if result.returncode == 0:
            logger.info(f"Blocked IP: {ip}")
            database.log_blocked_ip(ip, "High Severity AI Alert")
            return True
        else:
            logger.error(f"Failed to block IP {ip}: {result.stderr.strip()}")
            return False
    except subprocess.TimeoutExpired:
        logger.error(f"Timeout blocking IP {ip}")
        return False
    except Exception as e:
        logger.error(f"Error blocking IP {ip}: {e}")
        return False


def unblock_ip_windows(ip):
    """Remove the NIDS firewall rule blocking a specific IP."""
    rule_name = f"NIDS_Block_{ip}"
    cmd = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        if result.returncode == 0:
            logger.info(f"Unblocked IP: {ip}")
            return True
        else:
            logger.error(f"Failed to unblock {ip}: {result.stderr.strip()}")
            return False
    except Exception as e:
        logger.error(f"Error unblocking {ip}: {e}")
        return False
