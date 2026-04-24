import subprocess
import database

def block_ip_windows(ip):
    """
    Adds a Windows Firewall rule to block inbound traffic from the specified IP.
    Requires Administrator privileges.
    """
    rule_name = f"NIDS_Block_{ip}"
    
    # Construct the netsh command
    # netsh advfirewall firewall add rule name="NIDS_Block_192.168.1.100" dir=in action=block remoteip=192.168.1.100
    cmd = [
        "netsh", "advfirewall", "firewall", "add", "rule",
        f"name={rule_name}",
        "dir=in",
        "action=block",
        f"remoteip={ip}"
    ]
    
    try:
        # Run the command
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode == 0:
            print(f"[Auto-Responder] Successfully blocked IP: {ip}")
            database.log_blocked_ip(ip, "High Severity AI Alert")
            return True
        else:
            print(f"[Auto-Responder] Failed to block IP (ensure you are running as Admin). Output: {result.stderr}")
            return False
    except Exception as e:
        print(f"[Auto-Responder] Error executing firewall command: {e}")
        return False
