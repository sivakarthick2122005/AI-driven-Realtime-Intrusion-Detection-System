import subprocess
import sys
import ctypes
import os
import time

def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except:
        return False

def main():
    if not is_admin():
        print("=========================================================================")
        print("                             ACCESS DENIED                               ")
        print("=========================================================================")
        print("[-] Administrative privileges are strictly required to run the Scapy packet sniffer.")
        print("[!] Please open VS Code as an Administrator, OR open an Admin PowerShell and run:")
        print("    .\\venv\\Scripts\\python.exe run_system.py")
        print("=========================================================================")
        sys.exit(1)

    print("[*] Starting Real-Time Network Intrusion Detection System...")

    # Define executable paths based on the current virtual environment execution
    python_exe = sys.executable 
    streamlit_exe = os.path.join(os.path.dirname(python_exe), "streamlit.exe")
    
    # Scripts
    detector_script = "realtime_detector.py"
    dashboard_script = "dashboard.py"

    print("[*] Launching Packet Sniffer (realtime_detector.py)...")
    # Launch sniffer in the background
    detector_process = subprocess.Popen([python_exe, detector_script])

    # Allow sniffer a moment to load models
    time.sleep(3)

    print("[*] Launching Streamlit Dashboard (dashboard.py)...")
    # Launch the Streamlit dashboard
    dashboard_process = subprocess.Popen([streamlit_exe, "run", dashboard_script])

    print("\n[+] System is fully online. Press Ctrl+C in this terminal to shut down both processes.\n")

    try:
        # Block and wait indefinitely so the user can easily terminate via KeyboardInterrupt
        detector_process.wait()
        dashboard_process.wait()
    except KeyboardInterrupt:
        print("\n[*] Interruption caught. Shutting down NIDS modules...")
        detector_process.terminate()
        dashboard_process.terminate()
        detector_process.wait()
        dashboard_process.wait()
        print("[*] System successfully stopped.")

if __name__ == "__main__":
    main()
