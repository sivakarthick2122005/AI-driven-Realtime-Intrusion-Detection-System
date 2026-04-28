"""
run_system.py — Orchestrator for the AI NIDS.

- Admin privilege check
- Cleans old DB logs on startup
- Launches detector + dashboard as subprocesses
- Health monitoring: auto-restarts crashed processes
- Graceful shutdown on Ctrl+C
"""

import subprocess
import sys
import ctypes
import os
import time
import webbrowser
import logging
from datetime import datetime

# ═══════════════════════════════════════════════════════════════
#  LOGGING
# ═══════════════════════════════════════════════════════════════
os.makedirs("logs", exist_ok=True)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-7s | %(message)s",
    datefmt="%H:%M:%S",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler("logs/orchestrator.log", encoding="utf-8"),
    ]
)
logger = logging.getLogger("nids.orchestrator")

# ═══════════════════════════════════════════════════════════════
#  CONSTANTS
# ═══════════════════════════════════════════════════════════════
VERSION = "2.0.0"
DETECTOR_SCRIPT = "realtime_detector.py"
DASHBOARD_SCRIPT = "dashboard.py"
HEALTH_CHECK_INTERVAL = 3
MAX_RESTARTS = 5


def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except Exception:
        return False


def kill_process_tree(pid):
    """Force-kill a process and all its children."""
    try:
        subprocess.call(
            ['taskkill', '/F', '/T', '/PID', str(pid)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
    except Exception:
        pass


def print_banner():
    banner = f"""
╔══════════════════════════════════════════════════════════════════╗
║                                                                  ║
║     🛡️   AI NETWORK INTRUSION DETECTION SYSTEM   🛡️            ║
║                                                                  ║
║     Version:    {VERSION:<48s}║
║     Engine:     LSTM Deep Learning + Automated Response          ║
║     Mode:       Continuous Real-Time Monitoring                  ║
║     Dashboard:  http://localhost:8501                             ║
║                                                                  ║
╚══════════════════════════════════════════════════════════════════╝
"""
    print(banner)


def launch_detector(python_exe):
    proc = subprocess.Popen(
        [python_exe, DETECTOR_SCRIPT],
        cwd=os.path.dirname(os.path.abspath(__file__)) or "."
    )
    logger.info(f"Detector launched (PID: {proc.pid})")
    return proc


def launch_dashboard(python_exe):
    proc = subprocess.Popen(
        [python_exe, "-m", "streamlit", "run", DASHBOARD_SCRIPT, "--server.headless=false"],
        cwd=os.path.dirname(os.path.abspath(__file__)) or "."
    )
    logger.info(f"Dashboard launched (PID: {proc.pid})")
    return proc


def main():
    # ── Admin check ──────────────────────────────────────────
    if not is_admin():
        print("=" * 68)
        print("                         ACCESS DENIED")
        print("=" * 68)
        print("[-] Administrative privileges are required for packet capture.")
        print("[!] Open an Admin PowerShell and run:")
        print("    .\\venv\\Scripts\\python.exe run_system.py")
        print("=" * 68)
        sys.exit(1)

    print_banner()
    logger.info("System starting...")

    # ── DB maintenance ───────────────────────────────────────
    try:
        import database
        logger.info("Pruning logs older than 24 hours...")
        deleted = database.prune_old_logs(hours=24)
        logger.info(f"Pruned {deleted} old records.")
    except Exception as e:
        logger.warning(f"DB prune failed (non-critical): {e}")

    # ── Launch subprocesses ──────────────────────────────────
    python_exe = sys.executable

    logger.info("Launching Packet Sniffer...")
    detector_proc = launch_detector(python_exe)

    logger.info("Waiting for model load (5s)...")
    time.sleep(5)

    logger.info("Launching Streamlit Dashboard...")
    dashboard_proc = launch_dashboard(python_exe)

    time.sleep(4)
    logger.info("Opening dashboard in browser...")
    webbrowser.open("http://localhost:8501")

    logger.info("━" * 56)
    logger.info("  SYSTEM IS FULLY ONLINE — Monitoring in progress")
    logger.info("  Press Ctrl+C to shut down all modules")
    logger.info("━" * 56)

    # ── Health monitoring loop ───────────────────────────────
    detector_restarts = 0
    dashboard_restarts = 0

    try:
        while True:
            time.sleep(HEALTH_CHECK_INTERVAL)

            if detector_proc.poll() is not None:
                if detector_restarts < MAX_RESTARTS:
                    detector_restarts += 1
                    logger.warning(f"Detector crashed. Restarting... ({detector_restarts}/{MAX_RESTARTS})")
                    detector_proc = launch_detector(python_exe)
                else:
                    logger.error("Detector exceeded max restarts.")

            if dashboard_proc.poll() is not None:
                if dashboard_restarts < MAX_RESTARTS:
                    dashboard_restarts += 1
                    logger.warning(f"Dashboard crashed. Restarting... ({dashboard_restarts}/{MAX_RESTARTS})")
                    dashboard_proc = launch_dashboard(python_exe)
                else:
                    logger.error("Dashboard exceeded max restarts.")

            if (detector_proc.poll() is not None and detector_restarts >= MAX_RESTARTS and
                    dashboard_proc.poll() is not None and dashboard_restarts >= MAX_RESTARTS):
                logger.critical("All processes dead. Shutting down.")
                break

    except KeyboardInterrupt:
        pass

    # ── Graceful shutdown ────────────────────────────────────
    logger.info("")
    logger.info("Shutting down NIDS modules...")

    for name, proc in [("Detector", detector_proc), ("Dashboard", dashboard_proc)]:
        if proc.poll() is None:
            logger.info(f"  Stopping {name} (PID: {proc.pid})...")
            kill_process_tree(proc.pid)

    logger.info("━" * 56)
    logger.info("  SYSTEM STOPPED SUCCESSFULLY")
    logger.info("━" * 56)


if __name__ == "__main__":
    main()
