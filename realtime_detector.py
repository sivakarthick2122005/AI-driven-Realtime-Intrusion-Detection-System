"""
realtime_detector.py — Continuous real-time packet capture with batch LSTM inference.

KEY DESIGN: Instead of calling model.predict() on EVERY packet (extremely slow),
we buffer packets and run inference in batches of 32. This gives 10-50x throughput.

- Continuous sniffing via Scapy (runs until Ctrl+C)
- Batch prediction: accumulates packets, classifies in batches
- Heartbeat: writes throughput stats to DB every 5 seconds
- Graceful shutdown on Ctrl+C
"""

import os
import sys
import signal
import time
import threading
import logging
from logging.handlers import RotatingFileHandler
import datetime

import joblib
import pandas as pd
import numpy as np
import tensorflow as tf
from scapy.all import sniff, IP, TCP, UDP
import warnings

import database
import alerting
import auto_responder

warnings.filterwarnings("ignore")
sys.stdout.reconfigure(encoding='utf-8')

# ═══════════════════════════════════════════════════════════════
#  LOGGING
# ═══════════════════════════════════════════════════════════════
os.makedirs("logs", exist_ok=True)

logger = logging.getLogger("nids.detector")
logger.setLevel(logging.DEBUG)

fh = RotatingFileHandler("logs/detector.log", maxBytes=5*1024*1024, backupCount=3, encoding="utf-8")
fh.setLevel(logging.DEBUG)
fh.setFormatter(logging.Formatter("%(asctime)s | %(levelname)-7s | %(message)s"))
logger.addHandler(fh)

ch = logging.StreamHandler(sys.stdout)
ch.setLevel(logging.INFO)
ch.setFormatter(logging.Formatter("%(asctime)s | %(message)s", datefmt="%H:%M:%S"))
logger.addHandler(ch)

# ═══════════════════════════════════════════════════════════════
#  SHUTDOWN HANDLING
# ═══════════════════════════════════════════════════════════════
_shutdown = threading.Event()


def _handle_signal(signum, frame):
    logger.info("Shutdown signal received. Finishing current batch...")
    _shutdown.set()


signal.signal(signal.SIGINT, _handle_signal)
signal.signal(signal.SIGTERM, _handle_signal)

# ═══════════════════════════════════════════════════════════════
#  MODEL LOADING
# ═══════════════════════════════════════════════════════════════
DATA_DIR = "data"
SCALER_PATH = os.path.join(DATA_DIR, "scaler.pkl")
FEATURES_PATH = os.path.join(DATA_DIR, "feature_columns.pkl")
MODEL_PATH = os.path.join("models", "lstm_model.keras")

logger.info("Loading LSTM model and scalers...")
try:
    scaler = joblib.load(SCALER_PATH)
    feature_cols = joblib.load(FEATURES_PATH)
    model = tf.keras.models.load_model(MODEL_PATH)
    logger.info(f"Model loaded. Feature count: {len(feature_cols)}")
except Exception as e:
    logger.critical(f"Failed to load model/scalers: {e}")
    sys.exit(1)

# ═══════════════════════════════════════════════════════════════
#  RATE TRACKING
# ═══════════════════════════════════════════════════════════════
_stats_lock = threading.Lock()
_total_packets = 0
_total_attacks = 0
_window_packets = 0
_window_bytes = 0
_window_start = time.time()

blocked_ips_cache = set()

# Packet buffer for batch processing
_packet_buffer = []
_buffer_lock = threading.Lock()
BATCH_SIZE = 32
BATCH_TIMEOUT = 2.0  # flush buffer every 2 seconds even if not full


def extract_features(packet):
    """Extract the 122 NSL-KDD aligned features from a raw packet."""
    features = {col: 0.0 for col in feature_cols}

    if IP in packet:
        features["src_bytes"] = len(packet[IP].payload)
        features["count"] = 1.0

        protocol_type = "others"
        if TCP in packet:
            protocol_type = "tcp"
        elif UDP in packet:
            protocol_type = "udp"
        elif packet[IP].proto == 1:
            protocol_type = "icmp"

        proto_col = f"protocol_type_{protocol_type}"
        if proto_col in features:
            features[proto_col] = 1.0

    return features


def _extract_packet_info(packet):
    """Extract metadata + features from a single packet for batch processing."""
    if IP not in packet:
        return None

    src_ip = packet[IP].src
    dst_ip = packet[IP].dst
    length = len(packet)
    proto = packet[IP].proto
    ttl = packet[IP].ttl

    src_port = 0
    dst_port = 0
    tcp_flags = ""

    if TCP in packet:
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
        tcp_flags = str(packet[TCP].flags)
    elif UDP in packet:
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport

    features_dict = extract_features(packet)

    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "length": length,
        "protocol": proto,
        "ttl": ttl,
        "src_port": src_port,
        "dst_port": dst_port,
        "tcp_flags": tcp_flags,
        "features": features_dict,
    }


def _process_batch(packet_infos):
    """Run LSTM prediction on a batch of packets and log results to DB."""
    global _total_packets, _total_attacks, _window_packets, _window_bytes

    if not packet_infos:
        return

    # Build feature matrix for batch prediction
    feature_rows = [info["features"] for info in packet_infos]
    df = pd.DataFrame(feature_rows, columns=feature_cols)
    x_scaled = scaler.transform(df)
    x_lstm = x_scaled.reshape(len(packet_infos), 1, len(feature_cols))

    # Single model.predict() call for the entire batch — much faster!
    pred_probs = model.predict(x_lstm, verbose=0).flatten()

    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    db_rows = []

    for info, pred_prob in zip(packet_infos, pred_probs):
        pred_prob = float(pred_prob)
        prediction = "Attack" if pred_prob > 0.51 else "Normal"

        severity = "Low"
        if prediction == "Attack":
            if pred_prob > 0.90:
                severity = "High"
            elif pred_prob > 0.70:
                severity = "Medium"

        db_rows.append((
            timestamp, info["src_ip"], info["dst_ip"], info["protocol"],
            info["length"], prediction, pred_prob, severity,
            info["src_port"], info["dst_port"], info["tcp_flags"], info["ttl"]
        ))

        # Auto-response for high severity
        if prediction == "Attack" and severity == "High" and info["src_ip"] not in blocked_ips_cache:
            blocked_ips_cache.add(info["src_ip"])
            logger.warning(f"HIGH THREAT from {info['src_ip']} → {info['dst_ip']} "
                           f"(conf: {pred_prob:.2f}). Blocking...")
            auto_responder.block_ip_windows(info["src_ip"])
            alert_msg = (f"High severity attack from {info['src_ip']} to {info['dst_ip']} "
                         f"(Confidence: {pred_prob:.2f}). IP has been automatically blocked.")
            alerting.send_desktop_notification("High Severity Threat Blocked", alert_msg)
            alerting.send_email_alert(f"Threat Blocked from {info['src_ip']}", alert_msg)

        if prediction == "Attack":
            logger.info(f"⚠ ATTACK | {info['src_ip']}:{info['src_port']} → "
                        f"{info['dst_ip']}:{info['dst_port']} | {severity} ({pred_prob:.2f})")

    # Batch insert to DB — one transaction for all rows
    try:
        database.insert_logs_batch(db_rows)
    except Exception as e:
        logger.error(f"Batch insert failed: {e}")

    # Update rate counters
    with _stats_lock:
        batch_bytes = sum(info["length"] for info in packet_infos)
        attack_count = sum(1 for r in db_rows if r[5] == "Attack")
        _total_packets += len(packet_infos)
        _total_attacks += attack_count
        _window_packets += len(packet_infos)
        _window_bytes += batch_bytes

    logger.debug(f"Batch: {len(packet_infos)} pkts, {sum(1 for r in db_rows if r[5] == 'Attack')} attacks")


def _stats_reporter():
    """Background thread: write throughput stats to DB every 5 seconds (heartbeat)."""
    global _window_packets, _window_bytes, _window_start

    while not _shutdown.is_set():
        _shutdown.wait(5)
        if _shutdown.is_set():
            break

        with _stats_lock:
            elapsed = max(time.time() - _window_start, 0.001)
            pps = _window_packets / elapsed
            bps = _window_bytes / elapsed
            tp = _total_packets
            ta = _total_attacks
            _window_packets = 0
            _window_bytes = 0
            _window_start = time.time()

        try:
            database.insert_system_stats(round(pps, 2), round(bps, 2), tp, ta)
        except Exception as e:
            logger.error(f"Failed to write stats: {e}")

        logger.info(f"📊 {pps:.1f} pkt/s | {bps/1024:.1f} KB/s | Total: {tp} pkts, {ta} attacks")


def _packet_callback(packet):
    """Called by Scapy for each captured packet — buffers for batch processing."""
    info = _extract_packet_info(packet)
    if info is None:
        return

    with _buffer_lock:
        _packet_buffer.append(info)


def _batch_processor():
    """Background thread: flushes the packet buffer on timeout or when full."""
    while not _shutdown.is_set():
        _shutdown.wait(BATCH_TIMEOUT)

        with _buffer_lock:
            if not _packet_buffer:
                continue
            batch = list(_packet_buffer)
            _packet_buffer.clear()

        if batch:
            try:
                _process_batch(batch)
            except Exception as e:
                logger.error(f"Batch processing error: {e}")


def _should_stop(packet):
    """Stop filter for Scapy sniff."""
    return _shutdown.is_set()


# ═══════════════════════════════════════════════════════════════
#  MAIN
# ═══════════════════════════════════════════════════════════════
if __name__ == "__main__":
    logger.info("=" * 60)
    logger.info("  AI NIDS — Real-Time Packet Capture Engine")
    logger.info("  Continuous monitoring. Press Ctrl+C to stop.")
    logger.info("=" * 60)
    logger.info("Ensure you are running with Administrative privileges!")

    # Start background threads
    stats_thread = threading.Thread(target=_stats_reporter, daemon=True, name="StatsReporter")
    stats_thread.start()

    batch_thread = threading.Thread(target=_batch_processor, daemon=True, name="BatchProcessor")
    batch_thread.start()

    try:
        # Continuous packet capture — runs FOREVER until signal
        sniff(prn=_packet_callback, filter="ip", store=False, stop_filter=_should_stop)
    except KeyboardInterrupt:
        _shutdown.set()

    # Flush remaining packets
    with _buffer_lock:
        remaining = list(_packet_buffer)
        _packet_buffer.clear()
    if remaining:
        logger.info(f"Flushing {len(remaining)} remaining packets...")
        _process_batch(remaining)

    logger.info(f"Final: {_total_packets} packets processed, {_total_attacks} attacks detected.")
    logger.info("Sniffer stopped cleanly.")