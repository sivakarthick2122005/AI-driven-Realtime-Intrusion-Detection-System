import os
import joblib
import datetime
import pandas as pd
import numpy as np
import tensorflow as tf
from scapy.all import sniff, IP, TCP, UDP
import warnings
import sys
import database
import alerting
import auto_responder

warnings.filterwarnings("ignore")

# Force utf-8 encoding for standard output (helps resolve Windows console issues)
sys.stdout.reconfigure(encoding='utf-8')

# Track blocked IPs in memory to avoid redundant firewall calls
blocked_ips_cache = set()

# Constants
DATA_DIR = "data"
SCALER_PATH = os.path.join(DATA_DIR, "scaler.pkl")
FEATURES_PATH = os.path.join(DATA_DIR, "feature_columns.pkl")
MODEL_PATH = os.path.join("models", "lstm_model.keras")

print("Loading model and scalers...")
try:
    scaler = joblib.load(SCALER_PATH)
    feature_cols = joblib.load(FEATURES_PATH)
    model = tf.keras.models.load_model(MODEL_PATH)
except Exception as e:
    print(f"Error loading model/scalers: {e}. Ensure you ran prepare_dataset.py and train_lstm.py")
    sys.exit(1)

def extract_features(packet):
    # Initialize all 122 expected features with 0.0
    features = {col: 0.0 for col in feature_cols}
    
    if IP in packet:
        # Simplistic mapping of packet properties to NSL-KDD for real-time demonstration
        features["src_bytes"] = len(packet[IP].payload)
        features["count"] = 1.0 # Current packet
        
        protocol_type = "others"
        if TCP in packet:
            protocol_type = "tcp"
        elif UDP in packet:
            protocol_type = "udp"
        elif packet[IP].proto == 1: # ICMP
            protocol_type = "icmp"
        
        # One-hot match
        proto_col = f"protocol_type_{protocol_type}"
        if proto_col in features:
            features[proto_col] = 1.0
            
    return features

def predict_packet(packet):
    if IP not in packet:
        return
        
    src_ip = packet[IP].src
    dst_ip = packet[IP].dst
    length = len(packet)
    proto = packet[IP].proto
    
    # Feature extraction & scaling
    features_dict = extract_features(packet)
    df = pd.DataFrame([features_dict], columns=feature_cols)
    x_scaled = scaler.transform(df)
    
    # LSTM reshape
    x_lstm = x_scaled.reshape(1, 1, len(feature_cols))
    
    # Prediction
    pred_prob = float(model.predict(x_lstm, verbose=0)[0][0])
    prediction = "Attack" if pred_prob > 0.51 else "Normal"
    
    # Determine severity
    severity = "Low"
    if prediction == "Attack":
        if pred_prob > 0.90:
            severity = "High"
        elif pred_prob > 0.70:
            severity = "Medium"
        else:
            severity = "Low"
    
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    # Log to Database
    database.insert_log(timestamp, src_ip, dst_ip, proto, length, prediction, pred_prob, severity)
    
    # Auto-Response and Alerting for High Severity
    if prediction == "Attack" and severity == "High" and src_ip not in blocked_ips_cache:
        # Avoid blocking local addresses or broadcast, but for demo we will allow it
        blocked_ips_cache.add(src_ip)
        
        # Block the IP
        print(f"\n[!] HIGH SEVERITY THREAT: Blocking IP {src_ip}...")
        auto_responder.block_ip_windows(src_ip)
        
        # Send alerts
        alert_msg = f"High severity attack detected from {src_ip} to {dst_ip} (Confidence: {pred_prob:.2f}). IP has been automatically blocked."
        alerting.send_desktop_notification("High Severity Threat Blocked", alert_msg)
        alerting.send_email_alert(f"Threat Blocked from {src_ip}", alert_msg)
    
    # Console output
    if prediction == "Attack":
        print(f"[!] {timestamp} | {src_ip} -> {dst_ip} | {prediction} ({severity}) ({pred_prob:.2f})")
    else:
        print(f"[*] {timestamp} | {src_ip} -> {dst_ip} | {prediction} ({pred_prob:.2f})")

if __name__ == "__main__":
    print("Starting real-time packet sniffer (Press Ctrl+C to stop)...")
    print("Ensure you are running this with Administrative privileges!")
    # Capture IP traffic only, no limit
    sniff(prn=predict_packet, filter="ip", store=False)