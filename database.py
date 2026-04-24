import sqlite3
import pandas as pd
from datetime import datetime

DB_FILE = "nids_logs.db"

def init_db():
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    
    # Table for individual packet logs
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            src_ip TEXT,
            dst_ip TEXT,
            protocol INTEGER,
            length INTEGER,
            prediction TEXT,
            confidence REAL,
            severity TEXT
        )
    ''')
    
    # Table for blocked IPs
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS blocked_ips (
            ip TEXT PRIMARY KEY,
            timestamp TEXT,
            reason TEXT
        )
    ''')
    
    conn.commit()
    conn.close()

def insert_log(timestamp, src_ip, dst_ip, protocol, length, prediction, confidence, severity):
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO logs (timestamp, src_ip, dst_ip, protocol, length, prediction, confidence, severity)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ''', (timestamp, src_ip, dst_ip, protocol, length, prediction, confidence, severity))
    conn.commit()
    conn.close()

def load_recent_logs(limit=1000):
    conn = sqlite3.connect(DB_FILE)
    df = pd.read_sql_query(f"SELECT * FROM logs ORDER BY id DESC LIMIT {limit}", conn)
    conn.close()
    return df

def get_attack_sessions():
    conn = sqlite3.connect(DB_FILE)
    # Group attacks by source IP to find active sessions
    query = '''
        SELECT src_ip, MIN(timestamp) as start_time, MAX(timestamp) as last_seen, 
               COUNT(*) as packet_count, MAX(severity) as max_severity
        FROM logs 
        WHERE prediction = 'Attack'
        GROUP BY src_ip
        ORDER BY last_seen DESC
    '''
    df = pd.read_sql_query(query, conn)
    conn.close()
    return df

def log_blocked_ip(ip, reason):
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    try:
        cursor.execute("INSERT INTO blocked_ips (ip, timestamp, reason) VALUES (?, ?, ?)", 
                       (ip, datetime.now().strftime("%Y-%m-%d %H:%M:%S"), reason))
        conn.commit()
    except sqlite3.IntegrityError:
        pass # Already blocked
    conn.close()

def get_blocked_ips():
    conn = sqlite3.connect(DB_FILE)
    df = pd.read_sql_query("SELECT * FROM blocked_ips ORDER BY timestamp DESC", conn)
    conn.close()
    return df

# Initialize the db on import
init_db()
