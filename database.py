"""
database.py — Thread-safe SQLite database layer for the AI NIDS.

- Thread-local connections with WAL mode for concurrent read/write
- Batch insert for high-throughput packet logging
- System health heartbeat tracking
- Analytics queries for dashboard
"""

import sqlite3
import threading
import pandas as pd
from datetime import datetime, timedelta

DB_FILE = "nids_logs.db"

# Thread-local storage — each thread reuses its own connection
_local = threading.local()


def _get_connection():
    """Return a thread-local SQLite connection with WAL mode."""
    conn = getattr(_local, "connection", None)
    if conn is None:
        conn = sqlite3.connect(DB_FILE, check_same_thread=False, timeout=15)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=10000")
        _local.connection = conn
    return conn


def init_db():
    """Create all tables and indexes if they don't exist."""
    conn = _get_connection()
    cursor = conn.cursor()

    # Packet logs
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS logs (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp   TEXT    NOT NULL,
            src_ip      TEXT    NOT NULL,
            dst_ip      TEXT    NOT NULL,
            protocol    INTEGER,
            length      INTEGER,
            prediction  TEXT    NOT NULL,
            confidence  REAL,
            severity    TEXT,
            src_port    INTEGER DEFAULT 0,
            dst_port    INTEGER DEFAULT 0,
            tcp_flags   TEXT    DEFAULT '',
            ttl         INTEGER DEFAULT 0
        )
    ''')

    # Blocked IPs
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS blocked_ips (
            ip        TEXT PRIMARY KEY,
            timestamp TEXT,
            reason    TEXT
        )
    ''')

    # System stats (heartbeat + throughput)
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS system_stats (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp       TEXT    NOT NULL,
            packets_per_sec REAL    DEFAULT 0,
            bytes_per_sec   REAL    DEFAULT 0,
            total_packets   INTEGER DEFAULT 0,
            total_attacks   INTEGER DEFAULT 0
        )
    ''')

    # Performance indexes
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_logs_timestamp  ON logs(timestamp)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_logs_src_ip     ON logs(src_ip)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_logs_prediction ON logs(prediction)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_logs_severity   ON logs(severity)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_stats_timestamp ON system_stats(timestamp)")

    conn.commit()


# ═══════════════════════════════════════════════════════════════
#  WRITE OPERATIONS
# ═══════════════════════════════════════════════════════════════

def insert_log(timestamp, src_ip, dst_ip, protocol, length, prediction, confidence, severity,
               src_port=0, dst_port=0, tcp_flags="", ttl=0):
    """Insert a single packet log entry."""
    conn = _get_connection()
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO logs (timestamp, src_ip, dst_ip, protocol, length, prediction,
                          confidence, severity, src_port, dst_port, tcp_flags, ttl)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', (timestamp, src_ip, dst_ip, protocol, length, prediction,
          confidence, severity, src_port, dst_port, tcp_flags, ttl))
    conn.commit()


def insert_logs_batch(rows: list):
    """Batch-insert multiple log rows in a single transaction."""
    if not rows:
        return
    conn = _get_connection()
    cursor = conn.cursor()
    cursor.executemany('''
        INSERT INTO logs (timestamp, src_ip, dst_ip, protocol, length, prediction,
                          confidence, severity, src_port, dst_port, tcp_flags, ttl)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', rows)
    conn.commit()


def insert_system_stats(packets_per_sec, bytes_per_sec, total_packets, total_attacks):
    """Record a throughput / health snapshot (heartbeat)."""
    conn = _get_connection()
    cursor = conn.cursor()
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute('''
        INSERT INTO system_stats (timestamp, packets_per_sec, bytes_per_sec, total_packets, total_attacks)
        VALUES (?, ?, ?, ?, ?)
    ''', (ts, packets_per_sec, bytes_per_sec, total_packets, total_attacks))
    conn.commit()


def log_blocked_ip(ip, reason):
    """Record a blocked IP (idempotent)."""
    conn = _get_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            "INSERT INTO blocked_ips (ip, timestamp, reason) VALUES (?, ?, ?)",
            (ip, datetime.now().strftime("%Y-%m-%d %H:%M:%S"), reason)
        )
        conn.commit()
    except sqlite3.IntegrityError:
        pass  # Already blocked


# ═══════════════════════════════════════════════════════════════
#  READ / ANALYTICS OPERATIONS
# ═══════════════════════════════════════════════════════════════

def load_recent_logs(limit=2000):
    """Return the most recent N packet logs as a DataFrame."""
    conn = _get_connection()
    return pd.read_sql_query(
        f"SELECT * FROM logs ORDER BY id DESC LIMIT {limit}", conn
    )


def get_attack_sessions():
    """Return attack sessions grouped by source IP."""
    conn = _get_connection()
    query = '''
        SELECT src_ip,
               MIN(timestamp) AS start_time,
               MAX(timestamp) AS last_seen,
               COUNT(*)       AS packet_count,
               MAX(severity)  AS max_severity
        FROM logs
        WHERE prediction = 'Attack'
        GROUP BY src_ip
        ORDER BY last_seen DESC
    '''
    return pd.read_sql_query(query, conn)


def get_blocked_ips():
    """Return all blocked IPs."""
    conn = _get_connection()
    return pd.read_sql_query("SELECT * FROM blocked_ips ORDER BY timestamp DESC", conn)


def get_top_talkers(limit=10):
    """Return top source IPs by packet volume."""
    conn = _get_connection()
    query = f'''
        SELECT src_ip,
               COUNT(*)                                        AS packet_count,
               SUM(CASE WHEN prediction='Attack' THEN 1 ELSE 0 END) AS attack_count,
               MAX(severity)                                   AS max_severity,
               MAX(timestamp)                                  AS last_seen
        FROM logs
        GROUP BY src_ip
        ORDER BY packet_count DESC
        LIMIT {limit}
    '''
    return pd.read_sql_query(query, conn)


def get_protocol_distribution():
    """Return packet counts grouped by protocol number."""
    conn = _get_connection()
    return pd.read_sql_query(
        "SELECT protocol, COUNT(*) AS cnt FROM logs GROUP BY protocol ORDER BY cnt DESC", conn
    )


def get_severity_counts():
    """Return counts per severity level."""
    conn = _get_connection()
    return pd.read_sql_query(
        "SELECT severity, COUNT(*) AS cnt FROM logs GROUP BY severity ORDER BY cnt DESC", conn
    )


def get_latest_system_stats():
    """Return the most recent system_stats row."""
    conn = _get_connection()
    df = pd.read_sql_query(
        "SELECT * FROM system_stats ORDER BY id DESC LIMIT 1", conn
    )
    if df.empty:
        return {"packets_per_sec": 0, "bytes_per_sec": 0, "total_packets": 0, "total_attacks": 0}
    return df.iloc[0].to_dict()


def get_system_health():
    """Check if the sniffer is alive by inspecting the last heartbeat."""
    conn = _get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT timestamp FROM system_stats ORDER BY id DESC LIMIT 1")
    row = cursor.fetchone()
    if row is None:
        return {"alive": False, "last_heartbeat": "Never"}
    try:
        last_ts = datetime.strptime(row[0], "%Y-%m-%d %H:%M:%S")
        age = (datetime.now() - last_ts).total_seconds()
        return {"alive": age < 15, "last_heartbeat": row[0]}
    except Exception:
        return {"alive": False, "last_heartbeat": row[0]}


# ═══════════════════════════════════════════════════════════════
#  MAINTENANCE
# ═══════════════════════════════════════════════════════════════

def prune_old_logs(hours=24):
    """Delete log entries older than N hours."""
    conn = _get_connection()
    cutoff = (datetime.now() - timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
    cursor = conn.cursor()
    cursor.execute("DELETE FROM logs WHERE timestamp < ?", (cutoff,))
    cursor.execute("DELETE FROM system_stats WHERE timestamp < ?", (cutoff,))
    deleted = cursor.rowcount
    conn.commit()
    return deleted


# Initialize on import
init_db()
