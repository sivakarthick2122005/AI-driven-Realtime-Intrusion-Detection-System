"""
dashboard.py — Streamlit dashboard for the AI NIDS.

Uses st.fragment for partial reruns (no full F5 page refresh).
Auto-refreshes data every 3 seconds without flickering.
"""

import streamlit as st
import pandas as pd
import time
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime
import database

# ═══════════════════════════════════════════════════════════════
#  PAGE CONFIG
# ═══════════════════════════════════════════════════════════════
st.set_page_config(
    page_title="AI NIDS — Real-Time Threat Monitor",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed"
)

# ═══════════════════════════════════════════════════════════════
#  DARK THEME CSS
# ═══════════════════════════════════════════════════════════════
st.markdown("""
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&display=swap');

    html, body, [class*="css"] {
        font-family: 'Inter', sans-serif !important;
    }
    .stApp {
        background: linear-gradient(145deg, #0a0e1a 0%, #0d1326 35%, #111b38 70%, #0a0e1a 100%);
    }
    header[data-testid="stHeader"] {
        background: rgba(10, 14, 26, 0.85);
        backdrop-filter: blur(12px);
        border-bottom: 1px solid rgba(56, 189, 248, 0.08);
    }
    section[data-testid="stSidebar"] { display: none; }

    .glass-card {
        background: rgba(15, 23, 42, 0.65);
        backdrop-filter: blur(16px);
        border: 1px solid rgba(56, 189, 248, 0.12);
        border-radius: 16px;
        padding: 20px 24px;
        margin-bottom: 12px;
        transition: all 0.3s ease;
        box-shadow: 0 4px 24px rgba(0, 0, 0, 0.3);
    }
    .glass-card:hover {
        border-color: rgba(56, 189, 248, 0.3);
        box-shadow: 0 8px 40px rgba(56, 189, 248, 0.1);
        transform: translateY(-2px);
    }

    div[data-testid="stMetricValue"] {
        font-size: 2.2rem !important;
        font-weight: 700 !important;
        background: linear-gradient(135deg, #e2e8f0, #f8fafc);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
    }
    div[data-testid="stMetricLabel"] {
        font-size: 0.85rem !important;
        font-weight: 500 !important;
        color: #94a3b8 !important;
        text-transform: uppercase;
        letter-spacing: 0.05em;
    }
    div[data-testid="metric-container"] {
        background: rgba(15, 23, 42, 0.6);
        backdrop-filter: blur(12px);
        border: 1px solid rgba(56, 189, 248, 0.1);
        border-radius: 14px;
        padding: 16px 20px;
        box-shadow: 0 2px 16px rgba(0, 0, 0, 0.25);
        transition: all 0.3s ease;
    }
    div[data-testid="metric-container"]:hover {
        border-color: rgba(56, 189, 248, 0.25);
        transform: translateY(-1px);
    }

    h1 {
        background: linear-gradient(135deg, #38bdf8 0%, #818cf8 50%, #c084fc 100%);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        font-weight: 800 !important;
        font-size: 2rem !important;
    }
    h2, h3 { color: #e2e8f0 !important; font-weight: 600 !important; }
    .stMarkdown p { color: #94a3b8; }

    .stDataFrame {
        border-radius: 12px;
        overflow: hidden;
        border: 1px solid rgba(56, 189, 248, 0.08);
    }

    .status-badge {
        display: inline-flex;
        align-items: center;
        gap: 8px;
        padding: 6px 16px;
        border-radius: 20px;
        font-size: 0.85rem;
        font-weight: 600;
    }
    .status-online {
        background: rgba(16, 185, 129, 0.15);
        border: 1px solid rgba(16, 185, 129, 0.3);
        color: #34d399;
    }
    .status-offline {
        background: rgba(239, 68, 68, 0.15);
        border: 1px solid rgba(239, 68, 68, 0.3);
        color: #f87171;
    }
    @keyframes pulse-dot {
        0%, 100% { opacity: 1; transform: scale(1); }
        50% { opacity: 0.5; transform: scale(0.85); }
    }
    .pulse-dot {
        width: 8px; height: 8px;
        border-radius: 50%;
        display: inline-block;
        animation: pulse-dot 1.5s ease-in-out infinite;
    }
    .pulse-dot-green { background: #34d399; box-shadow: 0 0 8px #34d399; }
    .pulse-dot-red { background: #f87171; box-shadow: 0 0 8px #f87171; }

    hr {
        border: none;
        height: 1px;
        background: linear-gradient(90deg, transparent, rgba(56, 189, 248, 0.2), transparent);
        margin: 24px 0;
    }

    ::-webkit-scrollbar { width: 6px; }
    ::-webkit-scrollbar-track { background: rgba(15, 23, 42, 0.5); }
    ::-webkit-scrollbar-thumb { background: rgba(56, 189, 248, 0.25); border-radius: 3px; }
</style>
""", unsafe_allow_html=True)


PLOTLY_LAYOUT = dict(
    paper_bgcolor="rgba(0,0,0,0)",
    plot_bgcolor="rgba(0,0,0,0)",
    font=dict(family="Inter", color="#94a3b8"),
    margin=dict(l=20, r=20, t=30, b=20),
    xaxis=dict(gridcolor="rgba(56,189,248,0.06)", zerolinecolor="rgba(56,189,248,0.06)"),
    yaxis=dict(gridcolor="rgba(56,189,248,0.06)", zerolinecolor="rgba(56,189,248,0.06)"),
)

SEVERITY_COLORS = {"Safe": "#10b981", "Low": "#fbbf24", "Medium": "#f97316", "High": "#ef4444"}
PROTO_MAP = {6: "TCP", 17: "UDP", 1: "ICMP"}


def map_protocol(p):
    return PROTO_MAP.get(p, f"Other({p})")


# ═══════════════════════════════════════════════════════════════
#  HEADER (static — never re-renders)
# ═══════════════════════════════════════════════════════════════
st.title("🛡️ AI Network Intrusion Detection System")
st.markdown("**Real-Time LSTM Deep Learning** · Automated Threat Mitigation · Continuous Monitoring")

# ═══════════════════════════════════════════════════════════════
#  LIVE DATA SECTION — auto-refreshes via st.fragment
# ═══════════════════════════════════════════════════════════════
@st.fragment(run_every=3)
def live_dashboard():
    """This fragment re-runs every 3 seconds WITHOUT refreshing the whole page."""

    # Load data
    try:
        df = database.load_recent_logs(limit=2000)
        sessions_df = database.get_attack_sessions()
        blocked_df = database.get_blocked_ips()
        health = database.get_system_health()
        stats = database.get_latest_system_stats()
        top_talkers_df = database.get_top_talkers(limit=8)
        proto_df = database.get_protocol_distribution()
    except Exception:
        df = pd.DataFrame(columns=["timestamp", "src_ip", "dst_ip", "protocol", "length",
                                    "prediction", "confidence", "severity"])
        sessions_df = blocked_df = top_talkers_df = proto_df = pd.DataFrame()
        health = {"alive": False, "last_heartbeat": "Never"}
        stats = {"packets_per_sec": 0, "bytes_per_sec": 0, "total_packets": 0, "total_attacks": 0}

    # ── Status Bar ──────────────────────────────────────────
    now_str = datetime.now().strftime("%H:%M:%S")
    is_alive = health.get("alive", False)

    if is_alive:
        st.markdown(f"""
        <div class="status-badge status-online">
            <span class="pulse-dot pulse-dot-green"></span>
            SNIFFER ONLINE &nbsp;·&nbsp; {stats.get('packets_per_sec', 0):.1f} pkt/s &nbsp;·&nbsp;
            {stats.get('bytes_per_sec', 0)/1024:.1f} KB/s &nbsp;·&nbsp; Refreshed: {now_str}
        </div>
        """, unsafe_allow_html=True)
    else:
        st.markdown(f"""
        <div class="status-badge status-offline">
            <span class="pulse-dot pulse-dot-red"></span>
            SNIFFER OFFLINE &nbsp;·&nbsp; Last: {health.get('last_heartbeat', 'Never')} &nbsp;·&nbsp; {now_str}
        </div>
        """, unsafe_allow_html=True)

    st.markdown("---")

    # ── KPI Metrics ─────────────────────────────────────────
    total_packets = len(df)
    attacks = len(df[df['prediction'] == 'Attack']) if total_packets > 0 else 0
    normal = len(df[df['prediction'] == 'Normal']) if total_packets > 0 else 0
    blocked_count = len(blocked_df)

    m1, m2, m3, m4 = st.columns(4)
    with m1:
        st.metric("📦 Packets Analyzed", f"{total_packets:,}")
    with m2:
        st.metric("✅ Normal Traffic", f"{normal:,}")
    with m3:
        st.metric("🚨 Threats Detected", f"{attacks:,}",
                  delta=f"+{attacks}" if attacks > 0 else None, delta_color="inverse")
    with m4:
        st.metric("🔒 IPs Auto-Blocked", f"{blocked_count:,}",
                  delta=f"+{blocked_count}" if blocked_count > 0 else None, delta_color="inverse")

    st.markdown("---")

    if total_packets > 0:
        # ── Charts Row ──────────────────────────────────────
        chart_col, donut_col = st.columns([2, 1])

        with chart_col:
            st.markdown('<div class="glass-card">', unsafe_allow_html=True)
            st.subheader("📈 Live Traffic Timeline")
            try:
                df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')
                df_valid = df.dropna(subset=['timestamp'])
                if not df_valid.empty:
                    df_plot = df_valid.copy()
                    df_plot.loc[df_plot['prediction'] == 'Normal', 'severity'] = 'Safe'
                    df_grouped = (df_plot.groupby([df_plot['timestamp'].dt.floor('10s'), 'severity'])
                                  .size().reset_index(name='count'))
                    fig = px.area(df_grouped, x='timestamp', y='count', color='severity',
                                  color_discrete_map=SEVERITY_COLORS,
                                  labels={"timestamp": "", "count": "Packets", "severity": "Level"})
                    fig.update_layout(**PLOTLY_LAYOUT, height=320)
                    fig.update_traces(line=dict(width=1.5), opacity=0.7)
                    st.plotly_chart(fig, use_container_width=True, key="timeline")
                else:
                    st.info("Collecting data...")
            except Exception as e:
                st.error(f"Chart error: {e}")
            st.markdown('</div>', unsafe_allow_html=True)

        with donut_col:
            st.markdown('<div class="glass-card">', unsafe_allow_html=True)
            st.subheader("🌐 Protocol Distribution")
            if not proto_df.empty:
                proto_df['name'] = proto_df['protocol'].apply(map_protocol)
                fig_proto = go.Figure(data=[go.Pie(
                    labels=proto_df['name'], values=proto_df['cnt'],
                    hole=0.55,
                    marker=dict(colors=['#38bdf8', '#818cf8', '#34d399', '#fbbf24', '#f97316']),
                    textinfo='label+percent',
                    textfont=dict(size=12, color='#e2e8f0'),
                )])
                fig_proto.update_layout(**PLOTLY_LAYOUT, height=320, showlegend=False)
                st.plotly_chart(fig_proto, use_container_width=True, key="proto")
            else:
                st.info("No protocol data yet.")
            st.markdown('</div>', unsafe_allow_html=True)

        st.markdown("---")

        # ── Tables Row ──────────────────────────────────────
        table_left, table_right = st.columns(2)

        with table_left:
            st.markdown('<div class="glass-card">', unsafe_allow_html=True)
            st.subheader("🎯 Top Threat Sources")
            if not top_talkers_df.empty:
                display_df = top_talkers_df.copy()
                display_df.columns = ["Source IP", "Packets", "Attacks", "Max Severity", "Last Seen"]
                st.dataframe(display_df, use_container_width=True, hide_index=True)
            else:
                st.info("No traffic data yet.")
            st.markdown('</div>', unsafe_allow_html=True)

        with table_right:
            st.markdown('<div class="glass-card">', unsafe_allow_html=True)
            st.subheader("🔒 Auto-Blocked IPs")
            if not blocked_df.empty:
                st.dataframe(blocked_df, use_container_width=True, hide_index=True)
            else:
                st.success("No IPs blocked.")

            st.subheader("⚡ Attack Sessions")
            if not sessions_df.empty:
                st.dataframe(sessions_df.head(8), use_container_width=True, hide_index=True)
            else:
                st.info("No active attack sessions.")
            st.markdown('</div>', unsafe_allow_html=True)

        st.markdown("---")

        # ── Live Packet Stream ──────────────────────────────
        st.markdown('<div class="glass-card">', unsafe_allow_html=True)
        st.subheader("📡 Live Packet Stream")
        stream_df = df.sort_values(by='id', ascending=False).head(50)
        if not stream_df.empty:
            display_cols = ['timestamp', 'src_ip', 'dst_ip', 'protocol', 'length',
                            'prediction', 'confidence', 'severity']
            available_cols = [c for c in display_cols if c in stream_df.columns]
            show_df = stream_df[available_cols].copy()
            if 'protocol' in show_df.columns:
                show_df['protocol'] = show_df['protocol'].apply(map_protocol)
            if 'confidence' in show_df.columns:
                show_df['confidence'] = show_df['confidence'].apply(
                    lambda x: f"{x:.3f}" if pd.notna(x) else "")
            show_df.columns = [c.replace('_', ' ').title() for c in show_df.columns]
            st.dataframe(show_df, use_container_width=True, hide_index=True, height=400)
        st.markdown('</div>', unsafe_allow_html=True)

    else:
        st.markdown("""
        <div class="glass-card" style="text-align:center; padding:60px 24px;">
            <div style="font-size:4rem; margin-bottom:16px;">📡</div>
            <h2 style="color:#e2e8f0 !important; margin-bottom:8px;">Awaiting Live Data</h2>
            <p style="color:#64748b; font-size:1.1rem;">
                The packet sniffer has not sent data yet.<br/>
                Start <code>run_system.py</code> with Admin privileges to begin monitoring.
            </p>
        </div>
        """, unsafe_allow_html=True)


# Run the live dashboard fragment
live_dashboard()