import streamlit as st
import pandas as pd
import time
import os
import plotly.express as px
import database

st.set_page_config(page_title="Enterprise AI NIDS", page_icon="🛡️", layout="wide")

# Modern styling for metrics
st.markdown("""
<style>
    div[data-testid="stMetricValue"] {
        font-size: 2.5rem;
    }
</style>
""", unsafe_allow_html=True)

st.title("🛡️ Enterprise AI Network Intrusion Detection System")
st.markdown("Powered by LSTM Deep Learning & Automated Threat Mitigation")

# Create a placeholder to dynamically update the whole dashboard area
placeholder = st.empty()

while True:
    try:
        df = database.load_recent_logs(limit=2000)
        sessions_df = database.get_attack_sessions()
        blocked_df = database.get_blocked_ips()
    except Exception:
        df = pd.DataFrame(columns=["timestamp", "src_ip", "dst_ip", "protocol", "length", "prediction", "confidence", "severity"])
        sessions_df = pd.DataFrame()
        blocked_df = pd.DataFrame()
        
    with placeholder.container():
        # Layout metrics
        col1, col2, col3, col4 = st.columns(4)
    
        total_packets = len(df)
        attacks = len(df[df['prediction'] == 'Attack']) if total_packets > 0 else 0
        normal = len(df[df['prediction'] == 'Normal']) if total_packets > 0 else 0
        blocked_count = len(blocked_df)
        
        with col1:
            st.metric(label="Recent Packets Analyzed", value=total_packets)
        with col2:
            st.metric(label="Normal Traffic", value=normal)
        with col3:
            st.metric(label="Threats Detected", value=attacks, delta=attacks, delta_color="inverse")
        with col4:
            st.metric(label="IPs Auto-Blocked", value=blocked_count, delta=blocked_count, delta_color="inverse")
            
        st.markdown("---")
        
        if total_packets > 0:
            # Layout for charts
            chart_col, table_col = st.columns((2, 1))
            
            with chart_col:
                st.subheader("Traffic Volume by Severity")
                try:
                    df['timestamp'] = pd.to_datetime(df['timestamp'], errors='coerce')
                    df_valid = df.dropna(subset=['timestamp'])
                    if not df_valid.empty:
                        # Map Normal to a Severity level for proper coloring
                        df_valid.loc[df_valid['prediction'] == 'Normal', 'severity'] = 'Safe'
                        
                        df_grouped = df_valid.groupby([df_valid['timestamp'].dt.floor('S'), 'severity']).size().reset_index(name='counts')
                        
                        fig = px.line(df_grouped, x='timestamp', y='counts', color='severity',
                                      color_discrete_map={"Safe": "#00CC96", "Low": "#FAD02C", "Medium": "#FFA15A", "High": "#EF553B"},
                                      labels={"timestamp": "Time", "counts": "Packet Count"})
                        fig.update_layout(margin=dict(l=20, r=20, t=20, b=20), paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)")
                        st.plotly_chart(fig, use_container_width=True)
                except Exception as e:
                    st.error(f"Error drawing chart: {e}")
                
                st.subheader("Attack Sessions Overview")
                if not sessions_df.empty:
                    st.dataframe(sessions_df, use_container_width=True)
                else:
                    st.info("No active attack sessions.")
                
            with table_col:
                st.subheader("Auto-Responder: Blocked IPs")
                if not blocked_df.empty:
                    st.dataframe(blocked_df, use_container_width=True)
                else:
                    st.success("No IPs blocked recently.")
                
                st.subheader("Recent High Severity Alerts")
                high_df = df[df['severity'] == 'High'].sort_values(by='timestamp', ascending=False).head(10)
                if not high_df.empty:
                    st.dataframe(high_df[['timestamp', 'src_ip', 'confidence']], use_container_width=True)
                else:
                    st.success("No high severity attacks detected.")
                    
            # Full logs table
            st.subheader("Live Packet Stream")
            st.dataframe(df.sort_values(by='id', ascending=False).head(30), use_container_width=True)
            
        else:
            st.info("Waiting for data... Start `realtime_detector.py` to capture live traffic into the SQLite Database.")

    # Refresh every 5 seconds
    time.sleep(5)
    st.rerun()