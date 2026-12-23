import streamlit as st
import pandas as pd
import json

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

PACKET_FILE = BASE_DIR / "actual_packets.csv"
ZEEK_LOG = BASE_DIR / "zeek_logs" / "conn.log"
ALERT_FILE = BASE_DIR / "alerts" / "security_events.jsonl"

# ==========================================
# PAGE CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="NetSentry | SOC Dashboard",
    page_icon="🛡️",
    layout="wide"
)

st.markdown("""
<style>
    .block-container {
        padding-top: 2rem;
        padding-bottom: 2rem;
    }

    div[data-testid="stMetric"] {
        background-color: rgba(128, 128, 128, 0.08);
        padding: 18px;
        border-radius: 10px;
        border: 1px solid rgba(128, 128, 128, 0.2);
    }

    h1 {
        letter-spacing: -1px;
    }

    h2, h3 {
        letter-spacing: -0.3px;
    }
</style>
""", unsafe_allow_html=True)

# ==========================================
# LOAD PACKET DATA
# ==========================================

if PACKET_FILE.exists():
    packets_df = pd.read_csv(PACKET_FILE)
else:
    packets_df = pd.DataFrame()

total_packets = len(packets_df)

# ==========================================
# LOAD ZEEK DATA
# ==========================================

total_connections = 0

if ZEEK_LOG.exists():
    with open(ZEEK_LOG, "r") as file:
        for line in file:
            if line.strip() and not line.startswith("#"):
                total_connections += 1

# ==========================================
# LOAD CENTRAL ALERTS
# ==========================================

alert_records = []

if ALERT_FILE.exists():
    with open(ALERT_FILE, "r") as file:
        for line in file:
            if not line.strip():
                continue

            try:
                event = json.loads(line)

                alert_records.append({
                    "Timestamp": event.get("timestamp", "Unknown"),
                    "Event Type": event.get("event_type", "Unknown"),
                    "Severity": event.get("severity", "Unknown"),
                    "Source IP": event.get("source_ip", "Unknown"),
                    "Destination IP": event.get("destination_ip", "Unknown"),
                    "Description": event.get("description", "Unknown")
                })

            except json.JSONDecodeError:
                continue

alerts_df = pd.DataFrame(alert_records)

# ==========================================
# HEADER
# ==========================================

st.title("🛡️ NetSentry")

st.markdown(
    "**SECURITY OPERATIONS CENTER**  |  "
    "Network Monitoring · Threat Detection · Incident Analysis"
)

st.markdown("---")

# ==========================================
# SECURITY METRICS
# ==========================================

st.header("Security Overview")

high_alerts = 0
medium_alerts = 0
low_alerts = 0

if not alerts_df.empty:
    severity_counts = alerts_df["Severity"].value_counts()

    high_alerts = severity_counts.get("HIGH", 0)
    medium_alerts = severity_counts.get("MEDIUM", 0)
    low_alerts = severity_counts.get("LOW", 0)

col1, col2, col3, col4 = st.columns(4)

with col1:
    st.metric("Packet Records", total_packets)

with col2:
    st.metric("Zeek Connections", total_connections)

with col3:
    st.metric("Security Events", len(alerts_df))

with col4:
    st.metric("High Severity", high_alerts)

# ==========================================
# NETWORK TRAFFIC
# ==========================================

st.markdown("---")
st.header("Network Traffic Intelligence")

left, right = st.columns(2)

with left:
    st.subheader("Protocol Distribution")

    if not packets_df.empty and "Protocol" in packets_df.columns:
        protocol_counts = packets_df["Protocol"].value_counts()
        st.bar_chart(protocol_counts, height=280)
    else:
        st.info("No packet data available.")

with right:
    st.subheader("Top Destination IPs")

    if not packets_df.empty and "Destination IP" in packets_df.columns:
        destination_counts = (
            packets_df["Destination IP"].value_counts().head(8)
        )
        st.bar_chart(destination_counts, height=280)
    else:
        st.info("No destination IP data available.")

st.subheader("Top Destination Ports")

if not packets_df.empty and "Destination Port" in packets_df.columns:
    port_counts = (
        packets_df["Destination Port"].astype(str).value_counts().head(8)
    )
    st.bar_chart(port_counts, height=280)
else:
    st.info("No destination port data available.")

# ==========================================
# SECURITY EVENT ANALYSIS
# ==========================================

st.markdown("---")
st.header("Security Event Intelligence")

if not alerts_df.empty:

    left, right = st.columns(2)

    with left:
        st.subheader("Severity Distribution")

        severity_summary = pd.Series({
            "HIGH": high_alerts,
            "MEDIUM": medium_alerts,
            "LOW": low_alerts
        })

        st.bar_chart(severity_summary, height=280)

    with right:
        st.subheader("Detection Engine Activity")

        event_counts = alerts_df["Event Type"].value_counts()

        st.bar_chart(event_counts, height=280)

    # ======================================
    # RECENT SECURITY EVENTS
    # ======================================

    st.markdown("---")
    st.subheader("Recent Security Events")

    recent_events = alerts_df.copy()

    recent_events["_sort_time"] = pd.to_datetime(
        recent_events["Timestamp"],
        errors="coerce",
        utc=True
    )

    recent_events = recent_events.sort_values(
        "_sort_time",
        ascending=False
    ).drop(columns=["_sort_time"])

    st.dataframe(
        recent_events.head(5),
        width="stretch",
        hide_index=True
    )

    # ======================================
    # EVENT INVESTIGATION
    # ======================================

    st.markdown("---")
    st.subheader("Security Event Investigation")

    col1, col2 = st.columns(2)

    with col1:
        severity_options = ["All"] + sorted(
            alerts_df["Severity"].astype(str).unique().tolist()
        )

        selected_severity = st.selectbox(
            "Filter by Severity",
            severity_options
        )

    with col2:
        event_options = ["All"] + sorted(
            alerts_df["Event Type"].astype(str).unique().tolist()
        )

        selected_event = st.selectbox(
            "Filter by Event Type",
            event_options
        )

    filtered_alerts = alerts_df.copy()

    if selected_severity != "All":
        filtered_alerts = filtered_alerts[
            filtered_alerts["Severity"] == selected_severity
        ]

    if selected_event != "All":
        filtered_alerts = filtered_alerts[
            filtered_alerts["Event Type"] == selected_event
        ]

    st.dataframe(
        filtered_alerts,
        width="stretch",
        hide_index=True,
        height=400
    )

else:
    st.info("No central security events available.")

# ==========================================
# FOOTER
# ==========================================

st.markdown("---")

st.caption(
    "NetSentry | Network Security Monitoring & Threat Detection Prototype"
)