from __future__ import annotations

import pandas as pd
import plotly.express as px
import streamlit as st

from src.ingest import IngestConfig, ingest_bytes
from src.security import redact_record, safe_error_message, sanitize_dataframe


st.title("Triage Helper")
st.caption("MVP ingest for Microsoft, Lightspeed, and Cisco logs")
MAX_UI_ROWS = 5000

source_timezone = st.sidebar.selectbox(
    "Source timezone",
    options=["UTC", "America/New_York", "America/Chicago", "America/Denver", "America/Los_Angeles"],
    index=1,
    help="Used for logs with timestamps that do not include timezone info.",
)

ingest_profile = st.sidebar.radio(
    "Ingest profile",
    options=["strict", "large_file_optimized"],
    index=0,
    help="Strict rejects bad timestamps. Large-file optimized uses fallback timestamp when needed.",
)

uploaded_file = st.file_uploader("Drop your log file", type=["csv", "json", "jsonl", "log", "txt"])

if uploaded_file:
    config = IngestConfig.from_profile(ingest_profile, source_timezone)
    file_bytes = uploaded_file.getvalue()
    file_size_mb = len(file_bytes) / (1024 * 1024)

    if file_size_mb > config.max_file_mb:
        st.error(f"File too large: {file_size_mb:.1f}MB. Current limit is {config.max_file_mb}MB.")
        st.stop()

    try:
        result = ingest_bytes(file_bytes, uploaded_file.name, config)
    except Exception as ex:
        st.error("Ingest failed. Check file format, timezone, and profile.")
        st.caption(f"Details: {safe_error_message(ex)}")
        st.stop()
    else:
        st.subheader("Ingest Summary")
        st.json(result.stats)

        if result.events:
            events_df = sanitize_dataframe(pd.DataFrame(result.events), max_rows=MAX_UI_ROWS)
            st.subheader("Normalized Events")
            if result.stats.get("ingested", 0) > len(events_df):
                st.info(f"Showing first {len(events_df)} events for safety/performance.")

            selected_severity = st.sidebar.multiselect(
                "Severity",
                options=sorted(events_df["severity"].dropna().unique().tolist()),
                default=sorted(events_df["severity"].dropna().unique().tolist()),
            )

            filtered = events_df[events_df["severity"].isin(selected_severity)]

            fig = px.histogram(filtered, x="severity", color="vendor", title="Events by Severity")
            st.plotly_chart(fig, use_container_width=True)

            if "event_time_utc" in filtered.columns:
                timeline = px.scatter(
                    filtered,
                    x="event_time_utc",
                    y="vendor",
                    color="severity",
                    hover_data=["event_type", "action", "message"],
                    title="Event Timeline (UTC)",
                )
                st.plotly_chart(timeline, use_container_width=True)

            st.dataframe(filtered, use_container_width=True)
        else:
            st.warning("No records were ingested.")

        if result.rejects:
            st.subheader("Rejected Rows")
            if result.stats.get("rejects_truncated", 0) > 0:
                st.info(
                    f"Showing first {result.stats.get('rejected_stored', 0)} rejects. "
                    f"Additional rejects not stored: {result.stats.get('rejects_truncated', 0)}"
                )
            redacted_rejects = [redact_record(r) for r in result.rejects[:MAX_UI_ROWS]]
            st.dataframe(pd.DataFrame(redacted_rejects), use_container_width=True)