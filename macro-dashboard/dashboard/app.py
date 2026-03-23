"""
dashboard/app.py  [US-09, US-10, US-11, US-14]

Personal Macro Indicator Dashboard — Streamlit entry point.

Sections:
  1. Scorecard — top 8 indicators with MoM delta
  2. Stale-data alerts
  3. Multi-indicator chart with date range, view mode, and derived metric toggle

Run locally:
    streamlit run dashboard/app.py
"""

from __future__ import annotations

from datetime import date, timedelta

import pandas as pd
import plotly.express as px
import streamlit as st

from dashboard.charts import load_derived, load_indicator_list, load_series
from dashboard.scorecard import last_updated, load_scorecard, load_staleness

# ---------------------------------------------------------------------------
# Page config
# ---------------------------------------------------------------------------

st.set_page_config(
    page_title="Macro Dashboard",
    page_icon="📊",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---------------------------------------------------------------------------
# Sidebar
# ---------------------------------------------------------------------------

with st.sidebar:
    st.title("📊 Macro Dashboard")
    st.caption("Personal use — India + Global indicators")
    st.divider()

    upd = last_updated()
    st.metric("Last updated", upd)

    st.divider()
    st.markdown(
        "[View on GitHub](https://github.com) &nbsp;|&nbsp; "
        "[Run pipeline](https://github.com)"
    )
    st.caption("Data: RBI · MoSPI · FRED · NSE")

# ---------------------------------------------------------------------------
# Section 1: Scorecard  [US-11]
# ---------------------------------------------------------------------------

st.header("Macro Snapshot")

scorecard = load_scorecard()

if scorecard.empty:
    st.info("No indicator data yet. Run the pipeline first: `python -m pipeline.fetch_rbi` etc.")
else:
    cols = st.columns(4)
    for i, row in scorecard.iterrows():
        col = cols[i % 4]
        with col:
            mom_val = row.get("mom")
            delta_str = None
            delta_color = "normal"

            if mom_val is not None and not pd.isna(mom_val):
                delta_str = f"{mom_val:+.2f}% MoM"

            value_str = (
                f"{row['value']:,.2f} {row['unit']}"
                if row.get("value") is not None and not pd.isna(row["value"])
                else "N/A"
            )

            st.metric(
                label=row["name"],
                value=value_str,
                delta=delta_str,
            )
            if row.get("latest_date") is not None:
                st.caption(f"as of {row['latest_date']}")

# ---------------------------------------------------------------------------
# Section 2: Stale-data alerts  [US-10]
# ---------------------------------------------------------------------------

staleness = load_staleness()
stale_indicators = [s for s in staleness if s["is_stale"]]

if stale_indicators:
    st.divider()
    with st.expander(f"⚠️ {len(stale_indicators)} stale indicator(s)", expanded=True):
        for s in stale_indicators:
            if s["days_ago"] is not None:
                msg = (
                    f"**{s['name']}** — last data {s['days_ago']} days ago "
                    f"(expected every ~{s['expected_days']} days)"
                )
            else:
                msg = f"**{s['name']}** — no data found"
            st.warning(msg)

# ---------------------------------------------------------------------------
# Section 3: Multi-indicator chart  [US-09]
# ---------------------------------------------------------------------------

st.divider()
st.header("Explore Indicators")

indicator_list = load_indicator_list()

if indicator_list.empty:
    st.info("Run the pipeline to populate data.")
    st.stop()

# Controls row
ctrl_col1, ctrl_col2, ctrl_col3 = st.columns([3, 2, 2])

with ctrl_col1:
    # Group by category for display
    options = indicator_list["slug"].tolist()
    display_names = dict(zip(indicator_list["slug"], indicator_list["name"]))

    selected_slugs = st.multiselect(
        "Select indicators",
        options=options,
        default=options[:3] if len(options) >= 3 else options,
        format_func=lambda s: display_names.get(s, s),
    )

with ctrl_col2:
    today = date.today()
    date_range = st.date_input(
        "Date range",
        value=(today - timedelta(days=3 * 365), today),
        min_value=date(2000, 1, 1),
        max_value=today,
    )
    if isinstance(date_range, (list, tuple)) and len(date_range) == 2:
        date_from, date_to = date_range
    else:
        date_from, date_to = today - timedelta(days=3 * 365), today

with ctrl_col3:
    view_mode = st.radio(
        "View mode",
        options=["Raw value", "YoY %", "MoM %", "3-month MA"],
        index=0,
        horizontal=False,
    )

mode_map = {
    "Raw value": None,
    "YoY %": "yoy",
    "MoM %": "mom",
    "3-month MA": "ma_3m",
}
metric_type = mode_map[view_mode]

# Load data
if selected_slugs:
    if metric_type is None:
        df = load_series(selected_slugs, date_from, date_to)
    else:
        df = load_derived(selected_slugs, metric_type, date_from, date_to)

    if df.empty:
        st.info("No data for the selected indicators and date range.")
    else:
        # Build y-axis label
        units = df["unit"].dropna().unique()
        y_label = " / ".join(units) if len(units) <= 2 else "value"
        if metric_type in ("yoy", "mom"):
            y_label = "% change"

        fig = px.line(
            df,
            x="date",
            y="value",
            color="name",
            labels={"value": y_label, "date": "Date", "name": "Indicator"},
            template="plotly_white",
        )
        fig.update_layout(
            height=480,
            legend=dict(
                orientation="h",
                yanchor="bottom",
                y=1.02,
                xanchor="left",
                x=0,
            ),
            margin=dict(l=0, r=0, t=40, b=0),
            hovermode="x unified",
        )
        fig.update_traces(line=dict(width=1.8))

        st.plotly_chart(fig, use_container_width=True)

        # Data table (collapsed by default)
        with st.expander("View data table"):
            pivot = df.pivot_table(
                index="date", columns="name", values="value"
            ).reset_index()
            st.dataframe(pivot, use_container_width=True)
else:
    st.info("Select one or more indicators above to plot.")

# ---------------------------------------------------------------------------
# Footer
# ---------------------------------------------------------------------------

st.divider()
st.caption(
    "Data sources: Reserve Bank of India · Ministry of Statistics (MoSPI) · "
    "FRED (St. Louis Fed) · NSE India. For personal research use only."
)
