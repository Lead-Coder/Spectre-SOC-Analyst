from typing import Any
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go

COLORS = {"critical": "#ff3366", "high": "#ff8b43", "medium": "#ffcc00", "low": "#00d4ff", "informational": "#94a3b8", "unknown": "#6b7280"}
LAYOUT = dict(template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(18,18,26,.72)", font=dict(family="JetBrains Mono", color="#e0e0e0"), margin=dict(l=20, r=20, t=35, b=25))


def empty_chart(message: str) -> go.Figure:
    fig = go.Figure()
    fig.add_annotation(text=message, showarrow=False, font=dict(color="#8a8fa3", family="JetBrains Mono"))
    fig.update_layout(**LAYOUT, height=280, xaxis=dict(visible=False), yaxis=dict(visible=False))
    return fig


def severity_distribution(events: list[dict[str, Any]]) -> go.Figure:
    if not events: return empty_chart("NO EVENT SIGNAL AVAILABLE")
    data = pd.DataFrame(events)
    counts = data.get("severity", pd.Series(dtype=str)).fillna("unknown").str.lower().value_counts().reset_index()
    counts.columns = ["severity", "count"]
    fig = px.bar(counts, x="severity", y="count", color="severity", color_discrete_map=COLORS)
    fig.update_layout(**LAYOUT, height=280, showlegend=False, xaxis_title=None, yaxis_title="COUNT")
    return fig


def type_distribution(events: list[dict[str, Any]]) -> go.Figure:
    if not events: return empty_chart("NO EVENT SIGNAL AVAILABLE")
    data = pd.DataFrame(events)
    counts = data.get("event_type", pd.Series(dtype=str)).fillna("unknown").value_counts().head(8).reset_index()
    counts.columns = ["type", "count"]
    fig = px.pie(counts, names="type", values="count", hole=.62, color_discrete_sequence=["#00ff88", "#00d4ff", "#ff00ff", "#ffcc00", "#ff3366"])
    fig.update_layout(**LAYOUT, height=280, legend=dict(font=dict(size=10)))
    return fig


def events_over_time(events: list[dict[str, Any]]) -> go.Figure:
    data = pd.DataFrame(events)
    if data.empty or "timestamp" not in data: return empty_chart("TIMESTAMP DATA UNAVAILABLE")
    data["timestamp"] = pd.to_datetime(data["timestamp"], errors="coerce")
    data = data.dropna(subset=["timestamp"])
    if data.empty: return empty_chart("TIMESTAMP DATA UNAVAILABLE")
    data["bucket"] = data["timestamp"].dt.floor("h")
    grouped = data.groupby("bucket").size().reset_index(name="events")
    fig = px.area(grouped, x="bucket", y="events", color_discrete_sequence=["#00ff88"])
    fig.update_layout(**LAYOUT, height=290, xaxis_title=None, yaxis_title="EVENTS")
    return fig


def auth_outcomes(events: list[dict[str, Any]]) -> go.Figure:
    data = pd.DataFrame(events)
    if data.empty: return empty_chart("NO AUTHENTICATION DATA")
    auth = data[data.get("event_type", pd.Series(dtype=str)).astype(str).str.contains("login|auth", case=False, na=False)]
    if auth.empty: return empty_chart("NO AUTHENTICATION DATA")
    counts = auth.get("status", pd.Series(dtype=str)).fillna("unknown").value_counts().reset_index()
    counts.columns = ["status", "count"]
    fig = px.bar(counts, x="status", y="count", color="status", color_discrete_sequence=["#00ff88", "#ff3366", "#ffcc00"])
    fig.update_layout(**LAYOUT, height=270, showlegend=False, xaxis_title=None, yaxis_title="EVENTS")
    return fig


def attack_timeline(events: list[dict[str, Any]]) -> go.Figure:
    data = pd.DataFrame(events)
    if data.empty or "timestamp" not in data: return empty_chart("NO CORRELATED EVENT TIMELINE")
    data["timestamp"] = pd.to_datetime(data["timestamp"], errors="coerce")
    data = data.dropna(subset=["timestamp"]).sort_values("timestamp")
    if data.empty: return empty_chart("TIMESTAMP DATA UNAVAILABLE")
    data["label"] = data.get("event_type", "unknown").fillna("unknown")
    data["color"] = data.get("severity", "unknown").fillna("unknown").str.lower()
    fig = px.scatter(data, x="timestamp", y="label", color="color", color_discrete_map=COLORS, hover_data=[c for c in ["username", "source_ip", "status", "anomaly_score"] if c in data])
    fig.update_traces(marker=dict(size=12, symbol="diamond"))
    fig.update_layout(**LAYOUT, height=max(280, min(620, len(data) * 42)), xaxis_title=None, yaxis_title=None, legend_title="SEVERITY")
    return fig


def render_attack_graph(graph, key):
    import plotly.graph_objects as go
    import streamlit as st

    nodes = {node["id"]: node for node in graph["nodes"]}
    if not nodes:
        st.info("No evidence relationships are available.")
        return
    selected_types = st.multiselect("Node types", sorted({node["type"] for node in nodes.values()}),
                                    key=f"{key}-types")
    observed_only = st.checkbox("Observed relationships only", key=f"{key}-observed")
    visible = {identifier: node for identifier, node in nodes.items()
               if (not selected_types or node["type"] in selected_types)
               and (not observed_only or node.get("observed", True))}
    levels = {}
    positions = {}
    for identifier, node in visible.items():
        kind = node["type"]
        level, count = levels.setdefault(kind, [len(levels), 0])
        positions[identifier] = (level, -count)
        levels[kind][1] += 1

    figure = go.Figure()
    for observed in (True, False):
        xs, ys = [], []
        for edge in graph["edges"]:
            if edge["observed"] == observed and edge["source"] in positions and edge["target"] in positions:
                start, end = positions[edge["source"]], positions[edge["target"]]
                xs.extend([start[0], end[0], None])
                ys.extend([start[1], end[1], None])
        if xs:
            figure.add_scatter(x=xs, y=ys, mode="lines", name="Observed" if observed else "Inferred",
                               hoverinfo="skip", line={"dash": "solid" if observed else "dash", "color": "#7894a8"})
    for kind in levels:
        ids = [identifier for identifier, node in visible.items() if node["type"] == kind]
        figure.add_scatter(x=[positions[item][0] for item in ids], y=[positions[item][1] for item in ids],
                           mode="markers", name=kind, customdata=ids, marker={"size": 12},
                           text=[visible[item]["label"] for item in ids], hovertemplate="%{text}<extra></extra>")
    figure.update_layout(template="plotly_dark", dragmode="pan", xaxis_visible=False, yaxis_visible=False,
                         height=420, margin={"l": 12, "r": 12, "t": 12, "b": 12})
    st.plotly_chart(figure, key=key, use_container_width=True, config={"scrollZoom": True})
    selected = st.selectbox("Inspect node", list(visible), index=None,
                            format_func=lambda identifier: f'{visible[identifier]["type"]} ? {visible[identifier]["label"]}',
                            key=f"{key}-node")
    if selected:
        st.json(visible[selected])
        st.dataframe([edge for edge in graph["edges"] if selected in (edge["source"], edge["target"])],
                     hide_index=True)
