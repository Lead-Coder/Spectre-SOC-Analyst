from typing import Any
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go

COLORS = {"critical": "#ff3366", "high": "#ff3366", "medium": "#ffcc00", "low": "#00d4ff", "unknown": "#6b7280"}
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
    fig.update_layout(**LAYOUT, height=280, showlegend=False, xaxis_title=None, yaxis_title="EVENTS")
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
