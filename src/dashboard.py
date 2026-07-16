"""
dashboard.py
Mini-SOAR Dashboard V2
"""

import sqlite3
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "logs" / "audit.db"

st.set_page_config(
    page_title="Mini-SOAR Dashboard",
    page_icon="🛡️",
    layout="wide"
)


@st.cache_data(ttl=10)
def load_audit_data():
    if not DB_PATH.exists():
        return pd.DataFrame()

    conn = sqlite3.connect(DB_PATH)

    df = pd.read_sql_query(
        "SELECT * FROM audit_log ORDER BY id DESC",
        conn
    )

    conn.close()

    if not df.empty:
        df["timestamp"] = pd.to_datetime(df["timestamp"])

    return df


def color_action(action):
    if action == "block_ip":
        return "🔴 Blocage"

    if action == "notify":
        return "🟡 Notification"

    return "🟢 Journalisation"


def main():

    st.title("🛡️ Mini-SOAR Dashboard")

    st.caption(
        "Visualisation des décisions automatiques enregistrées dans l'audit log"
    )

    df = load_audit_data()

    if df.empty:
        st.warning(
            "Aucune donnée disponible. Lance d'abord le pipeline."
        )
        return

    ####################################################
    # Sidebar
    ####################################################

    st.sidebar.header("Filtres")

    actions = st.sidebar.multiselect(
        "Action",
        options=sorted(df["action"].unique()),
        default=list(df["action"].unique())
    )

    alert_types = st.sidebar.multiselect(
        "Type d'alerte",
        options=sorted(df["alert_type"].unique()),
        default=list(df["alert_type"].unique())
    )

    min_score, max_score = st.sidebar.slider(
        "Score de risque",
        0.0,
        100.0,
        (0.0, 100.0)
    )

    ip_search = st.sidebar.text_input(
        "Recherche IP"
    )

    ####################################################
    # Filtres
    ####################################################

    filtered = df.copy()

    filtered = filtered[
        filtered["action"].isin(actions)
    ]

    filtered = filtered[
        filtered["alert_type"].isin(alert_types)
    ]

    filtered = filtered[
        filtered["risk_score"].between(
            min_score,
            max_score
        )
    ]

    if ip_search:

        filtered = filtered[
            filtered["src_ip"].str.contains(
                ip_search,
                case=False,
                na=False
            )
        ]

    ####################################################
    # KPIs
    ####################################################

    c1, c2, c3, c4 = st.columns(4)

    c1.metric(
        "Alertes",
        len(filtered)
    )

    c2.metric(
        "Blocages",
        int(
            (filtered["action"] == "block_ip").sum()
        )
    )

    c3.metric(
        "Notifications",
        int(
            (filtered["action"] == "notify").sum()
        )
    )

    c4.metric(
        "Score moyen",
        round(filtered["risk_score"].mean(), 1)
        if len(filtered)
        else 0
    )

    st.divider()

    ####################################################
    # Timeline
    ####################################################

    st.subheader("📈 Évolution des alertes")

    timeline = (
        filtered
        .set_index("timestamp")
        .resample("h")
        .size()
        .reset_index(name="Nombre")
    )

    fig = px.line(
        timeline,
        x="timestamp",
        y="Nombre",
        markers=True
    )

    st.plotly_chart(
        fig,
        use_container_width=True
    )

    ####################################################
    # Graphiques
    ####################################################

    col1, col2 = st.columns(2)

    with col1:

        st.subheader("Répartition des actions")

        action_counts = (
            filtered["action"]
            .value_counts()
            .reset_index()
        )

        action_counts.columns = [
            "Action",
            "Nombre"
        ]

        fig = px.pie(
            action_counts,
            names="Action",
            values="Nombre",
            hole=0.45
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )

    with col2:

        st.subheader("Top 10 des IP")

        top = (
            filtered["src_ip"]
            .value_counts()
            .head(10)
            .reset_index()
        )

        top.columns = [
            "IP",
            "Nombre"
        ]

        fig = px.bar(
            top,
            x="IP",
            y="Nombre"
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )

    ####################################################
    # Histogramme
    ####################################################

    st.subheader("Distribution des scores")

    fig = px.histogram(
        filtered,
        x="risk_score",
        nbins=20
    )

    st.plotly_chart(
        fig,
        use_container_width=True
    )

    ####################################################
    # Export CSV
    ####################################################

    st.download_button(
        "📥 Télécharger les résultats (CSV)",
        filtered.to_csv(index=False),
        file_name="audit_export.csv",
        mime="text/csv"
    )

    st.divider()

    ####################################################
    # Historique
    ####################################################

    st.subheader("Historique des alertes")

    table = filtered.copy()

    table["action"] = table["action"].apply(color_action)

    st.dataframe(
        table[
            [
                "timestamp",
                "alert_id",
                "src_ip",
                "alert_type",
                "risk_score",
                "action",
                "action_success",
                "dry_run",
                "notification_sent",
            ]
        ],
        use_container_width=True,
        hide_index=True
    )


if __name__ == "__main__":
    main()