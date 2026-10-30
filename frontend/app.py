import streamlit as st
import httpx
import uuid
import os
from typing import Dict, Any, List
import plotly.express as px
import plotly.graph_objects as go
import pandas as pd

# Configuration
API_BASE_URL = os.environ.get("BACKEND_API_URL", "http://127.0.0.1:8000/api/v1")

st.set_page_config(
    page_title="AI Honeypot — Deception & Threat Intelligence Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom Styling
st.markdown("""
<style>
    .terminal-container {
        background-color: #0c1017;
        color: #c9d1d9;
        font-family: 'Consolas', 'Courier New', monospace;
        padding: 16px;
        border-radius: 8px;
        border: 1px solid #30363d;
        height: 520px;
        overflow-y: auto;
        white-space: pre-wrap;
        line-height: 1.45;
        box-shadow: inset 0 0 12px rgba(0, 0, 0, 0.8);
    }
    .terminal-prompt {
        color: #58a6ff;
        font-weight: bold;
    }
    .terminal-command {
        color: #f0f6fc;
    }
    .terminal-output {
        color: #8b949e;
        margin-bottom: 10px;
    }
    .badge-deterministic {
        background-color: #1f6feb;
        color: white;
        padding: 2px 7px;
        border-radius: 4px;
        font-size: 11px;
    }
    .badge-llm {
        background-color: #8957e5;
        color: white;
        padding: 2px 7px;
        border-radius: 4px;
        font-size: 11px;
    }
    .badge-cat {
        background-color: #238636;
        color: white;
        padding: 2px 7px;
        border-radius: 4px;
        font-size: 11px;
        font-weight: bold;
    }
    .badge-injection {
        background-color: #da3633;
        color: white;
        padding: 2px 7px;
        border-radius: 4px;
        font-size: 11px;
        font-weight: bold;
    }
    .badge-rag {
        background-color: #d29922;
        color: black;
        padding: 2px 7px;
        border-radius: 4px;
        font-size: 11px;
        font-weight: bold;
    }
    .threat-pill-CRITICAL {
        background-color: #b62324;
        color: white;
        padding: 4px 12px;
        border-radius: 12px;
        font-weight: bold;
        display: inline-block;
    }
    .threat-pill-HIGH {
        background-color: #d29922;
        color: black;
        padding: 4px 12px;
        border-radius: 12px;
        font-weight: bold;
        display: inline-block;
    }
    .threat-pill-MEDIUM {
        background-color: #1f6feb;
        color: white;
        padding: 4px 12px;
        border-radius: 12px;
        font-weight: bold;
        display: inline-block;
    }
    .threat-pill-LOW {
        background-color: #238636;
        color: white;
        padding: 4px 12px;
        border-radius: 12px;
        font-weight: bold;
        display: inline-block;
    }
</style>
""", unsafe_allow_html=True)


# API Helper functions
def api_get(endpoint: str, timeout: float = 3.0) -> Any:
    try:
        resp = httpx.get(f"{API_BASE_URL}{endpoint}", timeout=timeout)
        if resp.status_code == 200:
            return resp.json()
    except Exception:
        pass
    return None


def api_post(endpoint: str, data: dict, timeout: float = 15.0) -> Any:
    try:
        resp = httpx.post(f"{API_BASE_URL}{endpoint}", json=data, timeout=timeout)
        if resp.status_code == 200:
            return resp.json()
    except Exception:
        pass
    return None


# Session State Initialization
if "session_id" not in st.session_state:
    st.session_state.session_id = str(uuid.uuid4())[:8]

if "terminal_scrollback" not in st.session_state:
    st.session_state.terminal_scrollback = [
        {"type": "banner", "text": "Welcome to Ubuntu 22.04.4 LTS (GNU/Linux 5.15.0-105-generic x86_64)\n * Documentation:  https://help.ubuntu.com\n * Management:     https://landscape.canonical.com\n * Support:        https://ubuntu.com/pro\n\nLast login: Fri Oct 30 09:22:15 2026 from 192.168.1.105\n"}
    ]

if "current_prompt" not in st.session_state:
    st.session_state.current_prompt = "admin@ubuntu:~$ "

# Sidebar
with st.sidebar:
    st.title("🛡️ AI Honeypot")
    st.caption("Self-Evolving Cyber Deception Platform")

    health = api_get("/health")
    if health:
        st.success("● API Backend: Online")
        if health.get("llm_connected"):
            st.success(f"● LM Studio: Connected ({health.get('llm_model')})")
        else:
            st.warning("○ LM Studio: Offline (Deterministic Fallback)")
        st.info(f"💾 ChromaDB Knowledge: {health.get('long_term_memory_records', 0)} records")
    else:
        st.error("● Backend: Unreachable (Start FastAPI on port 8000)")

    st.divider()
    st.markdown(f"**Current Session:** `{st.session_state.session_id}`")
    st.markdown("**Simulated Persona:** `admin@ubuntu`")
    st.markdown("**Architecture:** `VFS + RAG + Rule-Classifier + CTI`")

    if st.button("🔄 New / Reset Session", use_container_width=True):
        api_post(f"/sessions/{st.session_state.session_id}/reset", {})
        st.session_state.session_id = str(uuid.uuid4())[:8]
        st.session_state.terminal_scrollback = [
            {"type": "banner", "text": "Session reset. Started fresh Ubuntu 22.04 environment.\n"}
        ]
        st.session_state.current_prompt = "admin@ubuntu:~$ "
        st.rerun()

    if st.button("🧹 Clear Terminal Screen", use_container_width=True):
        st.session_state.terminal_scrollback = []
        st.rerun()


# Main Application Navigation Tabs
tab_terminal, tab_analytics, tab_sessions, tab_cti = st.tabs([
    "💻 Simulated Terminal",
    "📊 Attack Analytics & MITRE ATT&CK",
    "🕵️ Session Explorer & Timelines",
    "📑 CTI Reports & Long-Term Memory"
])


# ==============================================================================
# TAB 1: SIMULATED TERMINAL
# ==============================================================================
with tab_terminal:
    st.subheader("🖥️ Interactive Attacker Shell")

    # Render Terminal Scrollback
    scrollback_html = "<div class='terminal-container'>"
    for entry in st.session_state.terminal_scrollback:
        if entry["type"] == "banner":
            scrollback_html += f"<div class='terminal-output'>{entry['text']}</div>"
        elif entry["type"] == "exchange":
            badges = f"<span class='badge-{entry['handled_by']}'>{entry['handled_by']}</span>"
            if entry.get("is_injection"):
                badges += " <span class='badge-injection'>🚨 PROMPT INJECTION</span>"
            if entry.get("category") and entry.get("category") != "unknown":
                badges += f" <span class='badge-cat'>{entry.get('category').upper()}</span>"
            if entry.get("has_rag"):
                badges += " <span class='badge-rag'>🧠 RAG INFORMED</span>"

            scrollback_html += (
                f"<div><span class='terminal-prompt'>{entry['prompt']}</span>"
                f"<span class='terminal-command'>{entry['command']}</span> {badges}</div>"
            )
            if entry.get("output"):
                scrollback_html += f"<div class='terminal-output'>{entry['output']}</div>"
    scrollback_html += "</div>"

    st.markdown(scrollback_html, unsafe_allow_html=True)

    # Command Execution
    def handle_submit():
        cmd = st.session_state.command_input
        if not cmd:
            return

        st.session_state.command_input = ""

        if cmd.strip() == "clear":
            st.session_state.terminal_scrollback = []
            return

        data = api_post(
            "/terminal/execute",
            {"command": cmd, "session_id": st.session_state.session_id}
        )
        if data:
            sec = data.get("security") or {}
            cls = data.get("classification") or {}
            has_rag = bool(sec.get("retrieved_knowledge"))

            st.session_state.terminal_scrollback.append({
                "type": "exchange",
                "prompt": st.session_state.current_prompt,
                "command": cmd,
                "output": data.get("output", ""),
                "handled_by": data.get("handled_by", "deterministic"),
                "is_injection": sec.get("is_injection", False),
                "category": cls.get("primary_category"),
                "has_rag": has_rag
            })
            st.session_state.current_prompt = data.get("prompt", st.session_state.current_prompt)
        else:
            st.session_state.terminal_scrollback.append({
                "type": "exchange",
                "prompt": st.session_state.current_prompt,
                "command": cmd,
                "output": "Connection to honeypot backend failed.",
                "handled_by": "error",
                "is_injection": False
            })

    col_in, col_btn = st.columns([6, 1])
    with col_in:
        st.text_input(
            label="Terminal Command",
            placeholder="Type bash command (e.g. whoami, id, ls -la, cat /etc/shadow, curl http://169.254.169.254/latest/meta-data/)...",
            key="command_input",
            on_change=handle_submit,
            label_visibility="collapsed"
        )
    with col_btn:
        st.button("Execute ↵", on_click=handle_submit, use_container_width=True)


# ==============================================================================
# TAB 2: ATTACK ANALYTICS & MITRE ATT&CK
# ==============================================================================
with tab_analytics:
    st.subheader("📊 Security Analytics & Threat Intelligence Metrics")

    # Fetch data
    sessions_data = api_get("/sessions") or []
    distribution_data = api_get("/classification/distribution") or []
    indicators_data = api_get("/cti/indicators") or []

    # KPI Top Row
    kpi1, kpi2, kpi3, kpi4 = st.columns(4)
    total_sess = len(sessions_data)
    total_cmds = sum(s.get("command_count", 0) for s in sessions_data)
    total_iocs = len(indicators_data)
    total_attacks = sum(d.get("count", 0) for d in distribution_data if d.get("category") != "unknown")

    kpi1.metric("Total Attacker Sessions", total_sess)
    kpi2.metric("Total Commands Logged", total_cmds)
    kpi3.metric("Malicious Probes Identified", total_attacks)
    kpi4.metric("Extracted IOCs / Artifacts", total_iocs)

    st.divider()

    # Visualizations
    col_chart1, col_chart2 = st.columns(2)

    with col_chart1:
        st.markdown("##### Attack Categories Distribution")
        if distribution_data:
            df_dist = pd.DataFrame(distribution_data)
            fig_bar = px.bar(
                df_dist,
                x="category",
                y="count",
                color="category",
                labels={"category": "Attack Category", "count": "Commands Observed"},
                title="Observed Attacker Tactics by Frequency"
            )
            fig_bar.update_layout(template="plotly_dark", showlegend=False)
            st.plotly_chart(fig_bar, use_container_width=True)
        else:
            st.info("No attack activity recorded yet. Run commands in the terminal tab to populate.")

    with col_chart2:
        st.markdown("##### MITRE ATT&CK Tactics Proportion")
        if distribution_data:
            df_pie = pd.DataFrame(distribution_data)
            fig_pie = px.pie(
                df_pie,
                names="category",
                values="count",
                hole=0.4,
                title="Threat Category Breakdown"
            )
            fig_pie.update_layout(template="plotly_dark")
            st.plotly_chart(fig_pie, use_container_width=True)
        else:
            st.info("Awaiting command distribution data.")

    # Extracted IOCs Table
    st.markdown("##### 🔍 Recent Observable Indicators of Compromise (IOCs)")
    if indicators_data:
        df_ioc = pd.DataFrame(indicators_data)
        st.dataframe(
            df_ioc[["type", "value", "context", "confidence", "command"]],
            use_container_width=True,
            hide_index=True
        )
    else:
        st.caption("No external IPs, malicious URLs, or targeted credential paths observed yet.")


# ==============================================================================
# TAB 3: SESSION EXPLORER & TIMELINES
# ==============================================================================
with tab_sessions:
    st.subheader("🕵️ Attacker Session Timeline Explorer")

    sessions = api_get("/sessions") or []

    if not sessions:
        st.info("No recorded sessions found in database.")
    else:
        session_ids = [s["session_id"] for s in sessions]
        selected_sid = st.selectbox("Select Session to Inspect:", session_ids)

        if selected_sid:
            # Session Metadata Card
            s_info = next(s for s in sessions if s["session_id"] == selected_sid)
            m_col1, m_col2, m_col3, m_col4 = st.columns(4)
            m_col1.markdown(f"**Session:** `{s_info['session_id']}`")
            m_col2.markdown(f"**Commands:** `{s_info['command_count']}`")
            m_col3.markdown(f"**Last Active:** `{s_info.get('created_at', '')[:19]}`")
            m_col4.markdown(f"**Simulated User:** `{s_info.get('user', 'admin')}`")

            if s_info.get("summary"):
                st.info(f"**Session Summary:** {s_info['summary']}")

            # Fetch Commands Timeline
            cmds = api_get(f"/sessions/{selected_sid}/commands") or []

            if cmds:
                st.markdown("##### Chronological Command Sequence")
                timeline_data = []
                for c in cmds:
                    timeline_data.append({
                        "Time": c.get("timestamp", "")[:19],
                        "Command": c.get("command"),
                        "Response": c.get("response")[:60] + ("..." if len(c.get("response", "")) > 60 else ""),
                        "Category": c.get("attack_category") or "unknown",
                        "MITRE Tactic": c.get("mitre_tactic_id") or "N/A",
                        "Handled By": c.get("handled_by")
                    })
                st.dataframe(pd.DataFrame(timeline_data), use_container_width=True, hide_index=True)


# ==============================================================================
# TAB 4: CTI REPORTS & LONG-TERM MEMORY
# ==============================================================================
with tab_cti:
    st.subheader("📑 Cyber Threat Intelligence (CTI) Reports & Memory")

    cti_sessions = api_get("/sessions") or []

    if cti_sessions:
        c_sid = st.selectbox("Generate CTI Report for Session:", [s["session_id"] for s in cti_sessions], key="cti_select")

        btn_gen, btn_curate = st.columns([1, 1])
        with btn_gen:
            gen_report = st.button("📄 Generate CTI Report", use_container_width=True)
        with btn_curate:
            curate_now = st.button("🧠 Curate to Long-Term Memory (ChromaDB)", use_container_width=True)

        if curate_now and c_sid:
            cur_res = api_post(f"/cti/session/{c_sid}/curate", {})
            if cur_res:
                st.success(f"Successfully curated intelligence from session {c_sid} into ChromaDB long-term memory!")
                st.rerun()

        if c_sid:
            report_data = api_get(f"/cti/session/{c_sid}")
            if report_data:
                t_level = report_data.get("threat_level", "LOW")
                t_score = report_data.get("threat_score", 0.0)

                st.markdown(f"### Threat Assessment: <span class='threat-pill-{t_level}'>{t_level} (Score: {t_score}/10.0)</span>", unsafe_allow_html=True)
                st.markdown(f"**Attack Progression:** `{report_data.get('attack_progression', 'N/A')}`")

                st.markdown("##### Narrative Summary")
                st.info(report_data.get("narrative_summary", ""))

                # Techniques and Indicators Columns
                r_col1, r_col2 = st.columns(2)
                with r_col1:
                    st.markdown("##### Observed MITRE ATT&CK Techniques")
                    techs = report_data.get("techniques", [])
                    if techs:
                        st.dataframe(pd.DataFrame(techs)[["tactic_id", "tactic_name", "category", "confidence"]], use_container_width=True, hide_index=True)
                    else:
                        st.caption("No specific MITRE ATT&CK techniques identified.")

                with r_col2:
                    st.markdown("##### Extracted Observable Indicators")
                    inds = report_data.get("indicators", [])
                    if inds:
                        st.dataframe(pd.DataFrame(inds)[["type", "value", "context", "confidence"]], use_container_width=True, hide_index=True)
                    else:
                        st.caption("No IOCs extracted for this session.")

    st.divider()
    st.markdown("### 🧠 ChromaDB Long-Term Curated Knowledge Base")
    curated_knowledge = api_get("/memory/knowledge?limit=20") or []
    if curated_knowledge:
        st.dataframe(
            pd.DataFrame(curated_knowledge)[["id", "document", "metadata"]],
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("ChromaDB long-term memory is currently empty.")
