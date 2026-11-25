import streamlit as st
import httpx
import uuid
from urllib.parse import urlencode
import os
from typing import Dict, Any, List
import plotly.express as px
import plotly.graph_objects as go
import pandas as pd

# Configuration
API_BASE_URL = os.environ.get("BACKEND_API_URL")
if not API_BASE_URL:
    backend_url = os.environ.get("BACKEND_URL")
    if backend_url:
        API_BASE_URL = f"{backend_url.rstrip('/')}/api/v1"
    else:
        API_BASE_URL = "http://127.0.0.1:8000/api/v1"

ADMIN_API_KEY = os.environ.get("ADMIN_API_KEY", "")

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
    .badge-method-rule {
        background-color: #0969da;
        color: white;
        padding: 2px 7px;
        border-radius: 4px;
        font-size: 11px;
        font-weight: bold;
    }
    .badge-method-ml {
        background-color: #8250df;
        color: white;
        padding: 2px 7px;
        border-radius: 4px;
        font-size: 11px;
        font-weight: bold;
    }
    .badge-method-ensemble {
        background-color: #1a7f37;
        color: white;
        padding: 2px 7px;
        border-radius: 4px;
        font-size: 11px;
        font-weight: bold;
    }
    .badge-conf {
        background-color: #21262d;
        color: #58a6ff;
        border: 1px solid #30363d;
        padding: 2px 7px;
        border-radius: 4px;
        font-size: 11px;
        font-family: monospace;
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
    .stage-card {
        padding: 10px 14px;
        border-radius: 8px;
        margin: 4px;
        display: inline-block;
        font-size: 12px;
        min-width: 130px;
        text-align: center;
        border: 1px solid #30363d;
    }
    .stage-card-observed {
        background-color: #122c16;
        border-color: #238636;
        color: #7ee787;
    }
    .stage-card-inferred {
        background-color: #3b2e04;
        border: 1px dashed #d29922;
        color: #f2cc60;
    }
    .stage-card-unobserved {
        background-color: #161b22;
        border-color: #30363d;
        color: #6e7681;
    }
    .combo-card {
        background-color: #161b22;
        border-left: 4px solid #f85149;
        padding: 10px 14px;
        border-radius: 4px;
        margin-bottom: 8px;
    }
    .combo-badge-CRITICAL {
        background-color: #b62324;
        color: white;
        padding: 2px 8px;
        border-radius: 4px;
        font-size: 11px;
        font-weight: bold;
    }
    .combo-badge-HIGH {
        background-color: #d29922;
        color: black;
        padding: 2px 8px;
        border-radius: 4px;
        font-size: 11px;
        font-weight: bold;
    }
    .combo-badge-MEDIUM {
        background-color: #1f6feb;
        color: white;
        padding: 2px 8px;
        border-radius: 4px;
        font-size: 11px;
        font-weight: bold;
    }
</style>
""", unsafe_allow_html=True)


def _get_headers() -> dict:
    headers = {}
    key = st.session_state.get("admin_api_key", ADMIN_API_KEY)
    if key:
        headers["X-API-Key"] = key
    return headers


# API Helper functions
def api_get(endpoint: str, timeout: float = 3.0) -> Any:
    try:
        resp = httpx.get(f"{API_BASE_URL}{endpoint}", headers=_get_headers(), timeout=timeout)
        if resp.status_code == 200:
            return resp.json()
    except Exception:
        pass
    return None


def api_post(endpoint: str, data: dict, timeout: float = 15.0) -> Any:
    try:
        resp = httpx.post(f"{API_BASE_URL}{endpoint}", json=data, headers=_get_headers(), timeout=timeout)
        if resp.status_code == 200:
            return resp.json()
    except Exception:
        pass
    return None


def api_post_detailed(endpoint: str, data: dict, timeout: float = 15.0) -> tuple[bool, Any]:
    """POST helper that preserves backend error details for settings actions."""
    try:
        resp = httpx.post(f"{API_BASE_URL}{endpoint}", json=data, headers=_get_headers(), timeout=timeout)
        try:
            payload = resp.json()
        except ValueError:
            payload = {"detail": resp.text}
        return resp.status_code == 200, payload
    except Exception as exc:
        return False, {"detail": str(exc)}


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
    model_data = api_get("/llm/models")
    available_models = (model_data or {}).get("models", [])
    if available_models:
        model_ids = [model["id"] for model in available_models]
        active_model = (model_data or {}).get("active_model")
        selected_index = model_ids.index(active_model) if active_model in model_ids else 0
        selected_model = st.selectbox(
            "Shell response model",
            model_ids,
            index=selected_index,
            format_func=lambda model_id: next(
                (item["label"] for item in available_models if item["id"] == model_id), model_id
            ),
            help="Switch the local model used for commands handled by the language model.",
            key="shell_response_model",
        )
        if st.button("Load and use model", use_container_width=True, disabled=selected_model == active_model):
            with st.spinner("Loading model in LM Studio…"):
                switched, result = api_post_detailed(
                    "/llm/model", {"model": selected_model}, timeout=180.0
                )
            if switched:
                st.success(f"Using {result.get('label', selected_model)}")
                st.rerun()
            else:
                st.error((result or {}).get("detail", "Could not switch the LM Studio model."))
        st.caption("Changing models can take a few moments. The selection lasts until the backend restarts.")
    else:
        st.caption("Model switcher unavailable. Check that LM Studio's local server is running.")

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
            if entry.get("confidence") is not None and entry.get("category") != "unknown":
                conf_pct = int(entry['confidence'] * 100)
                badges += f" <span class='badge-conf'>{conf_pct}%</span>"
            if entry.get("method"):
                method_val = entry["method"].lower()
                m_class = "badge-method-ensemble" if "ensemble" in method_val else ("badge-method-ml" if "ml" in method_val else "badge-method-rule")
                badges += f" <span class='{m_class}'>{entry['method'].upper()}</span>"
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
                "confidence": cls.get("confidence"),
                "method": cls.get("classification_method"),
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
    methods_data = api_get("/classification/methods") or []
    technique_catalog = api_get("/cti/techniques") or []

    st.markdown("##### Filter observed indicators")
    filter_cols = st.columns(6)
    with filter_cols[0]:
        f_ioc_type = st.selectbox("IOC type", ["All", "ip", "domain", "url", "hash", "filename", "file_path", "tool"], key="cti_filter_type")
    with filter_cols[1]:
        categories = sorted({row.get("category") for row in distribution_data if row.get("category")})
        f_category = st.selectbox("Attack category", ["All"] + categories, key="cti_filter_category")
    with filter_cols[2]:
        technique_options = ["All"] + [t["technique_id"] for t in technique_catalog]
        f_technique = st.selectbox("MITRE technique", technique_options, key="cti_filter_technique")
    with filter_cols[3]:
        session_options = ["All"] + [s["session_id"] for s in sessions_data]
        f_session = st.selectbox("Session", session_options, key="cti_filter_session")
    with filter_cols[4]:
        f_validation = st.selectbox("Validation", ["All", "valid_public", "valid_private", "valid_reserved", "valid_loopback", "valid_link_local", "valid_syntax", "unvalidated", "invalid"], key="cti_filter_validation")
    with filter_cols[5]:
        f_dates = st.date_input("Time range", value=(), key="cti_filter_dates")

    filter_params = {}
    if f_ioc_type != "All": filter_params["ioc_type"] = f_ioc_type
    if f_category != "All": filter_params["attack_category"] = f_category
    if f_technique != "All": filter_params["technique_id"] = f_technique
    if f_session != "All": filter_params["session_id"] = f_session
    if f_validation != "All": filter_params["validation_status"] = f_validation
    if isinstance(f_dates, (tuple, list)) and f_dates:
        if len(f_dates) > 0: filter_params["start_time"] = f"{f_dates[0].isoformat()}T00:00:00+00:00"
        if len(f_dates) > 1: filter_params["end_time"] = f"{f_dates[1].isoformat()}T23:59:59+00:00"
    indicator_query = urlencode(filter_params)
    indicators_data = api_get("/cti/indicators" + (f"?{indicator_query}" if indicator_query else "")) or []

    # KPI Top Row
    kpi1, kpi2, kpi3, kpi4 = st.columns(4)
    total_sess = len(sessions_data)
    total_cmds = sum(s.get("command_count", 0) for s in sessions_data)
    total_iocs = len(indicators_data)
    total_attacks = sum(d.get("count", 0) for d in distribution_data if d.get("category") != "unknown")

    kpi1.metric("Total Attacker Sessions", total_sess)
    kpi2.metric("Total Commands Logged", total_cmds)
    kpi3.metric("Classified Attack Commands", total_attacks)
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
        st.markdown("##### Classification Method & MITRE Tactics Breakdown")
        if methods_data:
            df_methods = pd.DataFrame(methods_data)
            fig_pie_methods = px.pie(
                df_methods,
                names="method",
                values="count",
                hole=0.4,
                title="Classification Method Distribution (Rule vs ML vs Ensemble)"
            )
            fig_pie_methods.update_layout(template="plotly_dark")
            st.plotly_chart(fig_pie_methods, use_container_width=True)
        elif distribution_data:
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
            df_ioc[[c for c in ("type", "value", "context", "validation_status", "scope", "confidence", "session_id", "timestamp", "command") if c in df_ioc.columns]],
            use_container_width=True,
            hide_index=True
        )
    else:
        st.caption("No indicators were extracted from the selected activity.")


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

            # Fetch Attack Progression Analysis
            progression = api_get(f"/sessions/{selected_sid}/progression")

            if progression:
                assessment = progression.get("assessment", {})
                is_meaningful = assessment.get("is_meaningful_attack_sequence", False)
                prog_level = progression.get("progression_level", "No Activity")
                sophistication = assessment.get("sophistication_level", "N/A")
                posture = assessment.get("current_posture", "N/A")
                duration = progression.get("duration_seconds", 0.0)

                st.divider()

                # Assessment Banner
                st.markdown("#### 🎯 Behavioural Assessment & Intent")
                a_col1, a_col2, a_col3, a_col4 = st.columns(4)
                a_col1.metric("Progression Level", prog_level)
                a_col2.metric("Sophistication", sophistication)
                a_col3.metric("Current Posture", posture)
                a_col4.metric("Session Duration", f"{duration:.1f}s")

                seq_badge = (
                    "🔥 **Sequence Status:** <span class='badge-injection'>MEANINGFUL ATTACK SEQUENCE</span>"
                    if is_meaningful
                    else "⚠️ **Sequence Status:** <span class='badge-rag'>ISOLATED PROBE / BENIGN INTERACTION</span>"
                )
                st.markdown(seq_badge, unsafe_allow_html=True)

                if assessment.get("summary"):
                    st.info(f"**Behavioural Summary:** {assessment['summary']}")

                # 1. Attack-Stage Progression Pipeline
                st.markdown("#### 🔄 Attack-Stage Progression")
                ALL_STAGES = [
                    ("reconnaissance", "Reconnaissance", "TA0043"),
                    ("enumeration", "Enumeration", "TA0007"),
                    ("initial_access", "Initial Access", "TA0001"),
                    ("credential_access", "Credential Access", "TA0006"),
                    ("privilege_escalation", "Privilege Escalation", "TA0004"),
                    ("execution", "Execution", "TA0002"),
                    ("persistence", "Persistence", "TA0003"),
                    ("defense_evasion", "Defense Evasion", "TA0005"),
                    ("exfiltration", "Exfiltration", "TA0010"),
                ]

                observed_stages_map = {s["stage"]: s for s in progression.get("stages", [])}

                # Render Pipeline Cards
                cards_html = "<div style='display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 16px;'>"
                for s_key, s_lbl, tactic_id in ALL_STAGES:
                    if s_key in observed_stages_map:
                        stg = observed_stages_map[s_key]
                        if stg.get("is_inferred"):
                            cls = "stage-card stage-card-inferred"
                            badge = "<br><span style='font-size:10px;'>🟡 INFERRED</span>"
                        else:
                            cls = "stage-card stage-card-observed"
                            revisit_str = f" (x{stg.get('revisit_count')+1})" if stg.get("revisit_count", 0) > 0 else ""
                            badge = f"<br><span style='font-size:10px;'>🟢 OBSERVED ({stg.get('command_count', 0)}{revisit_str})</span>"
                    else:
                        cls = "stage-card stage-card-unobserved"
                        badge = "<br><span style='font-size:10px;'>⚪ UNOBSERVED</span>"

                    cards_html += f"<div class='{cls}'><strong>{s_lbl}</strong><br><small>{tactic_id}</small>{badge}</div>"
                cards_html += "</div>"
                st.markdown(cards_html, unsafe_allow_html=True)

                # Skipped stages & revisits warnings
                skipped = progression.get("skipped_stages", [])
                revisited = progression.get("revisited_stages", [])
                if skipped or revisited:
                    warn_cols = st.columns(2)
                    if skipped:
                        warn_cols[0].warning(f"⚡ **Bypassed / Skipped Stages:** {', '.join(s.replace('_', ' ').title() for s in skipped)}")
                    if revisited:
                        warn_cols[1].info(f"🔁 **Revisited Stages:** {', '.join(s.replace('_', ' ').title() for s in revisited)}")

                # 2. Suspicious Multi-Command Combinations
                combos = progression.get("suspicious_combinations", [])
                if combos:
                    st.markdown("#### 🚨 Suspicious Multi-Command Combinations")
                    for combo in combos:
                        sev = combo.get("severity", "MEDIUM")
                        badge_cls = f"combo-badge-{sev}"
                        cmd_tags = " ".join(f"<code>{cmd}</code>" for cmd in combo.get("matched_commands", []))
                        st.markdown(
                            f"""<div class='combo-card'>
                                <span class='{badge_cls}'>{sev}</span> <strong>{combo.get('pattern_name')}</strong> (Confidence: {int(combo.get('confidence', 0)*100)}%)<br>
                                <div style='margin-top:6px; color:#c9d1d9; font-size:13px;'>{combo.get('description')}</div>
                                <div style='margin-top:6px; font-size:12px;'>Matched commands: {cmd_tags}</div>
                            </div>""",
                            unsafe_allow_html=True
                        )

                # 3. Behavioural Shifts
                shifts = progression.get("behavioural_shifts", [])
                if shifts:
                    with st.expander("📈 Observed Behavioural Shifts & Stage Transitions", expanded=False):
                        shift_rows = []
                        for sh in shifts:
                            shift_rows.append({
                                "From Stage": sh.get("from_stage", "").replace("_", " ").title(),
                                "To Stage": sh.get("to_stage", "").replace("_", " ").title(),
                                "Velocity": sh.get("velocity", ""),
                                "Time Delta": f"{sh.get('time_delta_seconds', 0.0):.1f}s",
                                "Timestamp": sh.get("timestamp", "")[:19],
                                "Description": sh.get("description", "")
                            })
                        st.dataframe(pd.DataFrame(shift_rows), use_container_width=True, hide_index=True)

                # 4. Command-Level Classification & MITRE Technique References
                with st.expander("📚 MITRE ATT&CK Technique Drilldown & Supporting Commands", expanded=False):
                    tech_rows = []
                    for s in progression.get("stages", []):
                        tech_rows.append({
                            "Stage": s.get("label"),
                            "MITRE Tactic": s.get("mitre_tactic_id"),
                            "Techniques": ", ".join(s.get("techniques", [])) or "N/A",
                            "Directly Observed?": "No (Inferred)" if s.get("is_inferred") else "Yes (Direct)",
                            "Confidence": f"{int(s.get('confidence', 0)*100)}%",
                            "Supporting Commands": "; ".join(s.get("evidence_commands", [])) or (s.get("inferred_reason") or "None")
                        })
                    st.dataframe(pd.DataFrame(tech_rows), use_container_width=True, hide_index=True)

            elif s_info.get("summary"):
                st.info(f"**Session Summary:** {s_info['summary']}")

            # 5. Chronological Command Sequence
            cmds = api_get(f"/sessions/{selected_sid}/commands") or []

            if cmds:
                st.markdown("#### ⏱️ Chronological Command Timeline")
                timeline_data = []
                for c in cmds:
                    conf = c.get("classification_confidence")
                    conf_str = f"{int(conf * 100)}%" if conf is not None else "N/A"
                    timeline_data.append({
                        "Time": c.get("timestamp", "")[:19],
                        "Command": c.get("command"),
                        "Response": c.get("response")[:60] + ("..." if len(c.get("response", "")) > 60 else ""),
                        "Category": c.get("attack_category") or "unknown",
                        "Confidence": conf_str,
                        "Method": (c.get("classification_method") or "rule-based").upper(),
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
            curate_now = st.button("🧠 Complete Session & Curate Knowledge", use_container_width=True)

        if curate_now and c_sid:
            cur_res = api_post(f"/sessions/{c_sid}/complete", {})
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

                prog = report_data.get("progression")
                if prog:
                    p_assess = prog.get("assessment", {})
                    p_posture = p_assess.get("current_posture", "N/A")
                    p_sop = p_assess.get("sophistication_level", "N/A")
                    p_meaningful = p_assess.get("is_meaningful_attack_sequence", False)
                    p_tag = "🔥 Meaningful Attack Campaign" if p_meaningful else "⚠️ Isolated Suspicious Probe / Benign"
                    st.caption(f"**Attacker Posture:** {p_posture} | **Sophistication:** {p_sop} | **Campaign Status:** {p_tag}")

                st.markdown("##### Narrative Summary")
                st.info(report_data.get("narrative_summary", ""))

                # Techniques and Indicators Columns
                r_col1, r_col2 = st.columns(2)
                with r_col1:
                    st.markdown("##### Observed MITRE ATT&CK Techniques")
                    techs = report_data.get("techniques", [])
                    if techs:
                        st.dataframe(pd.DataFrame(techs)[[c for c in ("technique_id", "technique_name", "tactic_id", "tactic_name", "category", "mapping_source", "confidence", "supporting_evidence") if c in pd.DataFrame(techs).columns]], use_container_width=True, hide_index=True)
                    else:
                        st.caption("No specific MITRE ATT&CK techniques identified.")

                with r_col2:
                    st.markdown("##### Extracted Observable Indicators")
                    inds = report_data.get("indicators", [])
                    if inds:
                        st.dataframe(pd.DataFrame(inds)[[c for c in ("type", "value", "context", "validation_status", "scope", "confidence", "is_inferred") if c in pd.DataFrame(inds).columns]], use_container_width=True, hide_index=True)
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

    st.markdown("### Adaptive Deception Observations")
    deception_data = api_get("/deception/analytics") or []
    if deception_data:
        decoy_df = pd.DataFrame(deception_data)
        st.metric("Observed decoy interaction rate", f"{decoy_df['interacted'].mean() * 100:.1f}%")
        st.caption("An interaction is an observed follow-up command; it does not prove the attacker was deceived.")
        st.dataframe(decoy_df, use_container_width=True, hide_index=True)
    else:
        st.info("No adaptive deception strategies have been recorded.")
