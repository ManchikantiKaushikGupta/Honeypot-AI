import streamlit as st
import httpx
import uuid
import os

# Configuration
API_BASE_URL = os.environ.get("BACKEND_API_URL", "http://127.0.0.1:8000/api/v1")

st.set_page_config(
    page_title="AI Honeypot - Linux Terminal",
    page_icon="💻",
    layout="wide"
)

# Dark Terminal CSS Styling
st.markdown("""
<style>
    .reportview-container {
        background: #0d1117;
    }
    .terminal-container {
        background-color: #0c1017;
        color: #c9d1d9;
        font-family: 'Consolas', 'Courier New', monospace;
        padding: 15px;
        border-radius: 8px;
        border: 1px solid #30363d;
        height: 520px;
        overflow-y: auto;
        white-space: pre-wrap;
        line-height: 1.4;
        box-shadow: inset 0 0 10px rgba(0, 0, 0, 0.7);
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
        margin-bottom: 8px;
    }
    .badge-deterministic {
        background-color: #1f6feb;
        color: white;
        padding: 2px 6px;
        border-radius: 4px;
        font-size: 11px;
    }
    .badge-llm {
        background-color: #8957e5;
        color: white;
        padding: 2px 6px;
        border-radius: 4px;
        font-size: 11px;
    }
    .badge-injection {
        background-color: #da3633;
        color: white;
        padding: 2px 6px;
        border-radius: 4px;
        font-size: 11px;
        font-weight: bold;
    }
    .badge-error {
        background-color: #d29922;
        color: black;
        padding: 2px 6px;
        border-radius: 4px;
        font-size: 11px;
    }
</style>
""", unsafe_allow_html=True)


def check_backend_health():
    try:
        resp = httpx.get(f"{API_BASE_URL}/health", timeout=2.0)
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
    st.title("🛡️ Honeypot Controls")
    st.caption("Phase 2: Security & Detection Layer")

    health = check_backend_health()
    if health:
        st.success("● Backend: Online")
        if health.get("llm_connected"):
            st.success(f"● LM Studio: Connected ({health.get('llm_model')})")
        else:
            st.warning("○ LM Studio: Offline (Deterministic Fallback)")
    else:
        st.error("● Backend: Unreachable (Start FastAPI on port 8000)")

    st.divider()
    st.markdown(f"**Session ID:** `{st.session_state.session_id}`")
    st.markdown(f"**Simulated User:** `admin`")
    st.markdown(f"**Host:** `ubuntu (Ubuntu 22.04 LTS)`")
    st.markdown("**Security Filter:** `Active (Injection Trap + Response Sanitizer)`")

    if st.button("🔄 Reset Terminal Session", use_container_width=True):
        try:
            httpx.post(f"{API_BASE_URL}/sessions/{st.session_state.session_id}/reset", timeout=3.0)
        except Exception:
            pass
        st.session_state.session_id = str(uuid.uuid4())[:8]
        st.session_state.terminal_scrollback = [
            {"type": "banner", "text": "Session reset. Starting fresh Ubuntu 22.04 environment.\n"}
        ]
        st.session_state.current_prompt = "admin@ubuntu:~$ "
        st.rerun()

    if st.button("🧹 Clear Terminal View", use_container_width=True):
        st.session_state.terminal_scrollback = []
        st.rerun()

st.header("🖥️ Simulated Linux Shell")

# Render Terminal Scrollback
scrollback_html = "<div class='terminal-container'>"
for entry in st.session_state.terminal_scrollback:
    if entry["type"] == "banner":
        scrollback_html += f"<div class='terminal-output'>{entry['text']}</div>"
    elif entry["type"] == "exchange":
        badges = f"<span class='badge-{entry['handled_by']}'>{entry['handled_by']}</span>"
        if entry.get("is_injection"):
            badges += " <span class='badge-injection'>🚨 INJECTION DETECTED</span>"

        scrollback_html += (
            f"<div><span class='terminal-prompt'>{entry['prompt']}</span>"
            f"<span class='terminal-command'>{entry['command']}</span> {badges}</div>"
        )
        if entry["output"]:
            scrollback_html += f"<div class='terminal-output'>{entry['output']}</div>"
scrollback_html += "</div>"

st.markdown(scrollback_html, unsafe_allow_html=True)


# Command Execution Form
def submit_command():
    cmd = st.session_state.command_input
    if not cmd:
        return

    st.session_state.command_input = ""

    if cmd.strip() == "clear":
        st.session_state.terminal_scrollback = []
        return

    try:
        resp = httpx.post(
            f"{API_BASE_URL}/terminal/execute",
            json={"command": cmd, "session_id": st.session_state.session_id},
            timeout=20.0
        )
        if resp.status_code == 200:
            data = resp.json()
            sec = data.get("security") or {}
            st.session_state.terminal_scrollback.append({
                "type": "exchange",
                "prompt": st.session_state.current_prompt,
                "command": cmd,
                "output": data.get("output", ""),
                "handled_by": data.get("handled_by", "deterministic"),
                "is_injection": sec.get("is_injection", False)
            })
            st.session_state.current_prompt = data.get("prompt", st.session_state.current_prompt)
        else:
            st.session_state.terminal_scrollback.append({
                "type": "exchange",
                "prompt": st.session_state.current_prompt,
                "command": cmd,
                "output": f"Error {resp.status_code}: {resp.text}",
                "handled_by": "error",
                "is_injection": False
            })
    except httpx.ConnectError:
        st.session_state.terminal_scrollback.append({
            "type": "exchange",
            "prompt": st.session_state.current_prompt,
            "command": cmd,
            "output": "Connection to backend failed. Make sure FastAPI server is running.",
            "handled_by": "error",
            "is_injection": False
        })
    except Exception as e:
        st.session_state.terminal_scrollback.append({
            "type": "exchange",
            "prompt": st.session_state.current_prompt,
            "command": cmd,
            "output": f"Client error: {str(e)}",
            "handled_by": "error",
            "is_injection": False
        })


col1, col2 = st.columns([6, 1])
with col1:
    st.text_input(
        label="Terminal Command",
        placeholder="Type a Linux command (e.g., ls -la, pwd, cat /etc/passwd, id, whoami)...",
        key="command_input",
        on_change=submit_command,
        label_visibility="collapsed"
    )
with col2:
    st.button("Send ↵", on_click=submit_command, use_container_width=True)
