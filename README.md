# Self-Evolving AI Honeypot (Phase 1: Basic AI Honeypot)

An AI-powered cyber deception system that simulates a realistic Ubuntu Linux environment, interacts with attackers, maintains deterministic filesystem and session state, and connects to a local LLM (LM Studio) for realistic command simulation.

---

## Architecture Overview

```
[ Attacker / Web Terminal ]
           │
           ▼ HTTP
┌──────────────────────────────────────────────┐
│ FastAPI Backend (Port 8000)                  │
│                                              │
│  ├── /api/v1/terminal/execute                │
│  ├── /api/v1/health                          │
│  └── /api/v1/sessions                        │
└───────┬───────────────────────────────┬──────┘
        │                               │
        ▼ (Deterministic)               ▼ (Fallback / Enrichment)
┌─────────────────────────┐   ┌───────────────────────────┐
│ In-Memory Virtual FS &  │   │ LM Studio Local API       │
│ Deterministic Shell     │   │ (OpenAI-compatible)       │
│ - Pure Python           │   │ http://localhost:1234/v1  │
│ - Zero host execution   │   └───────────────────────────┘
│ - Isolated per session  │
└─────────────────────────┘
```

---

## Security Invariants

- **Zero Host Execution**: Attacker commands are never run on the host OS. `os.system`, `subprocess`, `eval`, and `exec` are strictly prohibited.
- **Isolated State**: The virtual filesystem and shell paths exist solely in memory.
- **Fault-Tolerant LLM**: If LM Studio is offline or slow, the honeypot smoothly falls back to deterministic shell responses (`command not found`, built-ins) without crashing.

---

## Quickstart Guide

### 1. Requirements & Setup

- Python 3.11+ (Tested on Python 3.13)
- Optional: LM Studio running locally on `http://localhost:1234`

Clone and install dependencies:
```bash
pip install -r requirements.txt
```

Verify configuration:
```bash
cp .env.example .env
```

### 2. Run the Backend API

Start the FastAPI backend with Uvicorn:
```bash
uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```

Interactive API documentation will be available at:
- Swagger UI: `http://127.0.0.1:8000/docs`
- Health check: `http://127.0.0.1:8000/api/v1/health`

### 3. Run the Streamlit Terminal Frontend

In a separate terminal window:
```bash
streamlit run frontend/app.py
```
Open `http://localhost:8501` in your browser.

---

## Running the Test Suite

Run unit and integration tests covering:
- Virtual filesystem operations and path resolution
- Deterministic commands (`whoami`, `pwd`, `cd`, `ls -la`, `cat`, `uname -a`, etc.)
- Session isolation and session reset
- Security isolation (verifying no host leakage)

```bash
pytest -v
```

---

## Supported Commands in Phase 1

- `whoami`
- `id`
- `pwd`
- `cd [dir]` (supports relative paths, absolute paths, `..`, and `~`)
- `ls [-la] [path]`
- `cat [file]`
- `uname [-a]`
- `hostname`
- `echo [text] [> / >> target]`
- `clear`
- `help`
- `history`
- *All other commands*: Routed to LM Studio when online (e.g. `curl`, `netstat`, `python3`), or return standard Linux `command not found` (exit code 127) when offline.

