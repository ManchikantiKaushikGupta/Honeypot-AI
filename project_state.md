# Project State --- Self-Evolving AI Honeypot

> **Purpose:** A working handover document that captures the current
> project direction, architecture, decisions, implementation plan, and
> unresolved choices.\
> **Status:** Planning / pre-MVP. The uploaded project notes define the
> design and roadmap; they do not establish that implementation has
> started or that any component is complete.

## 1. Project Overview

**Project name:** Self-Evolving AI Honeypot

**Goal:** Build an AI-powered cyber-deception system that simulates a
Linux environment, interacts with attackers, identifies their
intentions, and extracts useful Cyber Threat Intelligence (CTI).

The system should: - Simulate a convincing Linux shell without executing
attacker commands on the host. - Maintain consistent state within an
attacker session. - Use historical attack knowledge to improve later
interactions. - Classify attack activity and extract useful indicators,
techniques, and sequences. - Provide a dashboard for reviewing sessions
and security analytics.

### Core workflow

1.  An attacker submits a command through the honeypot interface.
2.  The backend validates and normalizes the input.
3.  The security layer checks for malicious or prompt-injection-style
    input.
4.  The context manager loads the simulated shell state and recent
    session history.
5.  The RAG layer retrieves relevant historical attack knowledge when
    available.
6.  The LLM generates a plausible simulated shell response.
7.  A response validator checks the generated output.
8.  The classifier identifies the command's likely intent/category.
9.  The CTI engine analyzes indicators, techniques, and attack
    progression.
10. Session data and useful knowledge are persisted.
11. The dashboard presents activity and analytics.

## 2. Current Decisions and Recommendations

  -----------------------------------------------------------------------
  Area                    Current direction       Status
  ----------------------- ----------------------- -----------------------
  Overall approach        LLM-powered honeypot    Recommended
                          with memory, RAG,       
                          classification, and CTI 

  Agentic AI              Do not start with a     Recommended
                          multi-agent/agentic     
                          architecture; it adds   
                          orchestration and       
                          debugging complexity    
                          without being necessary 
                          for the initial         
                          workflow                

  Short-term memory       SQLite for session      Recommended
                          state, command history, 
                          simulated files, users, 
                          and directories         

  Long-term memory        ChromaDB for curated    Recommended
                          historical attack       
                          summaries, sequences,   
                          and CTI                 

  Retrieval               Embeddings + semantic   Recommended
                          retrieval (RAG) to      
                          provide relevant        
                          historical knowledge to 
                          the LLM                 

  LLM runtime             LM Studio using its     Recommended
                          OpenAI-compatible API   

  LLM family              Qwen or Llama family;   Open
                          exact model is not      
                          finalized in the source 
                          notes                   

  Backend                 Python 3.11+ and        Recommended
                          FastAPI                 

  Initial interface       Web-based terminal is   Recommended, not yet
                          the easiest starting    confirmed
                          point; SSH can be added 
                          later for realism       

  Dashboard               Streamlit with Plotly   Recommended

  Attack classification   Start with rules, then  Recommended
                          evaluate a Scikit-learn 
                          model                   

  CTI mapping             MITRE ATT&CK            Recommended

  Development OS          Windows 11 is           Recommended
                          sufficient; Windows +   
                          WSL2/Ubuntu is the      
                          recommended overall     
                          setup                   

  Isolation               Never execute attacker  Mandatory design
                          commands on the host;   constraint
                          use a deterministic     
                          simulated environment   
                          and later isolated      
                          container/VM deployment 
  -----------------------------------------------------------------------

**Important distinction:** "Self-evolving" initially means adapting
prompts, context, and simulated response strategy using stored
knowledge. It does **not** mean automatically retraining or fine-tuning
the LLM.

**Agent decision:** An LLM is sufficient for the first implementation. A
separate agentic framework is not currently justified. Reconsider agents
only if later requirements introduce genuine multi-step autonomous
tasks, tool orchestration, or decision loops that cannot be handled
cleanly by ordinary application logic.

## 3. Recommended Technology Stack

  -----------------------------------------------------------------------
  Component               Technology              Purpose
  ----------------------- ----------------------- -----------------------
  Language                Python 3.11+            Backend and AI
                                                  components

  API backend             FastAPI                 REST endpoints and
                                                  asynchronous request
                                                  handling

  Initial UI              Streamlit               Simulated terminal and
                                                  analytics dashboard

  Local LLM runtime       LM Studio               Local model serving

  LLM integration         OpenAI-compatible API   Connect Python to LM
                          via HTTP client         Studio

  Short-term/persistent   SQLite + SQLAlchemy     Sessions, commands,
  structured storage                              shell state, metadata

  Long-term vector store  ChromaDB                Semantic storage and
                                                  retrieval

  Embeddings              Sentence Transformers   Embed curated attack
                                                  knowledge

  RAG framework           Optional LangChain      Use only if it
                                                  simplifies the
                                                  retrieval pipeline

  Classification          Rules initially;        Attack intent/category
                          Scikit-learn later      detection

  NLP utilities           spaCy (optional)        Text processing

  CTI mapping             MITRE ATT&CK            Standardize recognized
                                                  techniques

  Visualization           Plotly                  Dashboard charts

  Testing                 Pytest                  Unit and integration
                                                  tests

  Deployment/isolation    Docker                  Isolated runtime and
                                                  later deployment
  -----------------------------------------------------------------------

Do not install every dependency at the beginning. Add each group when
its phase starts.

## 4. Architecture and Design Constraints

### 4.1 Memory design

**Short-term memory --- SQLite** - Session identifier and timestamps -
Current simulated user - Current working directory - Recent commands and
responses - Simulated filesystem and file contents - Session history and
state

**Long-term memory --- ChromaDB** - Curated attack/session summaries -
Attack sequences - CTI reports and indicators - Recognized techniques -
Useful deception/response strategies

**RAG flow** - Retrieve relevant historical records using semantic
similarity. - Pass only relevant retrieved context to the LLM. - Use
retrieved knowledge to inform responses and analysis.

Do not embed every raw command by default. Keep raw interactions and
authoritative shell state in SQLite. Put curated summaries, attack
sequences, and useful CTI into ChromaDB to avoid a noisy vector store.

### 4.2 Deterministic simulated shell

The LLM must **not** be the authority for Linux filesystem state.
Implement a deterministic simulated environment that tracks: - Files and
directories - Users and permissions - Current working directory -
Relevant command effects and state changes

The LLM may generate realistic wording/output using that state, but the
application owns the state. This avoids contradictions such as files
appearing and disappearing unpredictably between commands.

### 4.3 Security boundary

-   Never pass attacker input to the host operating system shell.
-   Never expose host or WSL filesystems, credentials, privileged Docker
    sockets, or real secrets.
-   Treat LLM output as untrusted and validate it before returning it.
-   Use synthetic data for initial testing.
-   Run SSH-facing components only in an isolated container or VM when
    that phase is reached.

## 5. Functional Requirements

  -----------------------------------------------------------------------
  ID                      Requirement             Description
  ----------------------- ----------------------- -----------------------
  FR-01                   Attacker interaction    Accept commands through
                                                  a simulated terminal

  FR-02                   Input processing        Validate and normalize
                                                  commands

  FR-03                   Prompt-injection        Identify attempts to
                          detection               manipulate the LLM

  FR-04                   Shell simulation        Generate plausible
                                                  Linux responses

  FR-05                   Short-term memory       Maintain current
                                                  session context and
                                                  state

  FR-06                   Long-term memory        Store historical attack
                                                  knowledge

  FR-07                   RAG                     Retrieve relevant
                                                  historical attacks and
                                                  CTI

  FR-08                   Attack classification   Identify likely attack
                                                  categories and
                                                  intentions

  FR-09                   CTI extraction          Extract indicators,
                                                  techniques, and attack
                                                  sequences

  FR-10                   Data storage            Persist sessions,
                                                  commands, and responses

  FR-11                   Dashboard               Visualize attack
                                                  activity and analytics

  FR-12                   Adaptive responses      Use retrieved
                                                  intelligence to inform
                                                  later interactions
  -----------------------------------------------------------------------

## 6. Non-Functional Requirements

-   **Security:** Attacker commands must never execute on the host.
-   **Performance:** Responses should be generated within a reasonable
    time.
-   **Scalability:** Support multiple independent sessions as the design
    matures.
-   **Consistency:** Maintain coherent simulated shell state.
-   **Reliability:** Handle malformed inputs and LLM/API failures.
-   **Privacy:** Prefer local processing for sensitive interaction data.
-   **Maintainability:** Keep modules separated by responsibility.
-   **Availability:** Fail gracefully when the local model is
    unavailable.

## 7. Attack Categories in Scope

Initial categories proposed for classification: - Reconnaissance -
Enumeration - Credential Access - Privilege Escalation - Payload
Delivery - Execution - Persistence - Defense Evasion - Prompt Injection

Start with a transparent rule-based baseline. Add a trained Scikit-learn
classifier only after collecting or preparing a labeled evaluation
dataset.

## 8. CTI Responsibilities

The CTI component should: - Extract relevant indicators from session
activity. - Identify meaningful command/attack sequences. - Map
recognized behavior to MITRE ATT&CK techniques where evidence supports
the mapping. - Generate session-level summaries. - Store useful, curated
intelligence for future retrieval.

Do not treat every suspicious command as proof of a specific technique.
Preserve confidence/evidence and allow an "unknown" or "insufficient
evidence" outcome.

## 9. Development Roadmap

The implementation should be incremental. Do not build the LLM, RAG,
classifier, CTI engine, and dashboard all at once.

  -----------------------------------------------------------------------
  Phase                   Scope                   Completion evidence
  ----------------------- ----------------------- -----------------------
  1\. Basic honeypot      Python environment,     Working terminal that
                          FastAPI, LM Studio      handles basic commands
                          connection, simulated   such as `whoami`,
                          Linux shell, basic      `pwd`, and `ls`
                          session context         

  2\. Security layer      Input validation,       Malicious/malformed
                          normalization,          inputs are handled
                          prompt-injection        safely; no host command
                          checks, rule-based      execution
                          filtering, response     
                          validation              

  3\. Short-term memory   SQLite, session         State remains
                          management, shell       consistent across
                          state, command history, multiple commands and
                          history pruning,        sessions are stored
                          session summaries       

  4\. RAG and long-term   Embeddings, ChromaDB,   Relevant historical
  memory                  curated attack          knowledge can be
                          summaries, semantic     retrieved and used
                          retrieval, retrieved    
                          context in prompts      

  5\. Attack              Rule-based baseline,    Classification output
  classification          labeled data,           with measurable
                          Scikit-learn model      performance
                          evaluation              

  6\. CTI engine          Indicator extraction,   Structured CTI output
                          attack-chain analysis,  backed by session
                          MITRE ATT&CK mapping,   evidence
                          session summaries       

  7\. Dashboard and       Session counts, command Integrated dashboard
  integration             counts, category        backed by stored
                          distribution,           project data
                          timelines, session      
                          explorer, attack        
                          progression, CTI        
                          reports                 
  -----------------------------------------------------------------------

### Suggested first-week target

  ------------------------------------------------------------------------
  Day                     Work                     Expected outcome
  ----------------------- ------------------------ -----------------------
  1                       Set up Python            Backend can call the
                          environment, FastAPI,    local model
                          and LM Studio            
                          connectivity             

  2                       Implement basic          `whoami`, `pwd`, and
                          simulated shell          `ls` return plausible
                                                   output

  3                       Add filesystem and       Commands produce
                          session state            consistent simulated
                                                   state

  4                       Add SQLite persistence   Commands and responses
                                                   are stored

  5                       Add basic                Initial security layer
                          prompt-injection/input   works
                          checks                   

  6                       Add Streamlit terminal   User can interact
                          interface                through a web UI

  7                       Integrate and test the   Demonstrable first
                          MVP                      version
  ------------------------------------------------------------------------

These are targets, not guaranteed completion times.

## 10. Initial Repository Structure

Create modules progressively as each phase begins; do not create empty
files for every future component on day one.

``` text
AI-Honeypot/
â”œâ”€â”€ backend/
â”‚   â”œâ”€â”€ main.py
â”‚   â”œâ”€â”€ api/
â”‚   â”‚   â”œâ”€â”€ routes.py
â”‚   â”‚   â””â”€â”€ schemas.py
â”‚   â”œâ”€â”€ honeypot/
â”‚   â”‚   â”œâ”€â”€ shell.py
â”‚   â”‚   â”œâ”€â”€ filesystem.py
â”‚   â”‚   â”œâ”€â”€ state_manager.py
â”‚   â”‚   â””â”€â”€ response_generator.py
â”‚   â”œâ”€â”€ security/
â”‚   â”‚   â”œâ”€â”€ input_filter.py
â”‚   â”‚   â”œâ”€â”€ prompt_detector.py
â”‚   â”‚   â””â”€â”€ response_validator.py
â”‚   â”œâ”€â”€ memory/
â”‚   â”‚   â”œâ”€â”€ short_term.py
â”‚   â”‚   â”œâ”€â”€ long_term.py
â”‚   â”‚   â”œâ”€â”€ embeddings.py
â”‚   â”‚   â””â”€â”€ retriever.py
â”‚   â”œâ”€â”€ llm/
â”‚   â”‚   â”œâ”€â”€ client.py
â”‚   â”‚   â””â”€â”€ prompts.py
â”‚   â”œâ”€â”€ classification/
â”‚   â”‚   â”œâ”€â”€ classifier.py
â”‚   â”‚   â””â”€â”€ model.py
â”‚   â”œâ”€â”€ cti/
â”‚   â”‚   â”œâ”€â”€ extractor.py
â”‚   â”‚   â”œâ”€â”€ attack_chain.py
â”‚   â”‚   â””â”€â”€ analyzer.py
â”‚   â””â”€â”€ database/
â”‚       â”œâ”€â”€ models.py
â”‚       â””â”€â”€ repository.py
â”œâ”€â”€ dashboard/
â”‚   â””â”€â”€ app.py
â”œâ”€â”€ datasets/
â”œâ”€â”€ trained_models/
â”œâ”€â”€ tests/
â”œâ”€â”€ requirements.txt
â”œâ”€â”€ .env
â”œâ”€â”€ .gitignore
â””â”€â”€ README.md
```

## 11. Development Environment and Hardware

### Operating system

A separate Linux installation or dual boot is **not required**.

Recommended development setup: - Windows 11 - WSL2 with Ubuntu
(recommended, not mandatory for the first simulated-shell MVP) - VS
Code - Python 3.11+ - LM Studio - Docker Desktop later, when
isolation/deployment work begins

A simulated Linux shell can be built entirely in Python on Windows.
Linux/Ubuntu becomes more useful when implementing and testing a
realistic SSH-facing honeypot.

### Hardware guidance from the project notes

  Component   Recommendation
  ----------- -------------------------------------------
  Processor   Intel i5 / Ryzen 5 or better
  RAM         16 GB recommended
  Storage     20--30 GB free for development and models
  GPU         NVIDIA GPU with 6 GB+ VRAM preferred
  OS          Windows 11 or Linux
  Internet    Needed for initial setup and downloads

The original project notes list 8 GB RAM as a minimum and 16 GB as
recommended. Actual local-model performance depends on model size,
quantization, context length, and GPU offload.

## 12. Initial Dependencies

Add dependencies as needed by phase. The proposed set is:

``` text
fastapi
uvicorn
pydantic
httpx
sqlalchemy
aiosqlite
chromadb
sentence-transformers
langchain
langchain-community
scikit-learn
spacy
pandas
numpy
streamlit
plotly
pytest
python-dotenv
```

For Phase 1, start with only the essentials:

``` bash
pip install fastapi uvicorn httpx pydantic python-dotenv
```

Add SQLite/SQLAlchemy dependencies when persistence is implemented, and
ChromaDB/embedding dependencies when RAG begins. LangChain is optional;
do not add it without a concrete need.

## 13. Evaluation Plan

A convincing demo is not enough. Evaluate the system with repeatable
test sessions and measurable outcomes.

  -----------------------------------------------------------------------
  Metric                              What it measures
  ----------------------------------- -----------------------------------
  Shell command accuracy              Whether simulated commands return
                                      plausible, appropriate outputs

  Session consistency                 Whether state remains coherent
                                      across commands

  Prompt-injection detection rate     Whether manipulation attempts are
                                      detected

  Classification performance          Whether attack categories are
                                      assigned correctly

  RAG retrieval relevance             Whether useful historical records
                                      are retrieved

  Response latency                    Time taken to generate a response

  CTI extraction accuracy             Whether extracted indicators and
                                      attack sequences are supported by
                                      the logs
  -----------------------------------------------------------------------

Test across multiple attack sessions, including malformed inputs and
attempts to manipulate the model. Keep a held-out evaluation set where
possible.

## 14. Current Project Status

The source notes describe a proposed architecture and implementation
plan. They do **not** confirm that any code, database, model
integration, or dashboard has been implemented.

  -----------------------------------------------------------------------
  Workstream              Current status          Next action
  ----------------------- ----------------------- -----------------------
  Project scope           Defined & In Progress   Phase 3 Complete

  Architecture            Phase 3 Complete        Deterministic shell +
                                                  FastAPI + Streamlit +
                                                  LM Studio connector

  LLM runtime             Configured              LM Studio OpenAI-
                                                  compatible endpoint
                                                  (default localhost:1234)

  Attacker interface      Implemented & Verified  Streamlit Dark Web
                                                  Terminal (Phase 1 MVP)

  Simulated shell         Implemented & Tested    Deterministic in-memory
                                                  VFS + Security Layer
                                                  (input validation, prompt
                                                  injection traps, sanitizers)

  FastAPI backend         Implemented & Tested    REST API with
                                                  /terminal/execute,
                                                  /sessions, /health

  SQLite memory           Implemented & Tested    SQLAlchemy + aiosqlite
                                                  (SessionRecord, CommandRecord,
                                                  history, security metadata)

  ChromaDB / RAG          Implemented & Tested    SentenceTransformers +
                          (Phase 4 Complete)      ChromaDB vector store,
                                                  curated attack knowledge
                                                  seeding (MITRE ATT&CK),
                                                  semantic retriever, distance
                                                  filtering, prompt context
                                                  injection & memory endpoints

  Attack classifier       Implemented & Tested    Rule-based baseline covering
                          (Phase 5 Complete)      11 categories with confidence,
                                                  MITRE ATT&CK mapping,
                                                  uncertainty handling, labeled
                                                  evaluation dataset, SQLite
                                                  persistence & API endpoints

  CTI engine              Implemented & Tested    Indicator extraction (IPs, URLs,
                          (Phase 6 Complete)      credentials, tools, hashes),
                                                  attack-chain kill-chain staging,
                                                  MITRE ATT&CK evidence mapping,
                                                  threat scoring (LOW-CRITICAL),
                                                  narrative generation, ChromaDB
                                                  curation & CTI API endpoints

  Streamlit dashboard     Pending (Phase 7)       Phase 1 includes terminal
                                                  interface (frontend/app.py)

  Docker / SSH deployment Later-stage plan        Do not expose a host
                                                  shell
  -----------------------------------------------------------------------

### Decisions still to confirm

1.  **Attacker interface:** Web-based terminal, SSH, or both. The
    recommended sequence is web terminal first, SSH later.
2.  **LLM model:** Exact Qwen/Llama model and LM Studio configuration.
3.  **Development environment:** Windows-only or Windows + WSL2. Both
    can support the first phase.
4.  **Project repository:** Repository name/path and whether one already
    exists.
5.  **Evaluation data:** Source and labeling method for attack-command
    examples.


## 15. Current Status -- All Phases Complete

All 9 implementation phases are **complete and verified**. The full test suite passes: **82 tests across 11 suites**.

### Completed Phases

| Phase | Title | Status | Notes |
|---|---|---|---|
| 1 | Deterministic Shell Simulation | Complete | VFS, 20+ built-ins, session isolation |
| 2 | LLM Integration | Complete | LM Studio (OpenAI-compatible), graceful fallback |
| 3 | Session Persistence | Complete | SQLite via SQLAlchemy + aiosqlite |
| 4 | RAG Long-Term Memory | Complete | ChromaDB + SentenceTransformer + curated seed |
| 5 | Attack Classification | Complete | Rule-based + ML Ensemble, 11 MITRE categories |
| 6 | CTI Engine | Complete | Indicators, kill-chain, threat scoring, ChromaDB curation |
| 7 | Streamlit Dashboard | Complete | 4 tabs: terminal, analytics, sessions, CTI |
| 8 | Docker Containerization | Complete | Multi-stage images, non-root user, compose orchestration |
| 9 | SSH Honeypot Interface | Complete | asyncssh bridge to SimulatedShell, rate limiting |

### Optional Future Extensions

1. **Expanded command set** -- More built-in commands with realistic output (e.g., netstat, ss, top, journalctl).
2. **Attacker profiling** -- Track returning attacker fingerprints across sessions; adapt deception based on attacker sophistication.
3. **Active deception** -- Plant convincing fake credentials and files; track if/when attacker exfiltrates them.
4. **Real-time alerting** -- Webhook/email alerts when high-severity activity (CRITICAL threat score) is detected.
5. **Multi-service honeypot** -- Add simulated HTTP server, FTP, or MySQL alongside SSH.

**Definition of done (achieved):** An attacker can connect via SSH or web terminal, issue arbitrary commands in sequence, observe consistent simulated Linux state, have every interaction classified against MITRE ATT&CK, have threat intelligence extracted and scored, and view analytics in the Streamlit dashboard -- without any attacker command being executed on the host operating system.

------------------------------------------------------------------------

## Source and confidence notes

This state file is based on the supplied project notes titled **"Explain
Honeypot Project"** and the accompanying note about whether Linux must
be installed. Recommendations explicitly described as recommendations
remain design choices, not completed implementation. Unknown
implementation status is marked as unconfirmed rather than assumed.