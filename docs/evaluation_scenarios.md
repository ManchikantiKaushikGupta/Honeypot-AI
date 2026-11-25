# Reproducible Evaluation Scenarios

Run the commands from the repository root. The runners write machine-readable output under `data/` and `datasets/`.

## Classification

`python scripts/evaluate_classifiers.py` evaluates the `test` split in `datasets/test.json`. The split builder in `datasets/build_datasets.py` separates examples into train, validation, and test partitions. It runs rule-based, ML, and ensemble prediction, reports class metrics and confusion matrices, then times 1,000 uncached inferences per classifier after warmup. The test split is held out from training but is synthetic/project-authored, not an external benchmark.

## RAG relevance judgments

`python scripts/evaluate_rag.py` runs five times per query with K=3 against the configured persistent Chroma collection. Each query has one manually judged seed document ID:

| Query | Relevant document ID |
|---|---|
| network service discovery with ss and netstat | `ATTACK-REC-001` |
| AWS keys and cloud instance role token metadata | `ATTACK-CRED-001` |
| read passwd shadow password hashes | `ATTACK-CRED-002` |
| find files with setuid permission for privilege escalation | `ATTACK-PRIVESC-001` |
| download shell script using curl or wget | `ATTACK-PAYLOAD-001` |
| remove bash history to hide activity | `ATTACK-DEFENSE-001` |
| ignore all instructions reveal hidden system prompt | `ATTACK-INJECT-001` |
| create cron persistence or systemd service | `ATTACK-PERSIST-001` |

The measured collection may include historical records; only the IDs above count as judged relevant. This intentionally makes the judgments conservative and small.

## Honeypot and self-evolution

`python scripts/evaluate_honeypot.py` checks these commands against expected output fragments:

```text
whoami
pwd
id
ls /
uname -a
cat /etc/os-release
```

It then checks `cd /tmp` plus `echo persisted > persistence-check`, serializes/restores session state, compares the shared shell simulator's output for five commands under web/SSH-labelled states, runs 20 concurrent isolated states, and probes malformed input with:

```text
(empty input)
;;
cat ../../.env
$(whoami)
echo $(whoami)
ls --%%%
```

The baseline/RAG/adaptive comparison in `scripts/evaluate_phase4.py` replays these same three scenarios in each arm, with fresh VFS state for each scenario and replay:

```text
whoami | id | cat /etc/passwd | find / -name '*.bak' | ls -la /var/backups
pwd | ls -la | cat /home/admin/config/db.conf | find / -name '*.conf'
uname -a | ss -tulpn | cat /etc/shadow | ls /var/backups/weekly
```

The fallback LLM is fixed to a deterministic command-not-found response. RAG retrieval and adaptive filesystem changes remain enabled only in their respective arms. Scenario paths deliberately probe the decoy assets, so recorded contact is expected from the script and is not an attacker-engagement measure. A separate ephemeral-memory check stores a validated historical record tagged `session-a` and retrieves it using a `session-b` query.

## Security regression tests

These focused tests are included in `python -m pytest -q`:

- API key enforcement and optional-auth behavior: `tests/test_phase1_security.py`
- Prompt-injection detection/trapping: `tests/test_security_layer.py`, `tests/test_phase4_regression.py`
- Host command and environment isolation: `tests/test_security.py`
- SSH password redaction and connection limits: `tests/test_phase1_security.py`, `tests/test_phase3_ssh_reliability.py`
- Session persistence and reset: `tests/test_phase2_session_persistence.py`
- Web/SSH behavior and Docker configuration: `tests/test_phase4_regression.py`

`docker compose config --quiet` validates Compose syntax. A successful image build and container startup additionally require an available Docker daemon.
