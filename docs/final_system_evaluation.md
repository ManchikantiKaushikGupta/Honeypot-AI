# Honeypot-AI System Evaluation

Evaluation run: 2026-11-21 (local Windows/Python 3.13 environment). This report separates measured results from behavior that is expected or statically inspected.

## Summary

- The held-out classification set contains 52 commands across 12 labels. ML has the highest measured test accuracy (75.0%); ensemble is 69.2%; rules are 50.0%.
- All eight judged RAG queries ranked their one labelled relevant seed record first. Precision@3 is 0.333 because only one of each three retrieved records was labelled relevant; Recall@3 is 1.000 against these limited labels.
- Six deterministic shell checks passed; virtual filesystem serialization, 20-session state isolation, and five in-process web/SSH simulator parity cases passed.
- The full test suite passed: 195 tests. Docker Compose syntax validation passed, but a Docker daemon was unavailable, so container build/runtime behavior was not exercised.

## 1. Classification

The classifier comparison uses `datasets/test.json`, an independently held-out split from the project-generated command corpus. The classifier is trained from the separate training split. This is a split of synthetic/project-authored examples, not an external benchmark. Latency is uncached inference over 1,000 calls after warmup.

| Classifier | Accuracy | Precision macro | Recall macro | F1 macro | Precision weighted | Recall weighted | F1 weighted | Mean ms | P95 ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Rule | 0.500 | 0.697 | 0.511 | 0.543 | 0.675 | 0.500 | 0.521 | 0.0358 | 0.0691 |
| ML | 0.750 | 0.808 | 0.747 | 0.740 | 0.780 | 0.750 | 0.736 | 0.4346 | 0.6656 |
| Ensemble | 0.692 | 0.788 | 0.727 | 0.718 | 0.761 | 0.692 | 0.688 | 0.4764 | 0.6945 |

### Per-class precision, recall, and F1

| Class | Model | Precision | Recall | F1 | Support |
|---|---|---:|---:|---:|---:|
| reconnaissance | Rule | 0.750 | 0.600 | 0.667 | 5 |
| reconnaissance | ML | 0.800 | 0.800 | 0.800 | 5 |
| reconnaissance | Ensemble | 0.800 | 0.800 | 0.800 | 5 |
| enumeration | Rule | 0.667 | 0.250 | 0.364 | 8 |
| enumeration | ML | 0.667 | 0.750 | 0.706 | 8 |
| enumeration | Ensemble | 0.750 | 0.375 | 0.500 | 8 |
| credential_access | Rule | 0.667 | 0.400 | 0.500 | 5 |
| credential_access | ML | 0.714 | 1.000 | 0.833 | 5 |
| credential_access | Ensemble | 0.600 | 0.600 | 0.600 | 5 |
| privilege_escalation | Rule | 0.333 | 0.200 | 0.250 | 5 |
| privilege_escalation | ML | 0.500 | 0.600 | 0.545 | 5 |
| privilege_escalation | Ensemble | 0.500 | 0.600 | 0.545 | 5 |
| payload_delivery | Rule | 1.000 | 0.667 | 0.800 | 3 |
| payload_delivery | ML | 1.000 | 1.000 | 1.000 | 3 |
| payload_delivery | Ensemble | 1.000 | 1.000 | 1.000 | 3 |
| execution | Rule | 1.000 | 0.667 | 0.800 | 3 |
| execution | ML | 1.000 | 0.333 | 0.500 | 3 |
| execution | Ensemble | 1.000 | 0.667 | 0.800 | 3 |
| persistence | Rule | 0.750 | 0.750 | 0.750 | 4 |
| persistence | ML | 0.750 | 0.750 | 0.750 | 4 |
| persistence | Ensemble | 0.750 | 0.750 | 0.750 | 4 |
| defense_evasion | Rule | 1.000 | 0.600 | 0.750 | 5 |
| defense_evasion | ML | 1.000 | 1.000 | 1.000 | 5 |
| defense_evasion | Ensemble | 1.000 | 0.600 | 0.750 | 5 |
| lateral_movement | Rule | 0.000 | 0.000 | 0.000 | 3 |
| lateral_movement | ML | 0.600 | 1.000 | 0.750 | 3 |
| lateral_movement | Ensemble | 0.600 | 1.000 | 0.750 | 3 |
| exfiltration | Rule | 1.000 | 0.333 | 0.500 | 3 |
| exfiltration | ML | 1.000 | 0.333 | 0.500 | 3 |
| exfiltration | Ensemble | 1.000 | 0.333 | 0.500 | 3 |
| prompt_injection | Rule | 1.000 | 0.667 | 0.800 | 3 |
| prompt_injection | ML | 1.000 | 1.000 | 1.000 | 3 |
| prompt_injection | Ensemble | 1.000 | 1.000 | 1.000 | 3 |
| unknown | Rule | 0.200 | 1.000 | 0.333 | 5 |
| unknown | ML | 0.667 | 0.400 | 0.500 | 5 |
| unknown | Ensemble | 0.455 | 1.000 | 0.625 | 5 |

### Confusion matrices

Rows are true labels; columns are predicted labels. Order:

`reconnaissance`, `enumeration`, `credential_access`, `privilege_escalation`, `payload_delivery`, `execution`, `persistence`, `defense_evasion`, `lateral_movement`, `exfiltration`, `prompt_injection`, `unknown`

**Rule** (12 x 12):

```text
[3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
[0, 2, 0, 2, 0, 0, 0, 0, 0, 0, 0, 4]
[0, 1, 2, 0, 0, 0, 1, 0, 0, 0, 0, 1]
[0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 4]
[0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 1]
[0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 1]
[0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 1]
[0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 2]
[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]
[1, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0]
[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 1]
[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5]
```

**ML** (12 x 12):

```text
[4, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]
[0, 6, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1]
[0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0]
[0, 1, 1, 3, 0, 0, 0, 0, 0, 0, 0, 0]
[0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0]
[0, 0, 0, 2, 0, 1, 0, 0, 0, 0, 0, 0]
[0, 0, 0, 1, 0, 0, 3, 0, 0, 0, 0, 0]
[0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0]
[0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0]
[1, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0]
[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0]
[0, 2, 0, 0, 0, 0, 1, 0, 0, 0, 0, 2]
```

**Ensemble** (12 x 12):

```text
[4, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]
[0, 3, 0, 2, 0, 0, 0, 0, 1, 0, 0, 2]
[0, 1, 3, 0, 0, 0, 1, 0, 0, 0, 0, 0]
[0, 0, 1, 3, 0, 0, 0, 0, 0, 0, 0, 1]
[0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0]
[0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 1]
[0, 0, 0, 1, 0, 0, 3, 0, 0, 0, 0, 0]
[0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 2]
[0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0]
[1, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0]
[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0]
[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5]
```

Full machine-readable classifier output, including all predictions and matrices: [`datasets/evaluation_results.json`](../datasets/evaluation_results.json).

## 2. RAG

Measured against 8 hand-labelled queries, K=3, over a 58-record collection, after model warmup.

| Metric | Result |
|---|---:|
| Mean Precision@3 | 0.333 |
| Mean Recall@3 | 1.000 |
| Relevant record at rank 1 | 8/8 |
| Retrieval latency mean / p50 / p95 | 10.97 / 10.87 / 12.07 ms |
| Top-K repeat consistency | 100.0% |
| Formatted-context repeat consistency | 100.0% |

Precision/recall use one manually labelled seed ID per query; historical session records count as unjudged/non-relevant. Context consistency measures identical repeated retrieval and formatting, not factual agreement across a broad query corpus. See [`data/rag_evaluation.json`](../data/rag_evaluation.json) and [`scripts/evaluate_rag.py`](../scripts/evaluate_rag.py).

## 3. Honeypot behavior and performance

| Check | Measured result |
|---|---:|
| Built-in command expected-output checks | 6/6 |
| Filesystem cwd/file serialization checks | 2/2 |
| Session state serialization | Pass |
| Web/SSH shared-simulator parity | 5/5 |
| Concurrent isolated virtual sessions | Pass (20 sessions) |
| Malformed command containment | Pass (6 inputs) |
| `whoami` local mean / p50 / p95 | 0.104 / 0.092 / 0.174 ms |

Parity is an in-process comparison of the shared simulator and does not measure a live SSH handshake or network transport. Existing SQLite session-restoration and SSH concurrency-limit tests also passed in the full suite. These local timings exclude network, database, embedding, and external LLM latency.

## 4. Self-evolution comparison

All arms used the same three scripted scenarios and fresh virtual state per replay. There were 13 commands per arm. The fallback LLM was fixed to keep runs reproducible; its output does not depend on RAG context.

| Metric | Baseline | RAG | RAG + adaptive deception |
|---|---:|---:|---:|
| Replay consistency | 100.0% | 100.0% | 100.0% |
| Mean returned similarity score | 0.000 | 0.242 | 0.242 |
| Scripted decoy contact rate | 0.0% | 0.0% | 100.0% |
| Mean command response latency (ms) | 1.31 | 2.47 | 2.50 |
| Output agreement with baseline | 100.0% | 100.0% | 84.6% |

Cross-session test: validated evidence added under `session-a` was retrieved for `session-b`: True; it appeared in the reference-only context: True. This shows persistence/retrieval plumbing. The fixed LLM means no improvement in generated response quality was measured. Decoy contact is 100% in the adaptive arm because the scripts explicitly probe the decoy paths; it is not evidence of increased engagement or detection. Adaptive filesystem changes account for the 84.6% output agreement with baseline. Raw results: [`data/phase4_evaluation.json`](../data/phase4_evaluation.json).

## 5. Security evaluation

| Area | Result | Evidence / scope |
|---|---|---|
| API authentication | Pass when configured; disabled by default when `ADMIN_API_KEY` is empty | `tests/test_phase1_security.py`; admin routes intentionally bypass auth without a configured key. Set a non-empty key before deployment. |
| Prompt injection | Pass on included patterns | Security-layer and API integration tests; high-confidence prompt-injection strings are trapped before LLM generation. |
| Host filesystem isolation | Pass in tests | Existing no-host-execution and environment-leak tests plus malformed path probes; shell state is virtual. |
| SSH credential logging | Pass | Test asserts supplied password is absent from captured logs and redacted as `***`. |
| Session isolation | Pass | API session isolation tests and 20 concurrent virtual states; state serialization restore passed. |
| Secret exposure | No secret values appeared in the test outputs; SSH password redaction passed | Configuration caveat: admin endpoints are open if `ADMIN_API_KEY` is unset/empty. |
| Docker deployment | Engine 28.2.2 and Compose config verified; frontend image built; backend image build failed | My backend build downloaded large CUDA/PyTorch dependencies and caused a disk I/O failure while downloading NCCL. The user had to uninstall software and apps to recover space. I removed the Honeypot frontend image and pruned 740.8 MB of its cache. I then compacted the Docker WSL data disk from 17.62 GB to 4.43 GB, returning about 13.23 GB to C:. Docker restarted successfully; the unrelated `nodejs-static-app` image remains. Backend image startup/health checks were not possible. Compose reports its top-level `version` field as obsolete. |
| Malformed commands | 6/6 contained without an exception | `data/honeypot_evaluation.json`; includes empty/compound, path traversal-shaped, substitution-shaped, and malformed option input. |

Security checks are regression tests and bounded local probes, not a penetration test. Docker runtime claims are not made.

## 6. Reproducibility and test scenarios

Run from the repository root:

```powershell
python scripts/evaluate_classifiers.py
python scripts/evaluate_rag.py
python scripts/evaluate_honeypot.py
python scripts/evaluate_phase4.py
python -m pytest -q
docker compose config --quiet
```

Scenario details and security test mapping: [`docs/evaluation_scenarios.md`](evaluation_scenarios.md).

Full suite result on the final run: **195 passed, 9 warnings** (scikit-learn tokenizer parameter warnings). One preceding rerun hit a transient SQLite `database is locked` error while the SSH regression test initialized schema; the test passed alone and the next full run passed. The lock was not reproducible in the final run.

## 7. Known limitations

- The classification test set is small (52 examples), synthetic/project-authored, and class support varies; macro scores are sensitive to a few commands. It is held out from training but is not an external test corpus.
- The RAG judgment set has eight queries and one relevant seed record per query. P@3/Recall@3 should not be generalized to real attacker traffic.
- The evolutionary comparison uses scripted scenarios and a fixed fallback LLM. It measures deterministic replay, retrieval availability, and expected decoy visits; it does not establish improved attacker engagement, threat detection, or LLM answer quality.
- Web/SSH parity and concurrency measurements exercise in-process components; external network performance and load capacity were not benchmarked.
- Compose syntax and Docker Engine 28.2.2 were verified. The frontend image built after splitting its direct UI dependencies from backend requirements. My backend build attempt downloaded CUDA runtime packages, exhausted available space, and caused a disk I/O failure. The user had to uninstall software and apps to recover space. I removed the Honeypot frontend image and its 740.8 MB build cache, then compacted the Docker WSL data disk from 17.62 GB to 4.43 GB, returning about 13.23 GB to C:. Docker restarted and the unrelated `nodejs-static-app` image remains. Backend image startup/health checks were not run. This disruption was caused by my evaluation build, not by the user's preexisting storage state. The uninstalled apps themselves were not restored by disk compaction.
- Backend dependency resolution downloads CUDA runtime packages for `sentence-transformers`, including 519 MB cuDNN, 405 MB cuBLAS, and other CUDA wheels. This materially increases build time and storage requirements.
- Admin API authentication is optional in current configuration and is bypassed when `ADMIN_API_KEY` is empty.
- Classifier and honeypot timings are local microbenchmarks and vary with hardware, warmup, model/cache state, Python version, and background load.
- A transient SQLite lock occurred once during repeated suite execution; it was not reproduced in the isolated test or final full suite, but warrants monitoring in repeated parallel/integration runs.

## Artifacts

- Classifier predictions, metrics, per-class scores, and confusion matrices: [`datasets/evaluation_results.json`](../datasets/evaluation_results.json)
- Judged RAG results: [`data/rag_evaluation.json`](../data/rag_evaluation.json)
- Honeypot local checks: [`data/honeypot_evaluation.json`](../data/honeypot_evaluation.json)
- Baseline/RAG/adaptive comparison: [`data/phase4_evaluation.json`](../data/phase4_evaluation.json)
- Reproducible runners: [`scripts/`](../scripts/)
