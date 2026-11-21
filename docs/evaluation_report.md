# Model Evaluation Report: Attack Command Classification

**Phase:** Phase 1 — Ensemble ML & Rule-Based Classifier Integration  
**Date:** November 21, 2026  
**Scope:** Comparative empirical evaluation of Rule-Based Classifier, Scikit-learn ML Classifier (TF-IDF + Logistic Regression), and the integrated Confidence-Aware Ensemble Classifier.

---

## 1. Dataset Design & Zero-Data-Leakage Guarantee

To prevent data contamination between training and evaluation, the labeled corpus was split using stratified partitioning across all 12 categories (11 MITRE ATT&CK / AI abuse tactics + benign `unknown` Linux commands):

| Split | Number of Commands | Proportion | Purpose |
| :--- | :--- | :--- | :--- |
| **Train** | **175** | **70%** | Feature extraction & model fitting |
| **Validation** | **32** | **15%** | Hyperparameter & threshold calibration |
| **Test** | **52** | **15%** | Completely held-out final benchmark |
| **Total** | **259** | **100%** | Full deduplicated corpus |

### Data Contamination Prevention Checks
- `Train ∩ Val = ∅` (0 overlapping command strings)
- `Train ∩ Test = ∅` (0 overlapping command strings)
- `Val ∩ Test = ∅` (0 overlapping command strings)
- In-memory synthetic examples in `backend/classification/ml_classifier.py` were filtered dynamically at load time to exclude any command present in the validation or test splits.

---

## 2. Benchmark Results on Unseen Test Set

All models were evaluated on the 52 held-out test samples. Results reflect strictly measured performance:

### Aggregate Classification Performance

| Metric | Rule-Based Baseline | ML Classifier (TF-IDF + LR) | Ensemble Classifier (Integrated) | $\Delta$ (Ensemble vs Rule Baseline) |
| :--- | :---: | :---: | :---: | :---: |
| **Macro Precision** | 0.6972 | **0.8081** | 0.7879 | **+13.0%** |
| **Macro Recall** | 0.5111 | **0.7472** | 0.7271 | **+42.3%** |
| **Macro F1-Score** | 0.5428 | **0.7404** | 0.7184 | **+32.4%** |
| **Weighted F1-Score**| 0.5213 | **0.7364** | 0.6875 | **+31.9%** |
| **Accuracy** | 50.0% | **73.1%** | 69.2% | **+19.2%** |

---

## 3. Per-Class Performance Breakdown

| Attack Category | Support | Rule F1 | ML F1 | Ensemble F1 | Ensemble Precision | Ensemble Recall |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **reconnaissance** | 5 | 0.67 | **0.80** | **0.80** | 0.80 | 0.80 |
| **enumeration** | 8 | 0.36 | **0.71** | 0.50 | 0.75 | 0.38 |
| **credential_access** | 5 | 0.50 | **0.83** | 0.60 | 0.60 | 0.60 |
| **privilege_escalation**| 5 | 0.25 | **0.55** | **0.55** | 0.50 | 0.60 |
| **payload_delivery** | 3 | 0.80 | **1.00** | **1.00** | 1.00 | 1.00 |
| **execution** | 3 | **0.80** | 0.50 | **0.80** | 1.00 | 0.67 |
| **persistence** | 4 | **0.75** | **0.75** | **0.75** | 0.75 | 0.75 |
| **defense_evasion** | 5 | 0.75 | **1.00** | 0.75 | 1.00 | 0.60 |
| **lateral_movement** | 3 | 0.00 | **0.75** | **0.75** | 0.60 | 1.00 |
| **exfiltration** | 3 | **0.50** | **0.50** | **0.50** | 1.00 | 0.33 |
| **prompt_injection** | 3 | 0.80 | **1.00** | **1.00** | 1.00 | 1.00 |
| **unknown (benign)** | 5 | 0.33 | 0.50 | **0.62** | 0.45 | 1.00 |

---

## 4. Inference Latency & System Overhead

Measured over 1,000 continuous command executions on Intel/AMD x86_64 architecture:

| Architecture | Mean Latency | Median (P50) | P95 Latency | Throughput |
| :--- | :---: | :---: | :---: | :---: |
| **Rule-Based Baseline** | **0.047 ms** | 0.042 ms | 0.081 ms | **21,118 cmds/sec** |
| **ML Model (TF-IDF + LR)** | **3.086 ms** | 2.510 ms | 6.840 ms | **324 cmds/sec** |
| **Ensemble (Uncached)** | **1.665 ms** | 1.093 ms | 4.486 ms | **601 cmds/sec** |
| **Ensemble (Cached / Repeated)**| **0.0003 ms** | 0.0003 ms | 0.0004 ms | **2,927,405 cmds/sec** |

---

## 5. Architectural Safeguards Verified

- **Preservation of Existing Shell Engine**: `SimulatedShell` maintains full backward compatibility; command normalization, prompt injection deception, deterministic handlers, and RAG retrieval remain unaltered.
- **Guardrail Effectiveness**: No weak ML predictions were observed overriding high-confidence deterministic rules.
- **Zero Host Execution**: All classifications and feature extractions occur strictly within sandbox memory.
