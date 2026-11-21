# Ensemble Attack Classification Architecture Guide

This document details the architecture, mathematical blending formulation, decision logic, and operational guardrails of the **Self-Evolving AI Honeypot Ensemble Classifier**.

---

## 1. Architecture Overview

The Honeypot command classification system blends high-precision deterministic rules with statistical pattern generalization from a TF-IDF + Logistic Regression model.

```
                    Raw Command (API or SSH)
                               │
                               ▼
                    normalize_input(command)
                               │
               ┌───────────────┴───────────────┐
               ▼                               ▼
       LRU Cache Lookup                 Cache Miss
    (Immediate O(1) return)                    │
                                               ▼
                                 RuleBasedClassifier.classify()
                                 • Fast regex & keyword matching
                                 • Generates rule scores & evidence
                                               │
               ┌───────────────────────────────┴───────────────────────────────┐
               ▼                                                               ▼
    [Rule Conf >= 0.65]                                              [Rule Conf < 0.65]
   Rule Dominance Engaged                                                      │
             │                                                                 ▼
             │                                                  Check ML Availability
             │                                                   /                   \
             │                                            [Unavailable]          [Available]
             │                                                  │                     │
             │                                         Fallback to Rule       ml_classifier.predict_proba()
             │                                                  │                     │
             │                                                  │                     ▼
             │                                                  │          ┌───────────────────────┐
             │                                                  │          ▼                       ▼
             │                                                  │  Rule == "unknown"       Rule > 0.0 (Weak)
             │                                                  │          │                       │
             │                                                  │  ML Conf >= 0.28?       Score Blending:
             │                                                  │    /          \         S = 0.6*R + 0.4*ML
             │                                                  │  [Yes]       [No]                │
             │                                                  │    │          │                  ▼
             │                                                  │    ▼          ▼           Guardrail Check
             │                                                  │ ML Guides   Benign/       (ML Override >= 0.45
             │                                                  │ Attack Cat  Unknown        & Rule Conf < 0.55?)
             │                                                  │    │          │            /          \
             │                                                  │    │          │          [Yes]        [No]
             │                                                  │    │          │           │            │
             ▼                                                  ▼    ▼          ▼           ▼            ▼
     [method="rule-based"]                             [method="rule"] [method="ml"] [method="ensemble"] [method="rule"]
```

---

## 2. Mathematical Decision Logic & Blending

### 2.1 Rule Normalization
When rules fire, raw cumulative weights $W_{\text{raw}}$ are mapped to normalized confidence $C_{\text{rule}} \in [0.0, 0.97]$:

$$C_{\text{rule}} = \min\left(0.97, \frac{W_{\text{raw}}}{W_{\text{raw}} + 0.5}\right)$$

### 2.2 Score Blending Formula
When rule confidence is moderate or weak ($0.0 < C_{\text{rule}} < 0.65$), the ensemble blends normalized rule scores with ML class probabilities:

$$S_{\text{blended}}(c) = w_{\text{rule}} \cdot \hat{S}_{\text{rule}}(c) + w_{\text{ml}} \cdot P_{\text{ml}}(c)$$

Where:
- $w_{\text{rule}} = 0.60$ (prioritizing rule determinism)
- $w_{\text{ml}} = 0.40$ (statistical augmentation)
- $\hat{S}_{\text{rule}}(c) = \frac{S_{\text{rule}}(c)}{\max_{k} S_{\text{rule}}(k)}$ (min-max normalized rule score)
- $P_{\text{ml}}(c)$ is the calibrated Logistic Regression probability for class $c$

The winning category is selected as:
$$c^* = \arg\max_{c} S_{\text{blended}}(c)$$

---

## 3. Core Guardrails & Decision Rules

1. **Rule Dominance Guardrail**:
   - If a command triggers a high-confidence rule ($C_{\text{rule}} \ge 0.65$), the rule engine's decision is returned immediately.
   - **Rationale**: Attack signatures such as `cat /etc/shadow` or `sudo -l` have unambiguous malicious intent. ML must never override deterministic certainty.
   - Tag: `classification_method = "rule-based"`, `_ensemble = "rule_dominant"`.

2. **Low-Confidence ML Override Protection**:
   - A weak or uncertain ML prediction is strictly prohibited from altering a rule-based category.
   - An ML category shift can only occur if:
     1. $P_{\text{ml}}(c^*) \ge 0.45$
     2. $C_{\text{rule}} < 0.55$
     3. $c^*$ is a recognized MITRE ATT&CK category in `CATEGORY_MAP`.
   - Otherwise, the deterministic rule is retained.
   - Tag: `_ensemble = "rule_retained_over_ml"`.

3. **ML Generalization on Novel / Obfuscated Commands**:
   - If rules find no pattern ($C_{\text{rule}} = 0.0$, `category = "unknown"`):
     - If $P_{\text{ml}}(\text{top}) \ge 0.28$ and exceeds the runner-up by a discriminative margin ($\ge 0.08$), the ML prediction is adopted.
     - Tag: `classification_method = "ml"`, `_ensemble = "ml_guided"`.
     - This allows the honeypot to detect novel attack variants (e.g., obscure lateral movement commands or custom exfiltration scripts) that lack static regex rules.

4. **Benign Linux Command Preservation**:
   - Benign commands (`uptime`, `date`, `echo hello`, `free -m`, `clear`, `ls`, `pwd`) produce no rule match and low ML probabilities for malicious classes.
   - They resolve to `unknown` with `is_uncertain = True` and low confidence, preventing false positive threat alerts.

5. **Ambiguity Detection**:
   - If the margin between the top two blended categories is less than $\Delta_{\text{margin}} = 0.06$, the command is flagged with `is_uncertain = True` and matched evidence annotates both candidate intents (e.g., distinguishing between discovery enumeration vs active reconnaissance).

6. **Deduplication via Bounded LRU Cache**:
   - Repeated commands within a session or automated attacker loop are served from an in-memory `OrderedDict` LRU cache (1,024 capacity).
   - Reduces repeated classification latency from ~1.6 ms down to **0.3 microseconds** ($\approx 3 \times 10^6$ ops/sec).

---

## 4. Pipeline Integration & Persistence

- **Live Execution Flow**:
  - `SimulatedShell` (`backend/honeypot/shell.py`) imports `ensemble_classifier` as its default attack classifier.
  - Chained commands (`cmd1 && cmd2`) are executed sequentially while the compound attack sequence is classified once as an atomic operation, eliminating redundant evaluations.
- **Data Persistence**:
  - `CommandRecord` in SQLite stores `attack_category`, `attack_label`, `classification_confidence`, `mitre_tactic_id`, `mitre_technique_ids`, `is_uncertain`, and `classification_method`.
- **API & Dashboard**:
  - `/api/v1/terminal/execute` and `/api/v1/classification/classify` return the extended schema including `classification_method`.
  - Streamlit dashboard displays method pills (`[RULE]`, `[ML]`, `[ENSEMBLE]`), confidence percentages, and method proportion analytics.
