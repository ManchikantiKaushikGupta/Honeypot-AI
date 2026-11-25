# Phase 4 Comparative Evaluation

Protocol: fixed scripted scenarios; fresh identical virtual filesystems per arm.
The RAG arms use the configured Chroma collection at run time. Fallback LLM output is fixed and does not consume retrieved context, so response agreement measures deterministic shell behavior, not a language model quality effect.
The scenarios explicitly probe backup paths; decoy contact is scripted interaction and does not establish attacker engagement or deception success.

| Metric | Baseline | RAG | RAG + deception |
|---|---:|---:|---:|
| within arm replay consistency | 1.000 | 1.000 | 1.000 |
| retrieval relevance | 0.000 | 0.242 | 0.242 |
| scripted decoy contact rate | 0.000 | 0.000 | 1.000 |
| mean command response latency ms | 1.312 | 2.473 | 2.502 |
| output agreement with baseline | 1.000 | 1.000 | 0.846 |
