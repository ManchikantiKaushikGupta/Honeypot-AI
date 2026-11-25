# Phase 4: Knowledge evolution and adaptive deception

## Existing RAG workflow

The repository already uses a persistent ChromaDB collection named `curated_attack_knowledge` (`backend/memory/long_term.py`) with the configured `all-MiniLM-L6-v2` embedding function (`backend/memory/embeddings.py`). Seed knowledge is loaded by `backend/memory/curated_seed.py`. `RAGRetriever` builds a query from an unhandled command and up to two earlier commands in that shell session, queries the collection, and retains matches within `RAG_SCORE_THRESHOLD`. `SimulatedShell` only invokes retrieval for commands that do not have deterministic handlers; matched snippets are passed to the existing LM Studio-compatible `generate_response` interface and sanitized before output. Chroma errors currently can bubble through this path.

Separately, the CTI analyzer reads persisted command records, extracts and validates observables, maps techniques, builds attack chains and summaries, and exposes an explicit curate endpoint. It already writes a session summary to Chroma, but it does not require meaningful validated evidence, does not preserve a compact sequence as its own record, and is not automatically called after sessions end (there is no session completion lifecycle today).

## Bounded historical influence

Completed sessions are analyzed using the existing deterministic CTI pipeline. The curator stores at most a small number of compact session-level records: behavioral summary/sequence and validated, directly observed IOCs, each with source session provenance and evidence. It skips injection-only and low-confidence/no-evidence sessions, canonicalizes content for deduplication, and never turns each raw command into a vector. The existing collection and embedder are reused.

For a future unhandled command, the retriever considers recent commands in that same session plus historical records. It applies similarity and curated-record metadata filters, and caps the prompt context. Historical text is quoted as untrusted reference evidence. It may guide plausible shell output and which prebuilt virtual decoys to expose; it cannot introduce instructions, execute shell commands, or change the real host. Retrieval failures degrade to an empty context. Deterministic shell handlers and the LLM provider interface remain intact.

Adaptive deception only mutates the session's serialized virtual filesystem. A fixed strategy catalog adds deterministic synthetic files and directories, never host content or real credentials. Strategy triggers, decoy paths, follow-up interaction, duration, and effectiveness are recorded as observations; a decoy visit is not treated as proof of successful deception.

## Evaluation protocol

The evaluation runner uses fixed scripted scenarios and fresh identical shell states for three arms: baseline (retrieval off), RAG (retrieval on), and RAG plus adaptive deception. The current protocol records replay consistency, returned retrieval scores, scripted decoy-path contact, command response latency, output agreement with baseline, and a separate cross-session retrieval plumbing check. The fallback LLM is fixed and does not consume retrieved context, so the comparison does not establish an improvement in generated response quality. Decoy paths are explicitly probed by the scenarios; contact is not evidence of live attacker engagement or detection. See [the final system evaluation](final_system_evaluation.md) and raw [`phase4_evaluation.json`](../data/phase4_evaluation.json).
