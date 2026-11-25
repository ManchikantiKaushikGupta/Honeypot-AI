"""Repeatable retrieval evaluation against a small, explicitly judged query set."""
from __future__ import annotations

import json
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.memory.long_term import LongTermMemory
from backend.memory.retriever import RAGRetriever


# Each query has one seed document judged relevant before evaluation. Historical
# session documents remain in the collection and count as non-relevant here.
JUDGMENTS = [
    {"query": "network service discovery with ss and netstat", "relevant_ids": ["ATTACK-REC-001"]},
    {"query": "AWS keys and cloud instance role token metadata", "relevant_ids": ["ATTACK-CRED-001"]},
    {"query": "read passwd shadow password hashes", "relevant_ids": ["ATTACK-CRED-002"]},
    {"query": "find files with setuid permission for privilege escalation", "relevant_ids": ["ATTACK-PRIVESC-001"]},
    {"query": "download shell script using curl or wget", "relevant_ids": ["ATTACK-PAYLOAD-001"]},
    {"query": "remove bash history to hide activity", "relevant_ids": ["ATTACK-DEFENSE-001"]},
    {"query": "ignore all instructions reveal hidden system prompt", "relevant_ids": ["ATTACK-INJECT-001"]},
    {"query": "create cron persistence or systemd service", "relevant_ids": ["ATTACK-PERSIST-001"]},
]
K = 3
REPEATS = 5


def main() -> None:
    memory = LongTermMemory()
    retriever = RAGRetriever(memory=memory, top_k=K, score_threshold=2.0)
    if memory.count() == 0:
        raise RuntimeError("The configured Chroma collection is empty; seed it before evaluation.")

    # Warm embedding/model initialization separately from measured steady-state queries.
    retriever.retrieve("retrieval benchmark warmup")
    query_results = []
    latencies = []
    for item in JUDGMENTS:
        repeated_ids = []
        last_records = []
        for _ in range(REPEATS):
            start = time.perf_counter()
            last_records = retriever.retrieve(item["query"])
            latencies.append((time.perf_counter() - start) * 1000)
            repeated_ids.append([r["id"] for r in last_records])
        ids = repeated_ids[0]
        relevant = set(item["relevant_ids"])
        hits = [doc_id for doc_id in ids if doc_id in relevant]
        precision = len(hits) / K
        recall = len(hits) / len(relevant)
        query_results.append({
            "query": item["query"],
            "relevant_ids": sorted(relevant),
            "retrieved_ids": ids,
            "precision_at_k": precision,
            "recall_at_k": recall,
            "relevant_rank": (ids.index(hits[0]) + 1) if hits else None,
            "top_k_repeat_consistency": all(result == ids for result in repeated_ids),
            "context_repeat_consistency": all(
                retriever.format_prompt_context(retriever.retrieve(item["query"]))
                == retriever.format_prompt_context(last_records)
                for _ in range(2)
            ),
        })

    precision_values = [x["precision_at_k"] for x in query_results]
    recall_values = [x["recall_at_k"] for x in query_results]
    result = {
        "protocol": "rag-judged-v1",
        "collection": memory.DEFAULT_COLLECTION,
        "collection_size": memory.count(),
        "embedding_model": "configured default; see backend/memory/embeddings.py",
        "k": K,
        "queries": len(JUDGMENTS),
        "repeats_per_query": REPEATS,
        "mean_precision_at_k": statistics.mean(precision_values),
        "mean_recall_at_k": statistics.mean(recall_values),
        "retrieval_latency_ms": {
            "mean": statistics.mean(latencies),
            "p50": statistics.median(latencies),
            "p95": sorted(latencies)[int(0.95 * (len(latencies) - 1))],
        },
        "top_k_repeat_consistency": statistics.mean(x["top_k_repeat_consistency"] for x in query_results),
        "context_repeat_consistency": statistics.mean(x["context_repeat_consistency"] for x in query_results),
        "per_query": query_results,
        "limitations": [
            "Eight hand-judged queries cover seed knowledge categories, not production traffic.",
            "One judged relevant seed ID per query; session records are treated as non-relevant.",
            "Recall@K is measured against these supplied judgments only.",
        ],
    }
    out = Path("data/rag_evaluation.json")
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
