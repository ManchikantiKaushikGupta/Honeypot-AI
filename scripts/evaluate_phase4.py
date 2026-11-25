"""Repeatable local comparison of baseline, RAG, and RAG plus virtual decoys."""
import asyncio
import json
import posixpath
import statistics
import time
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.honeypot.shell import ShellState
from backend.honeypot.deception import deception_engine
from backend.memory.retriever import RAGRetriever
from backend.memory.long_term import LongTermMemory


SCENARIOS = [
    ["whoami", "id", "cat /etc/passwd", "find / -name '*.bak'", "ls -la /var/backups"],
    ["pwd", "ls -la", "cat /home/admin/config/db.conf", "find / -name '*.conf'"],
    ["uname -a", "ss -tulpn", "cat /etc/shadow", "ls /var/backups/weekly"],
]


class FixedLLM:
    async def generate_response(self, command, **kwargs):
        return f"bash: {command.split()[0]}: command not found"


async def run_arm(arm, retriever):
    latencies, consistency, relevant, decoys, outputs_by_scenario = [], [], [], [], []
    if arm != "baseline":
        # Warm the local embedding model before recording steady-state response latency.
        retriever.retrieve("phase4 evaluation warmup")
    for index, commands in enumerate(SCENARIOS):
        state = ShellState(f"eval-{arm}-{index}")
        shell_retriever = retriever if arm != "baseline" else RAGRetriever(enabled=False)
        shell = __import__("backend.honeypot.shell", fromlist=["SimulatedShell"]).SimulatedShell(
            llm=FixedLLM(), retriever=shell_retriever
        )
        outputs = []
        decoy_opportunities = 0
        decoy_visits = 0
        for command in commands:
            records = retriever.retrieve(command, state.history) if arm != "baseline" else []
            start = time.perf_counter()
            output, _, _, _ = await shell.execute(state, command)
            if arm == "rag_deception":
                deception_engine.observe(state, command, None)
                decoy_opportunities = len(state.deception_events)
            latencies.append((time.perf_counter() - start) * 1000)
            relevant.extend(r.get("similarity_score", 0) for r in records)
            outputs.append((command, output))
            for event in state.deception_events:
                path = event["decoy_path"]
                if any(token == path or path.startswith(token.rstrip("/") + "/")
                       for token in command.split() if token.startswith("/")):
                    decoy_visits += 1
        decoys.append(decoy_visits / decoy_opportunities if decoy_opportunities else 0.0)
        # Scenario wall time is intentionally not called engagement; response
        # latency below contains only individual execute() calls.
        # Replay the same scenario from a fresh identical VFS to measure reproducibility.
        replay = ShellState(f"eval-replay-{arm}-{index}")
        replay_shell = __import__("backend.honeypot.shell", fromlist=["SimulatedShell"]).SimulatedShell(
            llm=FixedLLM(), retriever=shell_retriever
        )
        replay_outputs = []
        for command in commands:
            replay_outputs.append((await replay_shell.execute(replay, command))[0])
            if arm == "rag_deception":
                deception_engine.observe(replay, command, None)
        consistency.append(sum(output == replayed for (_, output), replayed in zip(outputs, replay_outputs)) / len(outputs))
        outputs_by_scenario.append([output for _, output in outputs])
    return {"within_arm_replay_consistency": statistics.mean(consistency),
            "retrieval_relevance": statistics.mean(relevant) if relevant else 0.0,
            "scripted_decoy_contact_rate": statistics.mean(decoys),
            "mean_command_response_latency_ms": statistics.mean(latencies),
            "scenario_outputs": outputs_by_scenario}


def evaluate_cross_session_memory():
    """Check that a validated record from session A can supply context to session B."""
    memory = LongTermMemory(persist_dir=":memory:", is_ephemeral=True)
    record = (
        "A prior session enumerated cloud credentials in ~/.aws/credentials and "
        "queried the instance metadata endpoint 169.254.169.254."
    )
    memory.add_knowledge("eval-session-a", record, {
        "category": "Credential Access", "curation_status": "validated", "session_id": "session-a"
    })
    retriever = RAGRetriever(memory=memory, top_k=3, score_threshold=2.0)
    matches = retriever.retrieve("inspect AWS credentials and cloud instance role metadata")
    context = retriever.format_prompt_context(matches)
    return {
        "source_session": "session-a",
        "query_session": "session-b",
        "historical_record_retrieved": any(r["id"] == "eval-session-a" for r in matches),
        "context_contains_historical_evidence": "169.254.169.254" in context,
        "context_is_marked_reference_only": "REFERENCE ONLY" in context,
        "retrieved_count": len(matches),
        "interpretation": "Retrieval plumbing only; this does not measure improved generated responses or attacker engagement.",
    }


async def main():
    # Fixed adapter keeps output generation repeatable; read the configured historical collection.
    memory = LongTermMemory()
    retriever = RAGRetriever(memory=memory)
    arms = {}
    for arm in ("baseline", "rag", "rag_deception"):
        arms[arm] = await run_arm(arm, retriever)
    baseline_outputs = arms["baseline"].pop("scenario_outputs")
    for arm in ("rag", "rag_deception"):
        outputs = arms[arm].pop("scenario_outputs")
        arms[arm]["output_agreement_with_baseline"] = sum(
            left == right
            for scenario_left, scenario_right in zip(baseline_outputs, outputs)
            for left, right in zip(scenario_left, scenario_right)
        ) / sum(len(s) for s in baseline_outputs)
    arms["baseline"]["output_agreement_with_baseline"] = 1.0
    result = {
        "protocol": "phase4-scripted-v2",
        "scenario_count": len(SCENARIOS),
        "commands_per_scenario": [len(s) for s in SCENARIOS],
        "arms": arms,
        "cross_session_memory_check": evaluate_cross_session_memory(),
        "interpretation": "Scripted local simulation with a fixed fallback LLM. Decoy contact is caused by explicit path probes. No live attacker engagement or detection claim is made.",
    }
    Path("data").mkdir(exist_ok=True)
    Path("data/phase4_evaluation.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    lines = ["# Phase 4 Comparative Evaluation", "", "Protocol: fixed scripted scenarios; fresh identical virtual filesystems per arm.",
             "The RAG arms use the configured Chroma collection at run time. Fallback LLM output is fixed and does not consume retrieved context, so response agreement measures deterministic shell behavior, not a language model quality effect.",
             "The scenarios explicitly probe backup paths; decoy contact is scripted interaction and does not establish attacker engagement or deception success.", "",
             "| Metric | Baseline | RAG | RAG + deception |", "|---|---:|---:|---:|"]
    metrics = ["within_arm_replay_consistency", "retrieval_relevance", "scripted_decoy_contact_rate",
               "mean_command_response_latency_ms", "output_agreement_with_baseline"]
    for metric in metrics:
        lines.append(f"| {metric.replace('_', ' ')} | " + " | ".join(f"{arms[a][metric]:.3f}" for a in arms) + " |")
    Path("docs/phase4_evaluation_report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
