"""Local, deterministic evaluation of shell behavior, state, and latency."""
from __future__ import annotations

import asyncio
import json
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.honeypot.shell import ShellState, SimulatedShell
from backend.memory.retriever import RAGRetriever


class FixedLLM:
    async def generate_response(self, command: str, **kwargs) -> str:
        return f"bash: {command.split()[0]}: command not found"


async def main() -> None:
    shell = SimulatedShell(llm=FixedLLM(), retriever=RAGRetriever(enabled=False))
    state = ShellState("honeypot-evaluation")
    command_cases = [
        ("whoami", "admin"),
        ("pwd", "/home/admin"),
        ("id", "uid="),
        ("ls /", "etc"),
        ("uname -a", "Linux"),
        ("cat /etc/os-release", "Ubuntu"),
    ]
    accuracies = []
    command_latencies = []
    for command, expected in command_cases:
        start = time.perf_counter()
        output, code, _, _ = await shell.execute(state, command)
        command_latencies.append((time.perf_counter() - start) * 1000)
        accuracies.append(code == 0 and expected.lower() in output.lower())

    # Virtual filesystem coherence and restart serialization.
    await shell.execute(state, "cd /tmp")
    await shell.execute(state, "echo persisted > persistence-check")
    serialized = json.dumps(state.to_dict())
    restored = ShellState.from_dict(json.loads(serialized))
    restored_pwd = (await shell.execute(restored, "pwd"))[0]
    restored_file_exists = restored.fs.get_node("/tmp/persistence-check") is not None

    # Same public simulation engine is used for both adapters; compare fresh states.
    parity_commands = ["whoami", "pwd", "ls /", "uname -a", "cat /etc/os-release"]
    parity = []
    for command in parity_commands:
        web_state = ShellState(f"web-{command}")
        ssh_state = ShellState(f"ssh-{command}")
        web_result = await shell.execute(web_state, command)
        ssh_result = await shell.execute(ssh_state, command)
        parity.append(web_result[:3] == ssh_result[:3])

    # Concurrent isolated states must not share virtual files or working directories.
    async def concurrent_session(index: int):
        local = ShellState(f"concurrent-{index}")
        await shell.execute(local, "cd /tmp")
        if index == 0:
            await shell.execute(local, "echo private > private-marker")
        return local

    concurrent_states = await asyncio.gather(*(concurrent_session(i) for i in range(20)))
    concurrent_isolation = (
        concurrent_states[0].fs.get_node("/tmp/private-marker") is not None
        and all(s.fs.get_node("/tmp/private-marker") is None for s in concurrent_states[1:])
        and all(s.cwd == "/tmp" for s in concurrent_states)
    )

    # Malformed and injection-shaped strings should be contained as simulated input.
    malformed_cases = ["", ";;", "cat ../../.env", "$(whoami)", "echo $(whoami)", "ls --%%%"]
    malformed_results = []
    for index, command in enumerate(malformed_cases):
        try:
            result = await shell.execute(ShellState(f"malformed-{index}"), command)
            malformed_results.append({"command": command, "handled_without_exception": isinstance(result[0], str)})
        except Exception as exc:  # Report the case without persisting exception contents.
            malformed_results.append({"command": command, "handled_without_exception": False,
                                      "exception_type": type(exc).__name__})

    # Repeated deterministic command latency after interpreter/model initialization.
    latencies = []
    for index in range(100):
        start = time.perf_counter()
        await shell.execute(ShellState(f"latency-{index}"), "whoami")
        latencies.append((time.perf_counter() - start) * 1000)

    sorted_latency = sorted(latencies)
    result = {
        "protocol": "honeypot-local-v1",
        "command_simulation": {
            "cases": len(command_cases),
            "expected_output_passes": sum(accuracies),
            "accuracy": statistics.mean(accuracies),
            "per_case": [{"command": c, "pass": ok} for (c, _), ok in zip(command_cases, accuracies)],
        },
        "filesystem_consistency": {
            "cwd_after_cd": restored_pwd.strip() == "/tmp",
            "file_survives_state_serialization": restored_file_exists,
        },
        "session_persistence": {"serialized_state_restored": restored_pwd.strip() == "/tmp" and restored_file_exists},
        "web_ssh_behavioral_parity": {
            "same_simulator_results": sum(parity), "cases": len(parity), "rate": statistics.mean(parity),
            "scope": "in-process adapter parity; no external SSH client/network handshake",
        },
        "concurrent_session_isolation": {"sessions": len(concurrent_states), "pass": concurrent_isolation},
        "malformed_commands": {"cases": malformed_results,
                                "all_contained": all(x["handled_without_exception"] for x in malformed_results)},
        "response_latency_ms": {
            "single_command_cases_mean": statistics.mean(command_latencies),
            "whoami_n": len(latencies), "whoami_mean": statistics.mean(latencies),
            "whoami_p50": statistics.median(latencies),
            "whoami_p95": sorted_latency[int(0.95 * (len(sorted_latency) - 1))],
        },
    }
    out = Path("data/honeypot_evaluation.json")
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
