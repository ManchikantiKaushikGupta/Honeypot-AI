#!/usr/bin/env python3
"""
Interactive Terminal CLI for Self-Evolving AI Honeypot.

Allows running the AI honeypot directly inside any standard terminal
(PowerShell, CMD, bash, zsh) without requiring Streamlit or a browser.
"""

import sys
import uuid
import asyncio

# Ensure UTF-8 output encoding across Windows consoles
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

from backend.config import settings
from backend.database.connection import init_db
from backend.database.repository import SQLiteRepository
from backend.honeypot.shell import SimulatedShell, ShellState
from backend.memory.long_term import long_term_memory
from backend.memory.curated_seed import seed_default_knowledge

# ANSI color codes
RESET = "\033[0m"
BOLD = "\033[1m"
GREEN = "\033[92m"
BLUE = "\033[94m"
CYAN = "\033[96m"
YELLOW = "\033[93m"
RED = "\033[91m"
MAGENTA = "\033[95m"
DIM = "\033[2m"

BANNER = f"""{CYAN}{BOLD}======================================================================
  [*] Self-Evolving AI Honeypot - Interactive Terminal Mode
  Zero Host Execution | VFS + LM Studio Fallback + RAG + CTI Engine
======================================================================{RESET}
Welcome to Ubuntu 22.04.4 LTS (GNU/Linux 5.15.0-105-generic x86_64)
 * Documentation:  https://help.ubuntu.com
 * Management:     https://landscape.canonical.com
 * Support:        https://ubuntu.com/pro

Last login: Fri Oct 30 11:20:00 2026 from 192.168.1.105
{DIM}Type 'exit' or 'quit' to leave. Type 'clear' to clear the screen.{RESET}
"""


def format_security_badge(handled_by: str, security_meta: dict) -> str:
    """Format a clean security & classification telemetry line."""
    badges = []

    # Handled by
    if handled_by == "llm":
        badges.append(f"{MAGENTA}[ENGINE: LLM (LM Studio)]{RESET}")
    else:
        badges.append(f"{BLUE}[ENGINE: DETERMINISTIC VFS]{RESET}")

    # Injection
    if security_meta.get("is_injection"):
        badges.append(f"{RED}{BOLD}[! PROMPT INJECTION DETECTED]{RESET}")

    # RAG knowledge
    if security_meta.get("retrieved_knowledge"):
        badges.append(f"{YELLOW}[RAG INFORMED]{RESET}")

    # Classification & MITRE
    cls_data = security_meta.get("classification") or {}
    category = cls_data.get("category")
    technique_id = cls_data.get("technique_id")
    confidence = cls_data.get("confidence")

    if category and category != "unknown":
        cat_str = f"CATEGORY: {category.upper()}"
        if technique_id:
            cat_str += f" ({technique_id})"
        if confidence:
            cat_str += f" [{confidence:.0%}]"
        badges.append(f"{GREEN}[{cat_str}]{RESET}")

    return " ".join(badges)


async def main():
    # 1. Initialize databases and long-term memory
    print(f"{DIM}Initializing database and vector memory...{RESET}", end="\r")
    await init_db()
    seed_default_knowledge(long_term_memory)
    print(" " * 60, end="\r")  # clear line

    # 2. Setup shell session
    session_id = str(uuid.uuid4())[:8]
    shell = SimulatedShell()
    state = ShellState(
        session_id=session_id,
        user=settings.simulated_user,
        hostname=settings.simulated_hostname,
        home_dir=settings.simulated_home_dir,
    )
    await SQLiteRepository.get_or_create_session(
        session_id=session_id,
        user=state.user,
        hostname=state.hostname,
        cwd=state.cwd
    )

    print(BANNER)

    # 3. Main REPL loop
    while True:
        try:
            prompt_str = f"{GREEN}{BOLD}{state.get_prompt()}{RESET}"
            user_input = input(prompt_str).strip()
        except (KeyboardInterrupt, EOFError):
            print(f"\n{YELLOW}Session ended.{RESET}")
            break

        if not user_input:
            continue

        if user_input.lower() in ("exit", "quit", "logout"):
            print("logout\nConnection closed.")
            break

        if user_input.lower() == "clear":
            print("\033[H\033[2J", end="")
            continue

        # Execute in simulated shell
        output, exit_code, handled_by, security_meta = await shell.execute(state, user_input)

        # Persist to SQLite
        try:
            await SQLiteRepository.record_command(
                session_id=session_id,
                command=user_input,
                response=output,
                cwd=state.cwd,
                exit_code=exit_code,
                handled_by=handled_by,
                security_meta=security_meta,
                classification=security_meta.get("classification")
            )
        except Exception as db_err:
            pass

        # Print command output if any
        if output:
            print(output)

        # Print security telemetry line
        telemetry = format_security_badge(handled_by, security_meta)
        if telemetry:
            print(f"{DIM}── Telemetry: {telemetry}{RESET}\n")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)
