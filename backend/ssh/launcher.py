"""
SSH server launcher - can be run standalone or alongside FastAPI.

Standalone usage:
    python -m backend.ssh.launcher

With FastAPI (in a thread):
    from backend.ssh.launcher import launch_ssh_background
    launch_ssh_background()
"""
from __future__ import annotations

import asyncio
import logging
import os
import threading
from typing import Optional

logger = logging.getLogger("honeypot.ssh.launcher")

SSH_PORT = int(os.getenv("SSH_PORT", "2222"))
SSH_HOST = os.getenv("SSH_HOST", "0.0.0.0")


def _run_ssh_event_loop() -> None:
    """Run the SSH server in its own asyncio event loop (for thread usage)."""
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        from backend.ssh.server import start_ssh_server
        loop.run_until_complete(start_ssh_server(host=SSH_HOST, port=SSH_PORT))
    except Exception as e:
        logger.error(f"SSH server thread exited with error: {e}")
    finally:
        loop.close()


def launch_ssh_background() -> Optional[threading.Thread]:
    """
    Launch the SSH honeypot server in a background daemon thread.

    Safe to call from within an existing asyncio event loop (e.g., FastAPI).
    Returns the thread object, or None if asyncssh is unavailable.
    """
    try:
        import asyncssh  # noqa: F401
    except ImportError:
        logger.warning("asyncssh not installed; SSH server not started.")
        return None

    thread = threading.Thread(
        target=_run_ssh_event_loop,
        name="ssh-honeypot",
        daemon=True,
    )
    thread.start()
    logger.info(f"SSH honeypot background thread started (port {SSH_PORT})")
    return thread


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(name)s %(levelname)s: %(message)s",
    )
    asyncio.run(
        __import__("backend.ssh.server", fromlist=["start_ssh_server"]).start_ssh_server()
    )
