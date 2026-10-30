import logging
import json
from typing import Dict, Any, Optional
from datetime import datetime, timezone

logger = logging.getLogger("honeypot")
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [%(name)s] %(message)s"
)


class HoneypotLogger:
    """
    Structured event logger for terminal sessions and commands.
    In-memory list is kept for quick inspection, with structured logs emitted.
    Easily migrates into SQLite in Phase 3.
    """
    def __init__(self):
        self.events = []

    def log_interaction(
        self,
        session_id: str,
        command: str,
        response_output: str,
        cwd: str,
        user: str,
        handled_by: str,
        exit_code: int = 0,
        metadata: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "session_id": session_id,
            "user": user,
            "cwd": cwd,
            "command": command,
            "response": response_output,
            "handled_by": handled_by,
            "exit_code": exit_code,
            "metadata": metadata or {}
        }
        self.events.append(event)
        logger.info(f"SESSION={session_id} USER={user} CWD={cwd} CMD='{command}' HANDLED_BY={handled_by} EXIT={exit_code}")
        return event

    def get_session_history(self, session_id: str):
        return [e for e in self.events if e["session_id"] == session_id]


audit_logger = HoneypotLogger()
