import uuid
import logging
from typing import Dict, Optional, List
from datetime import datetime, timezone
from backend.honeypot.shell import ShellState, SimulatedShell
from backend.honeypot.filesystem import VirtualFileSystem
from backend.config import settings
from backend.database.repository import SQLiteRepository

logger = logging.getLogger("honeypot.session")


class SessionManager:
    """Manages active terminal sessions and their isolated virtual states with SQLite backing."""
    def __init__(self):
        self._sessions: Dict[str, ShellState] = {}
        self._session_created_at: Dict[str, str] = {}
        self.shell = SimulatedShell()

    async def get_or_create_session(self, session_id: Optional[str] = None) -> ShellState:
        """
        Retrieves existing in-memory session, restores persisted session from SQLite
        if existing session_id is provided, or creates a brand new session.
        """
        if session_id and session_id in self._sessions:
            return self._sessions[session_id]

        if session_id:
            # Check SQLite if session previously existed before backend restart
            db_session = await SQLiteRepository.get_session(session_id)
            if db_session:
                state = ShellState(
                    session_id=session_id,
                    user=db_session.get("user") or settings.simulated_user,
                    hostname=db_session.get("hostname") or settings.simulated_hostname,
                    home_dir=settings.simulated_home_dir
                )
                state.cwd = db_session.get("cwd") or state.home_dir

                # Restore virtual filesystem if persisted
                fs_state_raw = db_session.get("fs_state")
                if fs_state_raw:
                    try:
                        state.fs = VirtualFileSystem.from_json(fs_state_raw)
                    except Exception as e:
                        logger.warning(f"Failed to restore VirtualFileSystem for {session_id}: {e}")

                # Restore command history from SQLite
                cmds = await SQLiteRepository.get_session_commands(session_id, limit=100)
                state.history = [{"command": c["command"], "output": c["response"]} for c in cmds]
                state.deception_events = await SQLiteRepository.get_session_deception_events(session_id)

                self._sessions[session_id] = state
                self._session_created_at[session_id] = db_session.get("created_at") or datetime.now(timezone.utc).isoformat()
                return state

        # Create new session if not found in memory or database
        sid = session_id or str(uuid.uuid4())[:8]
        state = ShellState(
            session_id=sid,
            user=settings.simulated_user,
            hostname=settings.simulated_hostname,
            home_dir=settings.simulated_home_dir
        )
        self._sessions[sid] = state
        self._session_created_at[sid] = datetime.now(timezone.utc).isoformat()

        # Persist to SQLite with initial filesystem
        await SQLiteRepository.get_or_create_session(
            session_id=sid,
            user=state.user,
            hostname=state.hostname,
            cwd=state.cwd,
            fs_state=state.fs.to_json()
        )
        return state

    def get_session(self, session_id: str) -> Optional[ShellState]:
        return self._sessions.get(session_id)

    async def list_sessions(self) -> List[Dict]:
        """Returns sessions persisted in SQLite."""
        return await SQLiteRepository.list_sessions()

    async def reset_session(self, session_id: str) -> ShellState:
        """
        Database-backed session reset.
        Clears command history in SQLite, resets command counters and summary,
        restores a clean VirtualFileSystem default tree, and updates in-memory state.
        """
        sid = session_id
        state = ShellState(
            session_id=sid,
            user=settings.simulated_user,
            hostname=settings.simulated_hostname,
            home_dir=settings.simulated_home_dir
        )
        self._sessions[sid] = state
        self._session_created_at[sid] = datetime.now(timezone.utc).isoformat()

        # Perform database-backed reset
        await SQLiteRepository.reset_session(
            session_id=sid,
            user=state.user,
            hostname=state.hostname,
            cwd=state.cwd,
            fs_state=state.fs.to_json()
        )
        return state

    async def save_session(self, state: ShellState):
        """Saves current shell state (filesystem and working directory) to SQLite."""
        await SQLiteRepository.save_session_fs(
            session_id=state.session_id,
            fs_state=state.fs.to_json(),
            cwd=state.cwd
        )

    def count(self) -> int:
        return len(self._sessions)


session_manager = SessionManager()
