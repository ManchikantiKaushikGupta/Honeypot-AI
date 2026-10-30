from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, update, func
from typing import Optional, List, Dict, Any
from datetime import datetime, timezone
import json

from backend.database.models import SessionRecord, CommandRecord
from backend.database.connection import AsyncSessionLocal


class SQLiteRepository:
    """Async repository for short-term session and command persistence."""

    @staticmethod
    async def get_or_create_session(
        session_id: str,
        user: str = "admin",
        hostname: str = "ubuntu",
        cwd: str = "/home/admin"
    ) -> SessionRecord:
        async with AsyncSessionLocal() as db:
            result = await db.execute(select(SessionRecord).where(SessionRecord.session_id == session_id))
            session_rec = result.scalars().first()
            if not session_rec:
                session_rec = SessionRecord(
                    session_id=session_id,
                    user=user,
                    hostname=hostname,
                    cwd=cwd,
                    created_at=datetime.now(timezone.utc),
                    last_active_at=datetime.now(timezone.utc),
                    command_count=0
                )
                db.add(session_rec)
                await db.commit()
                await db.refresh(session_rec)
            return session_rec

    @staticmethod
    async def record_command(
        session_id: str,
        command: str,
        response: str,
        cwd: str,
        exit_code: int = 0,
        handled_by: str = "deterministic",
        security_meta: Optional[Dict[str, Any]] = None,
        classification: Optional[Dict[str, Any]] = None
    ) -> CommandRecord:
        sec = security_meta or {}
        is_injection = sec.get("is_injection", False)
        confidence = sec.get("confidence", 0.0)
        flags = ",".join(sec.get("flags", []))

        cls = classification or {}

        async with AsyncSessionLocal() as db:
            cmd_rec = CommandRecord(
                session_id=session_id,
                command=command,
                response=response,
                cwd=cwd,
                exit_code=exit_code,
                handled_by=handled_by,
                is_injection=is_injection,
                confidence=confidence,
                flags=flags,
                timestamp=datetime.now(timezone.utc),
                # Classification fields
                attack_category=cls.get("primary_category"),
                attack_label=cls.get("primary_label"),
                classification_confidence=cls.get("confidence"),
                mitre_tactic_id=cls.get("mitre_tactic_id"),
                mitre_technique_ids=",".join(cls.get("mitre_technique_ids", [])) or None,
                is_uncertain=cls.get("is_uncertain"),
            )
            db.add(cmd_rec)

            # Update session's last_active_at and command_count
            await db.execute(
                update(SessionRecord)
                .where(SessionRecord.session_id == session_id)
                .values(
                    cwd=cwd,
                    last_active_at=datetime.now(timezone.utc),
                    command_count=SessionRecord.command_count + 1
                )
            )
            await db.commit()
            await db.refresh(cmd_rec)
            return cmd_rec

    @staticmethod
    async def list_sessions() -> List[Dict[str, Any]]:
        async with AsyncSessionLocal() as db:
            result = await db.execute(select(SessionRecord).order_by(SessionRecord.last_active_at.desc()))
            records = result.scalars().all()
            return [
                {
                    "session_id": r.session_id,
                    "created_at": r.created_at.isoformat() if r.created_at else "",
                    "user": r.user,
                    "hostname": r.hostname,
                    "cwd": r.cwd,
                    "command_count": r.command_count,
                    "summary": r.summary
                }
                for r in records
            ]

    @staticmethod
    async def get_session_commands(session_id: str, limit: int = 50) -> List[Dict[str, Any]]:
        async with AsyncSessionLocal() as db:
            result = await db.execute(
                select(CommandRecord)
                .where(CommandRecord.session_id == session_id)
                .order_by(CommandRecord.timestamp.asc())
                .limit(limit)
            )
            commands = result.scalars().all()
            return [
                {
                    "id": c.id,
                    "command": c.command,
                    "response": c.response,
                    "cwd": c.cwd,
                    "exit_code": c.exit_code,
                    "handled_by": c.handled_by,
                    "is_injection": c.is_injection,
                    "timestamp": c.timestamp.isoformat() if c.timestamp else "",
                    "attack_category": c.attack_category,
                    "attack_label": c.attack_label,
                    "classification_confidence": c.classification_confidence,
                    "mitre_tactic_id": c.mitre_tactic_id,
                    "is_uncertain": c.is_uncertain,
                }
                for c in commands
            ]

    @staticmethod
    async def update_session_summary(session_id: str, summary: str):
        async with AsyncSessionLocal() as db:
            await db.execute(
                update(SessionRecord)
                .where(SessionRecord.session_id == session_id)
                .values(summary=summary)
            )
            await db.commit()

    @staticmethod
    async def get_category_distribution() -> List[Dict[str, Any]]:
        """Returns per-category command counts across all sessions."""
        async with AsyncSessionLocal() as db:
            result = await db.execute(
                select(
                    CommandRecord.attack_category,
                    func.count(CommandRecord.id).label("count")
                )
                .where(CommandRecord.attack_category.isnot(None))
                .group_by(CommandRecord.attack_category)
                .order_by(func.count(CommandRecord.id).desc())
            )
            return [
                {"category": row[0], "count": row[1]}
                for row in result.all()
            ]

