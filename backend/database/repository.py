from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, update, delete, func
from typing import Optional, List, Dict, Any
from datetime import datetime, timezone
import json

from backend.database.models import SessionRecord, CommandRecord, ProgressionRecord, IOCRecord, MitreEvidenceRecord, DeceptionEventRecord
from backend.database.connection import AsyncSessionLocal


def _loads_safe(raw: Optional[str], default: Any) -> Any:
    try:
        return json.loads(raw) if raw else default
    except (TypeError, ValueError):
        return default


class SQLiteRepository:
    """Async repository for short-term session and command persistence."""

    @staticmethod
    async def record_deception_trigger(session_id: str, strategy: str, trigger: str, path: str) -> None:
        async with AsyncSessionLocal() as db:
            result = await db.execute(select(DeceptionEventRecord).where(
                DeceptionEventRecord.session_id == session_id,
                DeceptionEventRecord.strategy == strategy,
                DeceptionEventRecord.decoy_path == path,
            ))
            if not result.scalars().first():
                db.add(DeceptionEventRecord(session_id=session_id, strategy=strategy,
                    trigger_command=trigger, decoy_path=path))
                await db.commit()

    @staticmethod
    async def record_deception_interaction(session_id: str, strategy: str, trigger: str, path: str, command: str) -> None:
        async with AsyncSessionLocal() as db:
            result = await db.execute(select(DeceptionEventRecord).where(
                DeceptionEventRecord.session_id == session_id,
                DeceptionEventRecord.strategy == strategy,
                DeceptionEventRecord.decoy_path == path,
            ))
            event = result.scalars().first()
            if event:
                event.interaction_command = command
                event.interacted_at = datetime.now(timezone.utc)
                commands = _loads_safe(event.interaction_commands_json, [])
                if command not in commands:
                    commands.append(command)
                event.interaction_commands_json = json.dumps(commands)
            else:
                db.add(DeceptionEventRecord(session_id=session_id, strategy=strategy,
                    trigger_command=trigger, decoy_path=path, interaction_command=command,
                    interaction_commands_json=json.dumps([command]), interacted_at=datetime.now(timezone.utc)))
            await db.commit()

    @staticmethod
    async def get_deception_analytics() -> List[Dict[str, Any]]:
        async with AsyncSessionLocal() as db:
            result = await db.execute(select(DeceptionEventRecord).order_by(DeceptionEventRecord.created_at.desc()))
            rows = result.scalars().all()
            return [{"session_id": r.session_id, "strategy": r.strategy, "trigger_command": r.trigger_command,
                     "decoy_path": r.decoy_path, "interaction_command": r.interaction_command,
                     "subsequent_commands": _loads_safe(r.interaction_commands_json, []),
                     "interacted": r.interacted_at is not None,
                     "decoy_response_seconds": max(0, int(((r.interacted_at or datetime.now(timezone.utc)) - r.created_at.replace(tzinfo=timezone.utc)).total_seconds())) if r.created_at else 0}
                    for r in rows]

    @staticmethod
    async def get_session_deception_events(session_id: str) -> List[Dict[str, str]]:
        async with AsyncSessionLocal() as db:
            result = await db.execute(select(DeceptionEventRecord).where(DeceptionEventRecord.session_id == session_id))
            return [{"strategy": r.strategy, "trigger": r.trigger_command, "decoy_path": r.decoy_path}
                    for r in result.scalars().all()]

    @staticmethod
    async def get_or_create_session(
        session_id: str,
        user: str = "admin",
        hostname: str = "ubuntu",
        cwd: str = "/home/admin",
        fs_state: Optional[str] = None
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
                    command_count=0,
                    fs_state=fs_state
                )
                db.add(session_rec)
                await db.commit()
                await db.refresh(session_rec)
            return session_rec

    @staticmethod
    async def get_session(session_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve a single session by session_id."""
        async with AsyncSessionLocal() as db:
            result = await db.execute(select(SessionRecord).where(SessionRecord.session_id == session_id))
            r = result.scalars().first()
            if not r:
                return None
            return {
                "session_id": r.session_id,
                "created_at": r.created_at.isoformat() if r.created_at else "",
                "last_active_at": r.last_active_at.isoformat() if r.last_active_at else "",
                "user": r.user,
                "hostname": r.hostname,
                "cwd": r.cwd,
                "command_count": r.command_count,
                "summary": r.summary,
                "fs_state": r.fs_state
            }

    @staticmethod
    async def get_session_metadata(session_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve session metadata without deserializing the large fs_state JSON blob."""
        async with AsyncSessionLocal() as db:
            result = await db.execute(
                select(
                    SessionRecord.session_id,
                    SessionRecord.created_at,
                    SessionRecord.last_active_at,
                    SessionRecord.user,
                    SessionRecord.hostname,
                    SessionRecord.cwd,
                    SessionRecord.command_count,
                    SessionRecord.summary,
                ).where(SessionRecord.session_id == session_id)
            )
            r = result.first()
            if not r:
                return None
            return {
                "session_id": r.session_id,
                "created_at": r.created_at.isoformat() if r.created_at else "",
                "last_active_at": r.last_active_at.isoformat() if r.last_active_at else "",
                "user": r.user,
                "hostname": r.hostname,
                "cwd": r.cwd,
                "command_count": r.command_count,
                "summary": r.summary,
            }

    @staticmethod
    async def record_command(
        session_id: str,
        command: str,
        response: str,
        cwd: str,
        exit_code: int = 0,
        handled_by: str = "deterministic",
        security_meta: Optional[Dict[str, Any]] = None,
        classification: Optional[Dict[str, Any]] = None,
        fs_state: Optional[str] = None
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
                classification_method=cls.get("classification_method") or "rule-based",
                mitre_tactic_id=cls.get("mitre_tactic_id"),
                mitre_technique_ids=",".join(cls.get("mitre_technique_ids", [])) or None,
                is_uncertain=cls.get("is_uncertain"),
            )
            db.add(cmd_rec)

            # Update session's last_active_at, command_count, cwd, and fs_state
            update_values = {
                "cwd": cwd,
                "last_active_at": datetime.now(timezone.utc),
                "command_count": SessionRecord.command_count + 1
            }
            if fs_state is not None:
                update_values["fs_state"] = fs_state

            await db.execute(
                update(SessionRecord)
                .where(SessionRecord.session_id == session_id)
                .values(**update_values)
            )
            await db.commit()
            return cmd_rec

    @staticmethod
    async def save_session_fs(session_id: str, fs_state: str, cwd: Optional[str] = None):
        """Persists the serialized virtual filesystem state for a session."""
        async with AsyncSessionLocal() as db:
            vals = {"fs_state": fs_state, "last_active_at": datetime.now(timezone.utc)}
            if cwd:
                vals["cwd"] = cwd
            await db.execute(
                update(SessionRecord)
                .where(SessionRecord.session_id == session_id)
                .values(**vals)
            )
            await db.commit()

    @staticmethod
    async def reset_session(
        session_id: str,
        user: str = "admin",
        hostname: str = "ubuntu",
        cwd: str = "/home/admin",
        fs_state: Optional[str] = None
    ):
        """
        Database-backed session reset.
        Clears all recorded command history for the session and resets counters,
        summary, working directory, and filesystem state.
        """
        async with AsyncSessionLocal() as db:
            # 1. Clear previous command history
            await db.execute(delete(CommandRecord).where(CommandRecord.session_id == session_id))

            # 2. Reset session record
            await db.execute(
                update(SessionRecord)
                .where(SessionRecord.session_id == session_id)
                .values(
                    user=user,
                    hostname=hostname,
                    cwd=cwd,
                    command_count=0,
                    summary=None,
                    fs_state=fs_state,
                    last_active_at=datetime.now(timezone.utc)
                )
            )
            await db.commit()

    @staticmethod
    async def list_sessions() -> List[Dict[str, Any]]:
        """Project only session metadata columns (skips large fs_state blobs)."""
        async with AsyncSessionLocal() as db:
            result = await db.execute(
                select(
                    SessionRecord.session_id,
                    SessionRecord.created_at,
                    SessionRecord.user,
                    SessionRecord.hostname,
                    SessionRecord.cwd,
                    SessionRecord.command_count,
                    SessionRecord.summary,
                ).order_by(SessionRecord.last_active_at.desc())
            )
            return [
                {
                    "session_id": r.session_id,
                    "created_at": r.created_at.isoformat() if r.created_at else "",
                    "user": r.user,
                    "hostname": r.hostname,
                    "cwd": r.cwd,
                    "command_count": r.command_count,
                    "summary": r.summary,
                }
                for r in result.all()
            ]

    @staticmethod
    async def get_recent_commands(limit: int = 60, max_response_chars: int = 320) -> List[Dict[str, Any]]:
        """Single indexed query returning the most recent commands across all sessions."""
        async with AsyncSessionLocal() as db:
            result = await db.execute(
                select(
                    CommandRecord.id,
                    CommandRecord.session_id,
                    CommandRecord.command,
                    func.substr(CommandRecord.response, 1, max_response_chars).label("response_preview"),
                    CommandRecord.cwd,
                    CommandRecord.exit_code,
                    CommandRecord.handled_by,
                    CommandRecord.is_injection,
                    CommandRecord.timestamp,
                    CommandRecord.attack_category,
                    CommandRecord.attack_label,
                    CommandRecord.classification_confidence,
                    CommandRecord.classification_method,
                    CommandRecord.mitre_tactic_id,
                    CommandRecord.mitre_technique_ids,
                    CommandRecord.is_uncertain,
                )
                .order_by(CommandRecord.timestamp.desc(), CommandRecord.id.desc())
                .limit(limit)
            )
            return [
                {
                    "id": c.id,
                    "session_id": c.session_id,
                    "command": c.command,
                    "response": c.response_preview or "",
                    "cwd": c.cwd,
                    "exit_code": c.exit_code,
                    "handled_by": c.handled_by,
                    "is_injection": bool(c.is_injection),
                    "timestamp": c.timestamp.isoformat() if c.timestamp else "",
                    "attack_category": c.attack_category,
                    "attack_label": c.attack_label,
                    "classification_confidence": c.classification_confidence,
                    "classification_method": c.classification_method or "rule-based",
                    "mitre_tactic_id": c.mitre_tactic_id,
                    "mitre_technique_ids": c.mitre_technique_ids or "",
                    "is_uncertain": c.is_uncertain,
                }
                for c in result.all()
            ]

    @staticmethod
    async def get_commands_for_sessions(
        session_ids: List[str],
        limit_per_session: int = 200,
        include_response: bool = False,
    ) -> Dict[str, List[Dict[str, Any]]]:
        """Batched fetch of commands for multiple sessions in ONE SQL query."""
        if not session_ids:
            return {}
        async with AsyncSessionLocal() as db:
            cols = [
                CommandRecord.id,
                CommandRecord.session_id,
                CommandRecord.command,
                CommandRecord.cwd,
                CommandRecord.exit_code,
                CommandRecord.handled_by,
                CommandRecord.is_injection,
                CommandRecord.timestamp,
                CommandRecord.attack_category,
                CommandRecord.attack_label,
                CommandRecord.classification_confidence,
                CommandRecord.classification_method,
                CommandRecord.mitre_tactic_id,
                CommandRecord.mitre_technique_ids,
                CommandRecord.is_uncertain,
            ]
            if include_response:
                cols.append(CommandRecord.response)

            result = await db.execute(
                select(*cols)
                .where(CommandRecord.session_id.in_(session_ids))
                .order_by(CommandRecord.session_id, CommandRecord.timestamp.asc(), CommandRecord.id.asc())
            )
            grouped: Dict[str, List[Dict[str, Any]]] = {sid: [] for sid in session_ids}
            for c in result.all():
                bucket = grouped.get(c.session_id)
                if bucket is None or len(bucket) >= limit_per_session:
                    continue
                row = {
                    "id": c.id,
                    "session_id": c.session_id,
                    "command": c.command,
                    "response": c.response if include_response else "",
                    "cwd": c.cwd,
                    "exit_code": c.exit_code,
                    "handled_by": c.handled_by,
                    "is_injection": bool(c.is_injection),
                    "timestamp": c.timestamp.isoformat() if c.timestamp else "",
                    "attack_category": c.attack_category,
                    "attack_label": c.attack_label,
                    "classification_confidence": c.classification_confidence,
                    "classification_method": c.classification_method or "rule-based",
                    "mitre_tactic_id": c.mitre_tactic_id,
                    "mitre_technique_ids": c.mitre_technique_ids or "",
                    "is_uncertain": c.is_uncertain,
                }
                bucket.append(row)
            return grouped

    @staticmethod
    async def get_filtered_commands_for_indicators(
        session_id: Optional[str] = None,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        limit_per_session: int = 200,
    ) -> List[tuple[str, List[Dict[str, Any]]]]:
        """
        Single-query batched fetch for /cti/indicators, ordered by session recency
        (matching list_sessions order) without reading command response bodies.
        """
        async with AsyncSessionLocal() as db:
            sess_q = select(SessionRecord.session_id).where(SessionRecord.command_count > 0)
            if session_id:
                sess_q = sess_q.where(SessionRecord.session_id == session_id)
            sess_q = sess_q.order_by(SessionRecord.last_active_at.desc())
            sess_rows = (await db.execute(sess_q)).all()
            ordered_sids = [r[0] for r in sess_rows]
            if not ordered_sids:
                return []

            cmd_q = select(
                CommandRecord.id,
                CommandRecord.session_id,
                CommandRecord.command,
                CommandRecord.timestamp,
                CommandRecord.attack_category,
                CommandRecord.attack_label,
                CommandRecord.classification_confidence,
                CommandRecord.mitre_tactic_id,
                CommandRecord.mitre_technique_ids,
                CommandRecord.is_injection,
            )
            if session_id:
                cmd_q = cmd_q.where(CommandRecord.session_id == session_id)
            if start_time is not None:
                start_naive = start_time.astimezone(timezone.utc).replace(tzinfo=None) if start_time.tzinfo else start_time
                cmd_q = cmd_q.where(CommandRecord.timestamp >= start_naive)
            if end_time is not None:
                end_naive = end_time.astimezone(timezone.utc).replace(tzinfo=None) if end_time.tzinfo else end_time
                cmd_q = cmd_q.where(CommandRecord.timestamp <= end_naive)

            cmd_q = cmd_q.order_by(CommandRecord.timestamp.asc(), CommandRecord.id.asc())
            cmd_rows = (await db.execute(cmd_q)).all()

            grouped: Dict[str, List[Dict[str, Any]]] = {}
            for c in cmd_rows:
                bucket = grouped.setdefault(c.session_id, [])
                if len(bucket) >= limit_per_session:
                    continue
                bucket.append({
                    "id": c.id,
                    "command": c.command,
                    "timestamp": c.timestamp.isoformat() if c.timestamp else "",
                    "attack_category": c.attack_category,
                    "attack_label": c.attack_label,
                    "classification_confidence": c.classification_confidence,
                    "mitre_tactic_id": c.mitre_tactic_id,
                    "mitre_technique_ids": c.mitre_technique_ids or "",
                    "is_injection": bool(c.is_injection),
                })

            return [(sid, grouped[sid]) for sid in ordered_sids if sid in grouped]

    @staticmethod
    async def get_dashboard_overview_data(recent_limit: int = 30) -> Dict[str, Any]:
        """
        Single-session aggregated query for the SOC Overview dashboard.
        Eliminates the 23-request frontend waterfall so KPIs, Attack Activity Volume,
        Attack Classification, and Recent Activity arrive simultaneously.
        """
        async with AsyncSessionLocal() as db:
            # 1. Total sessions & total commands analyzed
            totals_row = (
                await db.execute(
                    select(
                        func.count(SessionRecord.session_id),
                        func.coalesce(func.sum(SessionRecord.command_count), 0),
                    )
                )
            ).one()
            total_sessions = int(totals_row[0] or 0)
            total_commands = int(totals_row[1] or 0)

            # 2. Attack category distribution
            dist_rows = (
                await db.execute(
                    select(
                        CommandRecord.attack_category,
                        func.count(CommandRecord.id).label("count"),
                    )
                    .where(CommandRecord.attack_category.isnot(None))
                    .group_by(CommandRecord.attack_category)
                    .order_by(func.count(CommandRecord.id).desc())
                )
            ).all()
            distribution = [{"category": r[0], "count": int(r[1])} for r in dist_rows]

            # 3. Lightweight activity timeline points across all commands (no response/command text)
            timeline_rows = (
                await db.execute(
                    select(
                        CommandRecord.timestamp,
                        CommandRecord.attack_category,
                        CommandRecord.is_injection,
                    )
                    .where(CommandRecord.timestamp.isnot(None))
                    .order_by(CommandRecord.timestamp.asc())
                )
            ).all()
            activity_events = [
                {
                    "timestamp": r[0].isoformat() if r[0] else "",
                    "attack_category": r[1],
                    "is_injection": bool(r[2]),
                }
                for r in timeline_rows
            ]

            # 4. Recent sessions + latest command metadata in ONE batched query
            sess_rows = (
                await db.execute(
                    select(
                        SessionRecord.session_id,
                        SessionRecord.created_at,
                        SessionRecord.last_active_at,
                        SessionRecord.user,
                        SessionRecord.hostname,
                        SessionRecord.cwd,
                        SessionRecord.command_count,
                    )
                    .order_by(SessionRecord.last_active_at.desc())
                    .limit(recent_limit)
                )
            ).all()

            active_sids = [r.session_id for r in sess_rows if (r.command_count or 0) > 0]
            latest_by_sid: Dict[str, Dict[str, Any]] = {}
            critical_sids: set[str] = set()
            critical_cats = {"privilege_escalation", "exfiltration", "prompt_injection"}

            if active_sids:
                cmd_rows = (
                    await db.execute(
                        select(
                            CommandRecord.session_id,
                            CommandRecord.command,
                            CommandRecord.attack_category,
                            CommandRecord.attack_label,
                            CommandRecord.is_injection,
                            CommandRecord.timestamp,
                        )
                        .where(CommandRecord.session_id.in_(active_sids))
                        .order_by(CommandRecord.timestamp.desc(), CommandRecord.id.desc())
                    )
                ).all()
                for c in cmd_rows:
                    sid = c.session_id
                    cat_lower = (c.attack_category or "").lower()
                    if c.is_injection or cat_lower in critical_cats:
                        critical_sids.add(sid)
                    if sid not in latest_by_sid:
                        latest_by_sid[sid] = {
                            "command": c.command,
                            "attack_category": c.attack_category,
                            "attack_label": c.attack_label,
                            "is_injection": bool(c.is_injection),
                            "timestamp": c.timestamp.isoformat() if c.timestamp else "",
                        }

            recent_sessions = []
            for r in sess_rows:
                latest = latest_by_sid.get(r.session_id)
                recent_sessions.append(
                    {
                        "session_id": r.session_id,
                        "created_at": r.created_at.isoformat() if r.created_at else "",
                        "user": r.user,
                        "hostname": r.hostname,
                        "cwd": r.cwd,
                        "command_count": int(r.command_count or 0),
                        "latest_command": latest["command"] if latest else None,
                        "latest_category": latest["attack_category"] if latest else None,
                        "latest_category_label": latest["attack_label"] if latest else None,
                        "latest_is_injection": latest["is_injection"] if latest else False,
                        "latest_timestamp": (
                            latest["timestamp"]
                            if latest and latest["timestamp"]
                            else (r.created_at.isoformat() if r.created_at else "")
                        ),
                        "has_critical": r.session_id in critical_sids,
                    }
                )

            return {
                "total_sessions": total_sessions,
                "total_commands": total_commands,
                "distribution": distribution,
                "activity_events": activity_events,
                "recent_sessions": recent_sessions,
            }

    @staticmethod
    async def get_monitoring_snapshot_data(command_limit: int = 60) -> Dict[str, Any]:
        """Single-session fetch of sessions + most recent commands for Live Monitoring."""
        async with AsyncSessionLocal() as db:
            sess_rows = (
                await db.execute(
                    select(
                        SessionRecord.session_id,
                        SessionRecord.created_at,
                        SessionRecord.user,
                        SessionRecord.hostname,
                        SessionRecord.cwd,
                        SessionRecord.command_count,
                    ).order_by(SessionRecord.last_active_at.desc())
                )
            ).all()
            sessions = [
                {
                    "session_id": r.session_id,
                    "created_at": r.created_at.isoformat() if r.created_at else "",
                    "user": r.user,
                    "hostname": r.hostname,
                    "cwd": r.cwd,
                    "command_count": int(r.command_count or 0),
                }
                for r in sess_rows
            ]

            cmd_rows = (
                await db.execute(
                    select(
                        CommandRecord.id,
                        CommandRecord.session_id,
                        CommandRecord.command,
                        func.substr(CommandRecord.response, 1, 320).label("response_preview"),
                        CommandRecord.cwd,
                        CommandRecord.exit_code,
                        CommandRecord.handled_by,
                        CommandRecord.is_injection,
                        CommandRecord.timestamp,
                        CommandRecord.attack_category,
                        CommandRecord.attack_label,
                        CommandRecord.classification_confidence,
                        CommandRecord.classification_method,
                    )
                    .order_by(CommandRecord.timestamp.desc(), CommandRecord.id.desc())
                    .limit(command_limit)
                )
            ).all()
            recent_commands = [
                {
                    "id": c.id,
                    "session_id": c.session_id,
                    "command": c.command,
                    "response": c.response_preview or "",
                    "cwd": c.cwd,
                    "exit_code": c.exit_code,
                    "handled_by": c.handled_by,
                    "is_injection": bool(c.is_injection),
                    "timestamp": c.timestamp.isoformat() if c.timestamp else "",
                    "attack_category": c.attack_category,
                    "attack_label": c.attack_label,
                    "classification_confidence": c.classification_confidence,
                    "classification_method": c.classification_method or "rule-based",
                }
                for c in cmd_rows
            ]
            return {"sessions": sessions, "recent_commands": recent_commands}

    @staticmethod
    async def get_analytics_summary_data(top_sessions: int = 12, progressions_limit: int = 50) -> Dict[str, Any]:
        """Single-session batched query powering the Attack Analytics page."""
        async with AsyncSessionLocal() as db:
            dist_rows = (
                await db.execute(
                    select(
                        CommandRecord.attack_category,
                        func.count(CommandRecord.id).label("count"),
                    )
                    .where(CommandRecord.attack_category.isnot(None))
                    .group_by(CommandRecord.attack_category)
                    .order_by(func.count(CommandRecord.id).desc())
                )
            ).all()
            distribution = [{"category": r[0], "count": int(r[1])} for r in dist_rows]

            meth_rows = (
                await db.execute(
                    select(
                        CommandRecord.classification_method,
                        func.count(CommandRecord.id).label("count"),
                    )
                    .where(CommandRecord.classification_method.isnot(None))
                    .group_by(CommandRecord.classification_method)
                    .order_by(func.count(CommandRecord.id).desc())
                )
            ).all()
            methods = [{"method": r[0] or "rule-based", "count": int(r[1])} for r in meth_rows]

            prog_rows = (
                await db.execute(
                    select(ProgressionRecord)
                    .order_by(ProgressionRecord.updated_at.desc())
                    .limit(progressions_limit)
                )
            ).scalars().all()
            progressions = [
                {
                    "session_id": r.session_id,
                    "current_stage": r.current_stage,
                    "progression_level": r.progression_level,
                    "total_commands": r.total_commands,
                    "confidence": r.confidence,
                    "is_meaningful_attack_sequence": r.is_meaningful_attack_sequence,
                    "updated_at": r.updated_at.isoformat() if r.updated_at else "",
                }
                for r in prog_rows
            ]

            dec_rows = (
                await db.execute(
                    select(DeceptionEventRecord).order_by(DeceptionEventRecord.created_at.desc())
                )
            ).scalars().all()
            now_utc = datetime.now(timezone.utc)
            deception_events = [
                {
                    "session_id": r.session_id,
                    "strategy": r.strategy,
                    "trigger_command": r.trigger_command,
                    "decoy_path": r.decoy_path,
                    "interaction_command": r.interaction_command,
                    "subsequent_commands": _loads_safe(r.interaction_commands_json, []),
                    "interacted": r.interacted_at is not None,
                    "decoy_response_seconds": (
                        max(
                            0,
                            int(
                                (
                                    (
                                        r.interacted_at.replace(tzinfo=timezone.utc)
                                        if r.interacted_at and r.interacted_at.tzinfo is None
                                        else (r.interacted_at or now_utc)
                                    )
                                    - (
                                        r.created_at.replace(tzinfo=timezone.utc)
                                        if r.created_at.tzinfo is None
                                        else r.created_at
                                    )
                                ).total_seconds()
                            ),
                        )
                        if r.created_at
                        else 0
                    ),
                }
                for r in dec_rows
            ]

            sess_rows = (
                await db.execute(
                    select(
                        SessionRecord.session_id,
                        SessionRecord.created_at,
                        SessionRecord.user,
                        SessionRecord.hostname,
                        SessionRecord.cwd,
                        SessionRecord.command_count,
                    ).order_by(SessionRecord.last_active_at.desc())
                )
            ).all()
            sessions = [
                {
                    "session_id": r.session_id,
                    "created_at": r.created_at.isoformat() if r.created_at else "",
                    "user": r.user,
                    "hostname": r.hostname,
                    "cwd": r.cwd,
                    "command_count": int(r.command_count or 0),
                }
                for r in sess_rows
            ]

            active_sids = [s["session_id"] for s in sessions if s["command_count"] > 0][:top_sessions]
            commands_by_session: Dict[str, List[Dict[str, Any]]] = {sid: [] for sid in active_sids}
            if active_sids:
                cmd_rows = (
                    await db.execute(
                        select(
                            CommandRecord.id,
                            CommandRecord.session_id,
                            CommandRecord.command,
                            CommandRecord.timestamp,
                            CommandRecord.attack_category,
                            CommandRecord.attack_label,
                            CommandRecord.classification_confidence,
                            CommandRecord.mitre_tactic_id,
                            CommandRecord.mitre_technique_ids,
                            CommandRecord.is_injection,
                        )
                        .where(CommandRecord.session_id.in_(active_sids))
                        .order_by(CommandRecord.session_id, CommandRecord.timestamp.asc(), CommandRecord.id.asc())
                    )
                ).all()
                for c in cmd_rows:
                    bucket = commands_by_session.get(c.session_id)
                    if bucket is not None and len(bucket) < 200:
                        bucket.append({
                            "id": c.id,
                            "command": c.command,
                            "timestamp": c.timestamp.isoformat() if c.timestamp else "",
                            "attack_category": c.attack_category,
                            "attack_label": c.attack_label,
                            "classification_confidence": c.classification_confidence,
                            "mitre_tactic_id": c.mitre_tactic_id,
                            "mitre_technique_ids": c.mitre_technique_ids or "",
                            "is_injection": bool(c.is_injection),
                        })

            return {
                "distribution": distribution,
                "methods": methods,
                "progressions": progressions,
                "deception_events": deception_events,
                "sessions": sessions,
                "active_session_ids": active_sids,
                "commands_by_session": commands_by_session,
            }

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
                    "classification_method": c.classification_method or "rule-based",
                    "mitre_tactic_id": c.mitre_tactic_id,
                    "mitre_technique_ids": c.mitre_technique_ids or "",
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

    @staticmethod
    async def get_method_distribution() -> List[Dict[str, Any]]:
        """Returns per-method command counts across all sessions."""
        async with AsyncSessionLocal() as db:
            result = await db.execute(
                select(
                    CommandRecord.classification_method,
                    func.count(CommandRecord.id).label("count")
                )
                .where(CommandRecord.classification_method.isnot(None))
                .group_by(CommandRecord.classification_method)
                .order_by(func.count(CommandRecord.id).desc())
            )
            return [
                {"method": row[0] or "rule-based", "count": row[1]}
                for row in result.all()
            ]

    @staticmethod
    async def save_progression(session_id: str, data: Dict[str, Any]) -> ProgressionRecord:
        """Persists or updates session attack progression analysis."""
        def _parse_dt(val: Any) -> Optional[datetime]:
            if isinstance(val, datetime):
                return val
            if isinstance(val, str) and val:
                try:
                    return datetime.fromisoformat(val.replace("Z", "+00:00"))
                except Exception:
                    return None
            return None

        async with AsyncSessionLocal() as db:
            result = await db.execute(
                select(ProgressionRecord).where(ProgressionRecord.session_id == session_id)
            )
            rec = result.scalars().first()
            if not rec:
                rec = ProgressionRecord(session_id=session_id)
                db.add(rec)

            rec.first_observed_at = _parse_dt(data.get("first_observed_at"))
            rec.last_observed_at = _parse_dt(data.get("last_observed_at"))
            rec.total_commands = data.get("total_commands", 0)
            rec.current_stage = data.get("current_stage") or "unknown"
            rec.stages_json = json.dumps(data.get("stages", [])) if not isinstance(data.get("stages"), str) else data.get("stages")
            rec.techniques_json = json.dumps(data.get("techniques", [])) if not isinstance(data.get("techniques"), str) else data.get("techniques")
            rec.combinations_json = json.dumps(data.get("suspicious_combinations", [])) if not isinstance(data.get("suspicious_combinations"), str) else data.get("suspicious_combinations")
            rec.shifts_json = json.dumps(data.get("behavioural_shifts", [])) if not isinstance(data.get("behavioural_shifts"), str) else data.get("behavioural_shifts")
            rec.assessment_json = json.dumps(data.get("assessment", {})) if not isinstance(data.get("assessment"), str) else data.get("assessment")
            rec.progression_level = data.get("progression_level") or "No Activity"
            rec.confidence = float(data.get("confidence", 0.0))
            rec.is_meaningful_attack_sequence = bool(data.get("is_meaningful_attack_sequence", False))
            rec.updated_at = datetime.now(timezone.utc)

            await db.commit()
            await db.refresh(rec)
            return rec

    @staticmethod
    async def get_progression(session_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves attack progression record for a session."""
        async with AsyncSessionLocal() as db:
            result = await db.execute(
                select(ProgressionRecord).where(ProgressionRecord.session_id == session_id)
            )
            rec = result.scalars().first()
            if not rec:
                return None

            def _loads_safe(raw: Optional[str], default: Any) -> Any:
                if not raw:
                    return default
                try:
                    return json.loads(raw)
                except Exception:
                    return default

            return {
                "session_id": rec.session_id,
                "first_observed_at": rec.first_observed_at.isoformat() if rec.first_observed_at else "",
                "last_observed_at": rec.last_observed_at.isoformat() if rec.last_observed_at else "",
                "total_commands": rec.total_commands,
                "current_stage": rec.current_stage,
                "stages": _loads_safe(rec.stages_json, []),
                "techniques": _loads_safe(rec.techniques_json, []),
                "suspicious_combinations": _loads_safe(rec.combinations_json, []),
                "behavioural_shifts": _loads_safe(rec.shifts_json, []),
                "assessment": _loads_safe(rec.assessment_json, {}),
                "progression_level": rec.progression_level,
                "confidence": rec.confidence,
                "is_meaningful_attack_sequence": rec.is_meaningful_attack_sequence,
                "updated_at": rec.updated_at.isoformat() if rec.updated_at else ""
            }

    @staticmethod
    async def list_progressions(limit: int = 50) -> List[Dict[str, Any]]:
        """Lists recent progression records across sessions."""
        async with AsyncSessionLocal() as db:
            result = await db.execute(
                select(ProgressionRecord).order_by(ProgressionRecord.updated_at.desc()).limit(limit)
            )
            recs = result.scalars().all()
            return [
                {
                    "session_id": r.session_id,
                    "current_stage": r.current_stage,
                    "progression_level": r.progression_level,
                    "total_commands": r.total_commands,
                    "confidence": r.confidence,
                    "is_meaningful_attack_sequence": r.is_meaningful_attack_sequence,
                    "updated_at": r.updated_at.isoformat() if r.updated_at else ""
                }
                for r in recs
            ]

    # -------------------------------------------------------------------------
    # IOC methods
    # -------------------------------------------------------------------------

    @staticmethod
    async def save_ioc(ioc_data: Dict[str, Any]) -> IOCRecord:
        """Upsert an IOC by ioc_key (type:normalized_value)."""
        async with AsyncSessionLocal() as db:
            result = await db.execute(
                select(IOCRecord).where(IOCRecord.ioc_key == ioc_data["ioc_key"])
            )
            rec = result.scalars().first()
            now = datetime.now(timezone.utc)
            if rec:
                rec.last_seen = now
                sessions = _loads_safe(rec.source_sessions_json, [])
                if not sessions and rec.first_seen_session:
                    sessions = [rec.first_seen_session]
                session = ioc_data.get("first_seen_session")
                if session and session not in sessions:
                    sessions.append(session)
                rec.source_sessions_json = json.dumps(sessions)
                rec.source_session_count = max(1, len(sessions))
                rec.validation_status = ioc_data.get("validation_status", rec.validation_status)
                rec.scope = ioc_data.get("scope", rec.scope)
                rec.evidence_json = json.dumps(list(dict.fromkeys(
                    _loads_safe(rec.evidence_json, []) + ioc_data.get("evidence", [])
                ))[-20:])
                # Optionally update confidence if higher
                if ioc_data.get("confidence", 0.0) > rec.confidence:
                    rec.confidence = ioc_data["confidence"]
            else:
                rec = IOCRecord(
                    ioc_key=ioc_data["ioc_key"],
                    type=ioc_data["type"],
                    value=ioc_data["value"],
                    hash_type=ioc_data.get("hash_type"),
                    context=ioc_data.get("context"),
                    validation_status=ioc_data.get("validation_status", "unvalidated"),
                    scope=ioc_data.get("scope"),
                    is_inferred=ioc_data.get("is_inferred", False),
                    source_attribution=ioc_data.get("source_attribution", "command_observation"),
                    confidence=ioc_data.get("confidence", 0.0),
                    first_seen_session=ioc_data.get("first_seen_session"),
                    source_session_count=1,
                    source_sessions_json=json.dumps([ioc_data["first_seen_session"]] if ioc_data.get("first_seen_session") else []),
                    evidence_json=json.dumps(ioc_data.get("evidence", [])),
                    first_seen=now,
                    last_seen=now,
                    sample_command=ioc_data.get("sample_command"),
                )
                db.add(rec)
            await db.commit()
            await db.refresh(rec)
            return rec

    @staticmethod
    async def list_iocs(
        ioc_type: Optional[str] = None,
        session_id: Optional[str] = None,
        validation_status: Optional[str] = None,
        limit: int = 200,
    ) -> List[Dict[str, Any]]:
        """List IOC records with optional filters."""
        async with AsyncSessionLocal() as db:
            query = select(IOCRecord)
            if ioc_type:
                query = query.where(IOCRecord.type == ioc_type)
            if validation_status:
                query = query.where(IOCRecord.validation_status == validation_status)
            query = query.order_by(IOCRecord.last_seen.desc())
            result = await db.execute(query)
            recs = result.scalars().all()
            if session_id:
                recs = [
                    rec for rec in recs
                    if rec.first_seen_session == session_id
                    or session_id in _loads_safe(rec.source_sessions_json, [])
                ]
            recs = recs[:limit]
            return [
                {
                    "id": r.id,
                    "ioc_key": r.ioc_key,
                    "type": r.type,
                    "value": r.value,
                    "hash_type": r.hash_type,
                    "context": r.context,
                    "validation_status": r.validation_status,
                    "scope": r.scope,
                    "is_inferred": r.is_inferred,
                    "source_attribution": r.source_attribution,
                    "confidence": r.confidence,
                    "first_seen_session": r.first_seen_session,
                    "source_session_count": r.source_session_count,
                    "source_sessions": _loads_safe(r.source_sessions_json, []),
                    "evidence": _loads_safe(r.evidence_json, []),
                    "first_seen": r.first_seen.isoformat() if r.first_seen else "",
                    "last_seen": r.last_seen.isoformat() if r.last_seen else "",
                    "sample_command": r.sample_command,
                }
                for r in recs
            ]

    # -------------------------------------------------------------------------
    # MITRE evidence methods
    # -------------------------------------------------------------------------

    @staticmethod
    async def save_technique_evidence(session_id: str, techniques: List[Dict[str, Any]]) -> None:
        """Delete existing technique evidence for session and re-insert all."""
        async with AsyncSessionLocal() as db:
            await db.execute(
                delete(MitreEvidenceRecord).where(MitreEvidenceRecord.session_id == session_id)
            )
            now = datetime.now(timezone.utc)
            for t in techniques:
                rec = MitreEvidenceRecord(
                    session_id=session_id,
                    technique_id=t["technique_id"],
                    technique_name=t["technique_name"],
                    tactic_id=t["tactic_id"],
                    tactic_name=t["tactic_name"],
                    confidence=float(t.get("confidence", 0.0)),
                    mapping_source=t.get("mapping_source", "pattern_match"),
                    evidence_commands_json=json.dumps(list(dict.fromkeys(
                        t.get("evidence_commands", []) + t.get("context_evidence", [])
                    ))),
                    created_at=now,
                    updated_at=now,
                )
                db.add(rec)
            await db.commit()

    @staticmethod
    async def list_technique_evidence(
        session_id: Optional[str] = None,
        tactic_id: Optional[str] = None,
        technique_id: Optional[str] = None,
        limit: int = 200,
    ) -> List[Dict[str, Any]]:
        """List MITRE technique evidence records with optional filters."""
        async with AsyncSessionLocal() as db:
            query = select(MitreEvidenceRecord)
            if session_id:
                query = query.where(MitreEvidenceRecord.session_id == session_id)
            if tactic_id:
                query = query.where(MitreEvidenceRecord.tactic_id == tactic_id)
            if technique_id:
                query = query.where(MitreEvidenceRecord.technique_id == technique_id)
            query = query.order_by(MitreEvidenceRecord.updated_at.desc()).limit(limit)
            result = await db.execute(query)
            recs = result.scalars().all()
            return [
                {
                    "id": r.id,
                    "session_id": r.session_id,
                    "technique_id": r.technique_id,
                    "technique_name": r.technique_name,
                    "tactic_id": r.tactic_id,
                    "tactic_name": r.tactic_name,
                    "confidence": r.confidence,
                    "mapping_source": r.mapping_source,
                    "evidence_commands": json.loads(r.evidence_commands_json or "[]"),
                    "created_at": r.created_at.isoformat() if r.created_at else "",
                    "updated_at": r.updated_at.isoformat() if r.updated_at else "",
                }
                for r in recs
            ]


