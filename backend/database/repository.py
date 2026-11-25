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
            await db.refresh(cmd_rec)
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


