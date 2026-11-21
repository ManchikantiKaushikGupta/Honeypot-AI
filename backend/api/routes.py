from fastapi import APIRouter, HTTPException, Depends
from datetime import datetime, timezone
from typing import List, Dict, Any
from fastapi import Query

from backend.api.schemas import (
    CommandRequest, TerminalResponse, SessionInfo, HealthResponse,
    SecurityCheckResult, ClassificationResult,
    KnowledgeItemRequest, KnowledgeItemResponse, RetrieveRequest, RetrieveResponse, RetrieveMatch,
    ClassifyRequest, CategoryInfo, CategoryDistributionItem, MethodDistributionItem,
    CTIReportResponse, IndicatorResponse, AttackProgressionResponse
)
from backend.honeypot.session import session_manager
from backend.llm.client import llm_client
from backend.config import settings
from backend.database.repository import SQLiteRepository
from backend.memory.long_term import long_term_memory
from backend.memory.retriever import rag_retriever
from backend.classification.ensemble import ensemble_classifier as attack_classifier
from backend.classification.categories import CATEGORIES
from backend.cti.analyzer import session_cti_analyzer
from backend.cti.extractor import indicator_extractor
from backend.cti.progression_analyzer import progression_analyzer
from backend.cti.mitre_mapper import mitre_mapper
from backend.api.auth import verify_admin_key

router = APIRouter()


@router.post("/terminal/execute", response_model=TerminalResponse)
async def execute_command(req: CommandRequest):
    """
    Primary endpoint accepting shell commands.
    Applies security layer, executes command deterministically or via enriched simulation,
    and persists interactions into SQLite short-term memory.
    """
    if req.command is None:
        raise HTTPException(status_code=400, detail="Command cannot be null")

    session = await session_manager.get_or_create_session(req.session_id)
    output, exit_code, handled_by, security_meta = await session_manager.shell.execute(session, req.command)

    # Extract classification from security_meta (set by shell.execute Phase 5)
    classification = security_meta.pop("classification", None)

    # Persist to SQLite (with classification and updated filesystem state)
    await SQLiteRepository.record_command(
        session_id=session.session_id,
        command=req.command,
        response=output,
        cwd=session.cwd,
        exit_code=exit_code,
        handled_by=handled_by,
        security_meta=security_meta,
        classification=classification,
        fs_state=session.fs.to_json()
    )

    return TerminalResponse(
        session_id=session.session_id,
        command=req.command,
        output=output,
        cwd=session.cwd,
        user=session.user,
        hostname=session.hostname,
        prompt=session.get_prompt(),
        exit_code=exit_code,
        handled_by=handled_by,
        security=SecurityCheckResult(**security_meta),
        classification=classification
    )


@router.get("/sessions", response_model=List[SessionInfo], dependencies=[Depends(verify_admin_key)])
async def list_sessions():
    """Returns active session metadata persisted in SQLite."""
    raw = await session_manager.list_sessions()
    return [
        SessionInfo(
            session_id=s["session_id"],
            created_at=s["created_at"],
            user=s["user"],
            hostname=s["hostname"],
            cwd=s["cwd"],
            command_count=s["command_count"]
        )
        for s in raw
    ]


@router.get("/sessions/{session_id}/commands", dependencies=[Depends(verify_admin_key)])
async def get_session_commands(session_id: str):
    """Retrieves command history for a session from SQLite."""
    return await SQLiteRepository.get_session_commands(session_id)


@router.post("/sessions/{session_id}/reset", dependencies=[Depends(verify_admin_key)])
async def reset_session(session_id: str):
    """Resets the virtual filesystem and state for a specific session."""
    await session_manager.reset_session(session_id)
    return {"status": "reset", "session_id": session_id}


@router.get("/health", response_model=HealthResponse)
async def health_check():
    """System health check and LM Studio connectivity status."""
    is_llm_connected = await llm_client.check_health()
    mem_count = long_term_memory.count()
    return HealthResponse(
        status="healthy",
        timestamp=datetime.now(timezone.utc).isoformat(),
        llm_connected=is_llm_connected,
        llm_model=settings.lm_studio_model,
        active_sessions=session_manager.count(),
        long_term_memory_records=mem_count
    )


@router.get("/memory/knowledge", response_model=List[KnowledgeItemResponse], dependencies=[Depends(verify_admin_key)])
async def list_curated_knowledge(limit: int = 50):
    """Lists curated attack knowledge records stored in ChromaDB."""
    records = long_term_memory.list_knowledge(limit=limit)
    return [
        KnowledgeItemResponse(
            id=r["id"],
            document=r["document"],
            metadata=r["metadata"]
        )
        for r in records
    ]


@router.post("/memory/knowledge", response_model=KnowledgeItemResponse, dependencies=[Depends(verify_admin_key)])
async def add_curated_knowledge(item: KnowledgeItemRequest):
    """Adds or updates a curated knowledge record in ChromaDB long-term memory."""
    long_term_memory.add_knowledge(
        doc_id=item.id,
        document=item.document,
        metadata=item.metadata
    )
    saved = long_term_memory.get_knowledge(item.id)
    if not saved:
        raise HTTPException(status_code=500, detail="Failed to persist knowledge record")
    return KnowledgeItemResponse(
        id=saved["id"],
        document=saved["document"],
        metadata=saved["metadata"]
    )


@router.post("/memory/retrieve", response_model=RetrieveResponse, dependencies=[Depends(verify_admin_key)])
async def test_retrieval(req: RetrieveRequest):
    """Tests semantic retrieval and prompt context formatting for a command or query."""
    matches = rag_retriever.retrieve(
        command=req.query,
        top_k=req.top_k,
        score_threshold=req.score_threshold
    )
    formatted = rag_retriever.format_prompt_context(matches)
    parsed_matches = [
        RetrieveMatch(
            id=m["id"],
            document=m["document"],
            metadata=m.get("metadata", {}),
            distance=m["distance"],
            similarity_score=m["similarity_score"]
        )
        for m in matches
    ]
    return RetrieveResponse(
        query=req.query,
        matches=parsed_matches,
        formatted_context=formatted
    )


@router.post("/classification/classify", response_model=ClassificationResult)
async def classify_command(req: ClassifyRequest):
    """Classifies an individual command and returns matched attack category, MITRE mappings, and confidence."""
    result = attack_classifier.classify(req.command)
    return ClassificationResult(
        primary_category=result.primary_category,
        primary_label=result.primary_label,
        confidence=result.confidence,
        matched_evidence=result.matched_evidence,
        secondary_categories=result.secondary_categories,
        mitre_tactic_id=result.mitre_tactic_id,
        mitre_tactic_name=result.mitre_tactic_name,
        mitre_technique_ids=result.mitre_technique_ids,
        is_uncertain=result.is_uncertain,
        classification_method=result.classification_method
    )


@router.get("/classification/categories", response_model=List[CategoryInfo])
async def list_categories():
    """Lists all attack categories recognized by the classifier and their MITRE mappings."""
    return [
        CategoryInfo(
            key=c.key,
            label=c.label,
            mitre_tactic_id=c.mitre_tactic_id,
            mitre_tactic_name=c.mitre_tactic_name,
            mitre_technique_ids=list(c.mitre_technique_ids)
        )
        for c in CATEGORIES
    ]


@router.get("/classification/distribution", response_model=List[CategoryDistributionItem], dependencies=[Depends(verify_admin_key)])
async def get_classification_distribution():
    """Retrieves attack category frequency distribution across all recorded session commands."""
    rows = await SQLiteRepository.get_category_distribution()
    return [
        CategoryDistributionItem(category=r["category"], count=r["count"])
        for r in rows
    ]


@router.get("/classification/methods", response_model=List[MethodDistributionItem], dependencies=[Depends(verify_admin_key)])
async def get_classification_methods_distribution():
    """Retrieves distribution of classification methods (rule-based, ml, ensemble) used across commands."""
    rows = await SQLiteRepository.get_method_distribution()
    return [
        MethodDistributionItem(method=r["method"], count=r["count"])
        for r in rows
    ]


@router.get("/cti/session/{session_id}", response_model=CTIReportResponse, dependencies=[Depends(verify_admin_key)])
async def get_session_cti(session_id: str):
    """Generates a structured CTI report for a given session."""
    report = await session_cti_analyzer.analyze_session(session_id)
    return CTIReportResponse(**report.to_dict())


@router.post("/cti/session/{session_id}/curate", response_model=Dict[str, Any], dependencies=[Depends(verify_admin_key)])
async def curate_session_cti(session_id: str):
    """
    Curates intelligence from a session and stores it into long-term memory (ChromaDB)
    and updates SQLite session summary.
    """
    res = await session_cti_analyzer.curate_session_intelligence(session_id)
    if not res:
        raise HTTPException(status_code=404, detail=f"No activity found for session {session_id}")
    return res


@router.get("/cti/techniques", response_model=List[Dict[str, str]], dependencies=[Depends(verify_admin_key)])
async def list_cti_techniques():
    """List only techniques present in the local, MITRE-referenced rule set."""
    return mitre_mapper.list_techniques()


@router.get("/cti/indicators", response_model=List[IndicatorResponse], dependencies=[Depends(verify_admin_key)])
async def list_recent_indicators(
    limit: int = Query(default=100, ge=1, le=1000),
    ioc_type: str | None = None,
    attack_category: str | None = None,
    technique_id: str | None = None,
    session_id: str | None = None,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
    validation_status: str | None = None,
):
    """Extract and filter observed IOCs. Existing no-filter calls remain valid."""
    sessions = await SQLiteRepository.list_sessions()
    all_indicators: List[IndicatorResponse] = []
    seen = set()

    selected = [s for s in sessions if not session_id or s["session_id"] == session_id]
    for s in selected:
        cmds = await SQLiteRepository.get_session_commands(s["session_id"], limit=200)
        if start_time or end_time:
            filtered = []
            for command in cmds:
                try:
                    ts = datetime.fromisoformat(command.get("timestamp", "").replace("Z", "+00:00"))
                except (ValueError, TypeError):
                    continue
                if ts.tzinfo is None:
                    ts = ts.replace(tzinfo=timezone.utc)
                start = start_time if start_time and start_time.tzinfo else (start_time.replace(tzinfo=timezone.utc) if start_time else None)
                end = end_time if end_time and end_time.tzinfo else (end_time.replace(tzinfo=timezone.utc) if end_time else None)
                if start and ts < start:
                    continue
                if end and ts > end:
                    continue
                filtered.append(command)
            cmds = filtered
        if technique_id:
            technique_ids = {t.technique_id for t in mitre_mapper.map_session(cmds)}
            if technique_id not in technique_ids:
                continue
        inds = indicator_extractor.extract_session(cmds)
        for ind in inds:
            if ioc_type and ind.type != ioc_type:
                continue
            if validation_status and ind.validation_status != validation_status:
                continue
            if attack_category and not any(
                c.get("attack_category") == attack_category and c.get("command") == ind.command
                for c in cmds
            ):
                continue
            key = f"{s['session_id']}:{ind.type}:{ind.value}"
            if key not in seen:
                seen.add(key)
                all_indicators.append(
                    IndicatorResponse(
                        type=ind.type,
                        value=ind.value,
                        context=ind.context,
                        command=ind.command,
                        confidence=ind.confidence,
                        hash_type=ind.hash_type,
                        is_inferred=ind.is_inferred,
                        validation_status=ind.validation_status,
                        source_attribution=ind.source_attribution,
                        scope=ind.scope,
                        session_id=s["session_id"],
                        timestamp=next((c.get("timestamp") for c in cmds if c.get("command") == ind.command), None),
                        evidence=ind.evidence or [ind.command],
                    )
                )
                if len(all_indicators) >= limit:
                    break
        if len(all_indicators) >= limit:
            break

    return all_indicators


@router.get("/sessions/{session_id}/progression", response_model=AttackProgressionResponse, dependencies=[Depends(verify_admin_key)])
async def get_session_progression(session_id: str):
    """
    Returns full behavioural attack progression analysis for a session.
    Calculates on the fly and caches to SQLite.
    """
    report = await progression_analyzer.analyze_session(session_id)
    return AttackProgressionResponse(**report.to_dict())


@router.post("/sessions/{session_id}/progression/analyze", response_model=AttackProgressionResponse, dependencies=[Depends(verify_admin_key)])
async def force_analyze_session_progression(session_id: str):
    """Forces re-analysis and re-evaluation of attack progression for a session."""
    report = await progression_analyzer.analyze_session(session_id)
    return AttackProgressionResponse(**report.to_dict())


@router.get("/progressions", response_model=List[Dict[str, Any]], dependencies=[Depends(verify_admin_key)])
async def list_progressions(limit: int = 50):
    """Lists recent session attack progression summaries."""
    return await SQLiteRepository.list_progressions(limit=limit)

