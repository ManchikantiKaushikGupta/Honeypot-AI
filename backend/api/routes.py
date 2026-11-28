from fastapi import APIRouter, HTTPException, Depends, Query, Response
from datetime import datetime, timezone
from typing import List, Dict, Any
import httpx

from backend.api.schemas import (
    CommandRequest, LLMModelSelectionRequest, TerminalResponse, SessionInfo, HealthResponse,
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
from backend.honeypot.deception import deception_engine
from backend.api.auth import verify_admin_key

router = APIRouter()


def _lm_studio_management_url(path: str) -> str:
    """Build a native LM Studio REST URL from the OpenAI-compatible base URL."""
    base_url = settings.lm_studio_base_url.rstrip("/")
    if base_url.endswith("/v1"):
        base_url = base_url[:-3]
    return f"{base_url}/api/v1/{path.lstrip('/')}"


def _lm_studio_headers() -> Dict[str, str]:
    return {"Authorization": f"Bearer {settings.lm_studio_api_key}"}


async def _available_shell_models() -> List[Dict[str, Any]]:
    """Return the supported local model choices for the terminal UI, if installed."""
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            response = await client.get(
                _lm_studio_management_url("models"), headers=_lm_studio_headers()
            )
            response.raise_for_status()
            catalog = response.json().get("models", [])
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(status_code=503, detail=f"Could not read the LM Studio model catalog: {exc}") from exc

    choices = []
    for model in catalog:
        if model.get("type") != "llm":
            continue
        identity = f"{model.get('key', '')} {model.get('display_name', '')}".lower()
        params = str(model.get("params_string") or "").lower()
        if "qwen2.5" in identity and ("0.5b" in identity or params == "0.5b"):
            choices.append({"id": model["key"], "label": "Qwen2.5 0.5B (lightweight)", "loaded_instances": model.get("loaded_instances", [])})
        elif "qwen3.5" in identity and ("9b" in identity or params == "9b"):
            choices.append({"id": model["key"], "label": "Qwen3.5 9B (higher quality)", "loaded_instances": model.get("loaded_instances", [])})
        elif "qwen3" in identity and "qwen3.5" not in identity and ("14b" in identity or params == "14b"):
            choices.append({"id": model["key"], "label": "Qwen3 14B (larger)", "loaded_instances": model.get("loaded_instances", [])})
    return choices


@router.get("/llm/models", dependencies=[Depends(verify_admin_key)])
async def list_llm_models():
    """List installed choices for the UI model switcher."""
    models = await _available_shell_models()
    active_model = next(
        (
            model["id"]
            for model in models
            if model["id"] == llm_client.model
            or any(instance.get("id") == llm_client.model for instance in (model.get("loaded_instances") or []))
        ),
        llm_client.model,
    )
    return {"models": models, "active_model": active_model}


@router.post("/llm/model", dependencies=[Depends(verify_admin_key)])
async def select_llm_model(req: LLMModelSelectionRequest):
    """Load a supported local model in LM Studio and use it for future shell fallbacks."""
    models = await _available_shell_models()
    selected = next((model for model in models if model["id"] == req.model), None)
    if selected is None:
        raise HTTPException(status_code=400, detail="Choose an installed Qwen2.5 0.5B, Qwen3.5 9B, or Qwen3 14B model.")

    instances = selected.get("loaded_instances") or []
    if instances:
        instance_id = instances[0].get("id", selected["id"])
    else:
        try:
            async with httpx.AsyncClient(timeout=180.0) as client:
                response = await client.post(
                    _lm_studio_management_url("models/load"),
                    headers={**_lm_studio_headers(), "Content-Type": "application/json"},
                    json={"model": selected["id"]},
                )
                response.raise_for_status()
                instance_id = response.json().get("instance_id", selected["id"])
        except httpx.HTTPStatusError as exc:
            detail = exc.response.text[:500] or "LM Studio could not load the selected model."
            raise HTTPException(status_code=502, detail=detail) from exc
        except (httpx.HTTPError, ValueError) as exc:
            raise HTTPException(status_code=502, detail=f"Could not load the selected model in LM Studio: {exc}") from exc

    llm_client.model = instance_id
    llm_client.invalidate_health_cache()
    return {"active_model": instance_id, "label": selected["label"]}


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
    await deception_engine.record_interaction(session, req.command, SQLiteRepository)
    selected_strategy = deception_engine.observe(session, req.command, SQLiteRepository)
    if selected_strategy:
        await SQLiteRepository.record_deception_trigger(
            session.session_id, selected_strategy["strategy"], selected_strategy["trigger"], selected_strategy["decoy_path"]
        )

    # Extract classification from security_meta (set by shell.execute Phase 5)
    classification = security_meta.pop("classification", None)

    # Persist to SQLite (only rewrite fs_state blob when the VFS actually mutated)
    await SQLiteRepository.record_command(
        session_id=session.session_id,
        command=req.command,
        response=output,
        cwd=session.cwd,
        exit_code=exit_code,
        handled_by=handled_by,
        security_meta=security_meta,
        classification=classification,
        fs_state=session.fs.consume_dirty_json()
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


@router.post("/sessions/{session_id}/complete", dependencies=[Depends(verify_admin_key)])
async def complete_session(session_id: str):
    """Explicitly finalize and curate a completed attack session."""
    report = await session_cti_analyzer.curate_session_intelligence(session_id)
    if report is None:
        raise HTTPException(status_code=404, detail=f"No activity found for session {session_id}")
    return {"status": "curated", "session_id": session_id,
            "knowledge_records": 1 if report.get("knowledge_curated") else 0,
            "knowledge_curated": report.get("knowledge_curated", False)}


@router.get("/deception/analytics", dependencies=[Depends(verify_admin_key)])
async def deception_analytics():
    return await SQLiteRepository.get_deception_analytics()


@router.get("/health", response_model=HealthResponse)
async def health_check():
    """System health check and LM Studio connectivity status."""
    is_llm_connected = await llm_client.check_health()
    mem_count = long_term_memory.count()
    return HealthResponse(
        status="healthy",
        timestamp=datetime.now(timezone.utc).isoformat(),
        llm_connected=is_llm_connected,
        llm_model=llm_client.model,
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


@router.get("/dashboard/overview", dependencies=[Depends(verify_admin_key)])
async def get_dashboard_overview(recent_limit: int = Query(default=30, ge=5, le=100)):
    """
    Aggregated single-request payload for the SOC Overview dashboard.
    Returns KPI totals, classification distribution, category catalog,
    lightweight activity timeline points, and recent session summaries together
    so all charts and tables load simultaneously without waterfalls.
    """
    data = await SQLiteRepository.get_dashboard_overview_data(recent_limit=recent_limit)
    critical_keys = {"privilege_escalation", "exfiltration", "prompt_injection"}
    critical_threats = sum(
        item["count"]
        for item in data["distribution"]
        if str(item["category"]).lower() in critical_keys
    )
    categories_payload = [
        {
            "key": c.key,
            "label": c.label,
            "mitre_tactic_id": c.mitre_tactic_id,
            "mitre_tactic_name": c.mitre_tactic_name,
            "mitre_technique_ids": list(c.mitre_technique_ids),
        }
        for c in CATEGORIES
    ]
    return {
        "total_sessions": data["total_sessions"],
        "total_commands": data["total_commands"],
        "critical_threats": critical_threats,
        "distribution": data["distribution"],
        "categories": categories_payload,
        "activity_events": data["activity_events"],
        "recent_sessions": data["recent_sessions"],
    }


@router.get("/monitoring/snapshot", dependencies=[Depends(verify_admin_key)])
async def get_monitoring_snapshot(limit: int = Query(default=60, ge=10, le=200)):
    """Single-request snapshot of sessions and recent commands for Live Monitoring."""
    return await SQLiteRepository.get_monitoring_snapshot_data(command_limit=limit)


@router.get("/analytics/summary", dependencies=[Depends(verify_admin_key)])
async def get_analytics_summary(
    top_sessions: int = Query(default=12, ge=1, le=30),
    progressions_limit: int = Query(default=50, ge=1, le=200),
):
    """
    Single-request aggregated payload for the Attack Analytics view.
    Eliminates 12x per-session CTI fan-out and waterfalls.
    """
    data = await SQLiteRepository.get_analytics_summary_data(
        top_sessions=top_sessions,
        progressions_limit=progressions_limit,
    )

    # Aggregate observed MITRE techniques across top active sessions using batched commands
    tech_map: Dict[str, Dict[str, Any]] = {}
    commands_by_session = data["commands_by_session"]
    for sid in data["active_session_ids"]:
        cmds = commands_by_session.get(sid) or []
        if not cmds:
            continue
        for match in mitre_mapper.map_session(cmds):
            evidence = list(match.supporting_evidence or ([match.evidence_command] if match.evidence_command else []))
            existing = tech_map.get(match.technique_id)
            if not existing:
                tech_map[match.technique_id] = {
                    "tactic_id": match.tactic_id,
                    "tactic_name": match.tactic_name,
                    "category": match.attack_category or "unknown",
                    "evidence_commands": evidence,
                    "confidence": round(match.confidence, 4),
                    "technique_id": match.technique_id,
                    "technique_name": match.technique_name,
                    "reference_url": match.reference_url,
                    "context_evidence": list(match.context_evidence or []),
                    "mapping_source": match.mapping_source,
                    "supporting_evidence": evidence,
                    "sessionCount": 1,
                }
            else:
                existing["sessionCount"] += 1
                if match.mapping_source == "pattern_match" and existing["mapping_source"] != "pattern_match":
                    existing["mapping_source"] = "pattern_match"
                existing["confidence"] = round(max(existing["confidence"], match.confidence), 4)
                combined = list(dict.fromkeys(existing["supporting_evidence"] + evidence))
                existing["supporting_evidence"] = combined
                existing["evidence_commands"] = combined

    observed_techniques = sorted(
        tech_map.values(),
        key=lambda t: (-t["sessionCount"], -t["confidence"]),
    )

    initial_progression = None
    initial_session_id = data["active_session_ids"][0] if data["active_session_ids"] else ""
    if initial_session_id:
        top_cmds = commands_by_session.get(initial_session_id) or []
        initial_progression = progression_analyzer.analyze_commands(initial_session_id, top_cmds).to_dict()

    categories_payload = [
        {
            "key": c.key,
            "label": c.label,
            "mitre_tactic_id": c.mitre_tactic_id,
            "mitre_tactic_name": c.mitre_tactic_name,
            "mitre_technique_ids": list(c.mitre_technique_ids),
        }
        for c in CATEGORIES
    ]

    return {
        "categories": categories_payload,
        "distribution": data["distribution"],
        "methods": data["methods"],
        "techniques_catalog": mitre_mapper.list_techniques(),
        "progressions": data["progressions"],
        "deception_events": data["deception_events"],
        "sessions": data["sessions"],
        "observed_techniques": observed_techniques,
        "initial_progression_session": initial_session_id,
        "initial_progression": initial_progression,
    }


@router.get("/classification/categories", response_model=List[CategoryInfo])
async def list_categories(response: Response):
    """Lists all attack categories recognized by the classifier and their MITRE mappings."""
    response.headers["Cache-Control"] = "public, max-age=300"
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
async def list_cti_techniques(response: Response):
    """List only techniques present in the local, MITRE-referenced rule set."""
    response.headers["Cache-Control"] = "public, max-age=300"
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
    """Extract and filter observed IOCs in a single batched SQL query (no N+1 loop)."""
    session_commands = await SQLiteRepository.get_filtered_commands_for_indicators(
        session_id=session_id,
        start_time=start_time,
        end_time=end_time,
        limit_per_session=200,
    )
    all_indicators: List[IndicatorResponse] = []
    seen = set()

    for sid, cmds in session_commands:
        if technique_id:
            technique_ids = {t.technique_id for t in mitre_mapper.map_session(cmds)}
            if technique_id not in technique_ids:
                continue

        # Pre-index command timestamps and category sets once per session (O(1) lookups)
        cmd_timestamps: Dict[str, str] = {}
        cat_commands: set[str] = set()
        for c in cmds:
            cmd_text = c.get("command") or ""
            if cmd_text and cmd_text not in cmd_timestamps:
                cmd_timestamps[cmd_text] = c.get("timestamp")
            if attack_category and c.get("attack_category") == attack_category:
                cat_commands.add(cmd_text)

        if attack_category and not cat_commands:
            continue

        inds = indicator_extractor.extract_session(cmds)
        for ind in inds:
            if ioc_type and ind.type != ioc_type:
                continue
            if validation_status and ind.validation_status != validation_status:
                continue
            if attack_category and ind.command not in cat_commands:
                continue
            key = f"{sid}:{ind.type}:{ind.value}"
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
                        session_id=sid,
                        timestamp=cmd_timestamps.get(ind.command),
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

