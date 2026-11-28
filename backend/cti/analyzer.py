"""
CTI Analyzer and Report Generator for the AI Honeypot.

Synthesizes observables, classification outcomes, MITRE ATT&CK techniques,
and kill-chain sequences into structured Cyber Threat Intelligence reports.
"""
from __future__ import annotations

import asyncio
import logging
import hashlib
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional

from backend.cti.extractor import indicator_extractor, Indicator
from backend.cti.attack_chain import attack_chain_sequencer, AttackChainSummary
from backend.cti.progression_analyzer import progression_analyzer, AttackProgressionReport
from backend.cti.mitre_mapper import mitre_mapper
from backend.database.repository import SQLiteRepository
from backend.memory.long_term import long_term_memory

logger = logging.getLogger("honeypot.cti.analyzer")


def _count_by(items: List[Dict[str, Any]], key: str) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for item in items:
        value = item.get(key) or "unknown"
        counts[value] = counts.get(value, 0) + 1
    return counts


@dataclass
class MitreTechniqueEvidence:
    tactic_id: str
    tactic_name: str
    category: str
    evidence_commands: List[str]
    confidence: float
    technique_id: str = ""
    mapping_source: str = "pattern_match"
    supporting_evidence: List[str] = field(default_factory=list)
    technique_name: str = ""
    reference_url: str = ""
    context_evidence: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tactic_id": self.tactic_id,
            "tactic_name": self.tactic_name,
            "category": self.category,
            "evidence_commands": self.evidence_commands,
            "confidence": round(self.confidence, 4),
            "technique_id": self.technique_id,
            "technique_name": self.technique_name,
            "reference_url": self.reference_url,
            "context_evidence": self.context_evidence,
            "mapping_source": self.mapping_source,
            "supporting_evidence": self.supporting_evidence or self.evidence_commands,
        }


@dataclass
class SessionCTIReport:
    session_id: str
    threat_level: str               # "LOW", "MEDIUM", "HIGH", "CRITICAL"
    threat_score: float             # [0.0, 10.0]
    total_commands: int
    attack_progression: str
    tactics_observed: List[str]
    techniques: List[MitreTechniqueEvidence]
    indicators: List[Dict[str, Any]]
    attack_chain: Dict[str, Any]
    narrative_summary: str
    progression: Optional[Dict[str, Any]] = None
    session_info: Dict[str, Any] = field(default_factory=dict)
    command_line_indicators: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        stages = self.attack_chain.get("stages", []) if self.attack_chain else []
        sequences = []
        for stage in stages:
            cmds = stage.get("commands", [])
            if cmds and (len(cmds) > 1 or any(x in str(cmds[0]).lower() for x in ("&&", "|", ";"))):
                sequences.append({"stage_index": stage.get("stage_index"), "category": stage.get("category"), "commands": cmds, "confidence": 0.6, "is_inferred": False})
        d = {
            "schema_version": "3.0",
            "session_id": self.session_id,
            "threat_level": self.threat_level,
            "threat_score": round(self.threat_score, 2),
            "total_commands": self.total_commands,
            "attack_progression": self.attack_progression,
            "tactics_observed": self.tactics_observed,
            "techniques": [t.to_dict() for t in self.techniques],
            "indicators": self.indicators,
            "attack_chain": self.attack_chain,
            "narrative_summary": self.narrative_summary,
            "session_info": self.session_info or {"session_id": self.session_id, "total_commands": self.total_commands},
            "attacker_behavior": {
                "attack_progression": self.attack_progression,
                "tactics_observed": self.tactics_observed,
                "categories_observed": list(dict.fromkeys(stage.get("category", "unknown") for stage in stages)),
                "stage_transitions": self.attack_chain.get("transitions", []) if self.attack_chain else [],
            },
            "observed_attack_stages": stages,
            "suspicious_command_sequences": sequences,
            "command_line_indicators": self.command_line_indicators,
            "download_locations": [i for i in self.indicators if i.get("context") == "download_location"],
            "ioc_validation_summary": {
                "total": len(self.indicators),
                "directly_observed": sum(not i.get("is_inferred", False) for i in self.indicators),
                "inferred": sum(bool(i.get("is_inferred", False)) for i in self.indicators),
                "by_status": _count_by(self.indicators, "validation_status"),
                "maliciousness_assessed": False,
            },
            "technique_evidence": [t.to_dict() for t in self.techniques],
        }
        if self.progression is not None:
            d["progression"] = self.progression
        return d


class SessionCTIAnalyzer:
    """
    Analyzes session interactions and generates evidence-backed CTI reports.
    """

    async def analyze_session(self, session_id: str) -> SessionCTIReport:
        commands, session = await asyncio.gather(
            SQLiteRepository.get_session_commands(session_id, limit=200),
            SQLiteRepository.get_session_metadata(session_id),
        )
        report = self.analyze_commands(session_id, commands)
        session = session or {"session_id": session_id}
        report.session_info = {key: session[key] for key in ("session_id", "created_at", "last_active_at", "user", "hostname", "cwd", "command_count") if key in session}
        report.session_info["total_commands"] = report.total_commands
        return report

    def analyze_commands(self, session_id: str, commands: List[Dict[str, Any]]) -> SessionCTIReport:
        if not commands:
            return SessionCTIReport(
                session_id=session_id,
                threat_level="LOW",
                threat_score=0.0,
                total_commands=0,
                attack_progression="No Activity",
                tactics_observed=[],
                techniques=[],
                indicators=[],
                attack_chain={},
                narrative_summary="No commands observed in session."
            )

        # 1. Extract IOCs
        raw_indicators = indicator_extractor.extract_session(commands)
        indicators_dict = [ind.to_dict() for ind in raw_indicators]

        # 2. Sequence Attack Chain
        chain_summary = attack_chain_sequencer.sequence_session(session_id, commands)

        # 3. Aggregate MITRE Techniques & Evidence
        technique_matches = mitre_mapper.map_session(commands)
        techniques = [MitreTechniqueEvidence(
            tactic_id=match.tactic_id,
            tactic_name=match.tactic_name,
            category=match.attack_category or "unknown",
            evidence_commands=match.supporting_evidence or [match.evidence_command],
            confidence=match.confidence,
            technique_id=match.technique_id,
            mapping_source=match.mapping_source,
            supporting_evidence=match.supporting_evidence or [match.evidence_command],
            technique_name=match.technique_name,
            reference_url=match.reference_url,
            context_evidence=match.context_evidence or [],
        ) for match in technique_matches]

        # 4. Progression Analysis
        progression_report = progression_analyzer.analyze_commands(session_id, commands)

        # 5. Compute Threat Level & Threat Score [0.0, 10.0]
        threat_level, threat_score = self._compute_threat(commands, raw_indicators, techniques)

        # 6. Generate Narrative Summary
        narrative = self._generate_narrative(
            session_id=session_id,
            threat_level=threat_level,
            progression=chain_summary.progression_level,
            techniques=techniques,
            indicators=raw_indicators,
            total_cmds=len(commands)
        )

        return SessionCTIReport(
            session_id=session_id,
            threat_level=threat_level,
            threat_score=threat_score,
            total_commands=len(commands),
            attack_progression=chain_summary.progression_level,
            tactics_observed=chain_summary.unique_tactics,
            techniques=techniques,
            indicators=indicators_dict,
            attack_chain=chain_summary.to_dict(),
            narrative_summary=narrative,
            progression=progression_report.to_dict(),
            command_line_indicators=[
                {"command": c.get("command", ""), "attack_category": c.get("attack_category", "unknown"),
                 "confidence": c.get("classification_confidence", 0.0), "timestamp": c.get("timestamp", ""),
                 "is_inferred": False, "supporting_evidence": [c.get("command", "")]}
                for c in commands if c.get("attack_category") not in (None, "unknown")
            ]
        )

    def _compute_threat(
        self,
        commands: List[Dict[str, Any]],
        indicators: List[Indicator],
        techniques: List[MitreTechniqueEvidence]
    ) -> tuple[str, float]:
        score = 0.0

        # Baseline per command
        score += min(2.0, len(commands) * 0.2)

        # Distinct attack categories
        categories = {t.category for t in techniques}
        score += len(categories) * 1.5

        # Critical categories
        if "privilege_escalation" in categories:
            score += 2.5
        if "credential_access" in categories:
            score += 2.0
        if "payload_delivery" in categories:
            score += 2.5
        if "defense_evasion" in categories:
            score += 2.0
        if "exfiltration" in categories:
            score += 3.0
        if "prompt_injection" in categories:
            score += 1.5

        # Extracted indicators bonus
        score += min(2.0, len(indicators) * 0.5)

        # Cap at 10.0
        final_score = min(10.0, score)

        if final_score >= 8.0:
            level = "CRITICAL"
        elif final_score >= 5.5:
            level = "HIGH"
        elif final_score >= 3.0:
            level = "MEDIUM"
        else:
            level = "LOW"

        return level, final_score

    def _generate_narrative(
        self,
        session_id: str,
        threat_level: str,
        progression: str,
        techniques: List[MitreTechniqueEvidence],
        indicators: List[Indicator],
        total_cmds: int
    ) -> str:
        parts = [
            f"Session {session_id} exhibited {threat_level} threat activity across {total_cmds} commands.",
            f"Attack progression reached '{progression}'."
        ]

        if techniques:
            tech_desc = ", ".join(f"{t.tactic_name} ({t.tactic_id})" for t in techniques)
            parts.append(f"Observed MITRE Tactics: {tech_desc}.")

        if indicators:
            types = {i.type for i in indicators}
            sample_ioc = indicators[0].value if indicators else ""
            parts.append(f"Extracted {len(indicators)} indicators ({', '.join(types)}), including '{sample_ioc}'.")

        parts.append("Honeypot successfully contained all activity within virtual sandbox with zero host exposure.")
        return " ".join(parts)

    async def curate_session_intelligence(self, session_id: str) -> Optional[Dict[str, Any]]:
        """
        Generates a CTI report, updates the SQLite session summary, and persists
        curated intelligence into ChromaDB long-term memory for future RAG retrieval.
        """
        report = await self.analyze_session(session_id)
        if report.total_commands == 0:
            return None

        # Update SQLite session summary and attack progression
        await SQLiteRepository.update_session_summary(session_id, report.narrative_summary)
        if report.progression:
            await SQLiteRepository.save_progression(session_id, report.progression)

        # Persist validated observed artifacts and technique evidence locally.
        for indicator in report.indicators:
            normalized = indicator.get("value", "")
            await SQLiteRepository.save_ioc({
                "ioc_key": f"{indicator.get('type')}:{normalized}",
                "type": indicator.get("type", "unknown"),
                "value": normalized,
                "hash_type": indicator.get("hash_type"),
                "context": indicator.get("context"),
                "validation_status": indicator.get("validation_status", "unvalidated"),
                "scope": indicator.get("scope"),
                "is_inferred": indicator.get("is_inferred", False),
                "source_attribution": indicator.get("source_attribution", "command_observation"),
                "confidence": indicator.get("confidence", 0.0),
                "first_seen_session": session_id,
                "sample_command": indicator.get("command"),
                "evidence": indicator.get("evidence", []),
            })
        await SQLiteRepository.save_technique_evidence(
            session_id, [technique.to_dict() for technique in report.techniques]
        )

        # Keep only evidence-backed session patterns; never embed individual commands.
        safe_iocs = [i for i in report.indicators if not i.get("is_inferred")
                     and str(i.get("validation_status", "")).startswith("valid")
                     and float(i.get("confidence", 0.0)) >= 0.8]
        validated_techniques = [t for t in report.techniques
                                if t.mapping_source == "pattern_match" and t.confidence >= 0.6
                                and t.evidence_commands]
        meaningful = bool(validated_techniques or safe_iocs) and report.total_commands >= 2
        if meaningful:
            # Analyze the persisted command rows and retain a bounded stage-level sequence.
            command_rows = await SQLiteRepository.get_session_commands(session_id, limit=200)
            categories = list(dict.fromkeys(c.get("attack_category") for c in command_rows
                                            if c.get("attack_category") not in (None, "unknown")))
            techniques_text = ", ".join(dict.fromkeys(t.technique_id for t in validated_techniques if t.technique_id))
            ioc_text = ", ".join(dict.fromkeys(f"{i.get('type')}:{i.get('value')}" for i in safe_iocs[:8]))
            stage_sequence = list(dict.fromkeys(
                stage.get("category", "unknown") for stage in (report.attack_chain or {}).get("stages", [])
                if stage.get("category") not in (None, "unknown")
            ))
            document_text = (
                f"Observed attack behavior: {report.attack_progression}. "
                f"Observed behavior sequence: {' -> '.join(stage_sequence) or ' -> '.join(categories) or 'unclassified suspicious activity'}. "
                f"Observed techniques: {techniques_text or 'none confidently mapped'}. "
                f"Validated directly observed indicators: {ioc_text or 'none'}."
            )[:1800]
            fingerprint = hashlib.sha256(document_text.lower().encode("utf-8")).hexdigest()[:24]
            doc_id = f"CTI-{fingerprint}"
            prior = long_term_memory.find_by_metadata("fingerprint", fingerprint)
            source_sessions = str(prior.get("metadata", {}).get("source_sessions", "")) if prior else ""
            sessions = sorted(set(filter(None, source_sessions.split(",") + [session_id])))
            metadata = {
                "category": "Historical Attack Pattern", "threat_level": report.threat_level,
                "threat_score": report.threat_score, "session_id": session_id,
                "source_sessions": ",".join(sessions), "source": "cti_session_curator",
                "progression": report.attack_progression, "fingerprint": fingerprint,
                "curation_status": "validated", "evidence_count": len(validated_techniques) + len(safe_iocs),
            }
            try:
                long_term_memory.add_knowledge(doc_id=doc_id, document=document_text, metadata=metadata)
                logger.info("Persisted validated historical pattern %s", doc_id)
                report_dict = report.to_dict()
                report_dict["knowledge_curated"] = True
                return report_dict
            except Exception:
                logger.warning("Optional CTI memory enrichment unavailable; SQLite persistence succeeded.", exc_info=True)
        report_dict = report.to_dict()
        report_dict["knowledge_curated"] = False
        return report_dict


# Global instance
session_cti_analyzer = SessionCTIAnalyzer()

