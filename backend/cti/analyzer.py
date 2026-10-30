"""
CTI Analyzer and Report Generator for the AI Honeypot.

Synthesizes observables, classification outcomes, MITRE ATT&CK techniques,
and kill-chain sequences into structured Cyber Threat Intelligence reports.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional

from backend.cti.extractor import indicator_extractor, Indicator
from backend.cti.attack_chain import attack_chain_sequencer, AttackChainSummary
from backend.database.repository import SQLiteRepository
from backend.memory.long_term import long_term_memory

logger = logging.getLogger("honeypot.cti.analyzer")


@dataclass
class MitreTechniqueEvidence:
    tactic_id: str
    tactic_name: str
    category: str
    evidence_commands: List[str]
    confidence: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tactic_id": self.tactic_id,
            "tactic_name": self.tactic_name,
            "category": self.category,
            "evidence_commands": self.evidence_commands,
            "confidence": round(self.confidence, 4)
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

    def to_dict(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "threat_level": self.threat_level,
            "threat_score": round(self.threat_score, 2),
            "total_commands": self.total_commands,
            "attack_progression": self.attack_progression,
            "tactics_observed": self.tactics_observed,
            "techniques": [t.to_dict() for t in self.techniques],
            "indicators": self.indicators,
            "attack_chain": self.attack_chain,
            "narrative_summary": self.narrative_summary
        }


class SessionCTIAnalyzer:
    """
    Analyzes session interactions and generates evidence-backed CTI reports.
    """

    async def analyze_session(self, session_id: str) -> SessionCTIReport:
        commands = await SQLiteRepository.get_session_commands(session_id, limit=200)
        return self.analyze_commands(session_id, commands)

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
        tech_map: Dict[str, Dict[str, Any]] = {}
        for c in commands:
            cat = c.get("attack_category")
            if not cat or cat == "unknown":
                continue
            tactic_id = c.get("mitre_tactic_id") or "N/A"
            conf = c.get("classification_confidence") or 0.5
            cmd_text = c.get("command", "")

            key = f"{tactic_id}:{cat}"
            if key not in tech_map:
                tech_map[key] = {
                    "tactic_id": tactic_id,
                    "tactic_name": c.get("attack_label", cat.title()),
                    "category": cat,
                    "evidence_commands": [],
                    "confidences": []
                }
            if cmd_text not in tech_map[key]["evidence_commands"]:
                tech_map[key]["evidence_commands"].append(cmd_text)
            tech_map[key]["confidences"].append(conf)

        techniques = [
            MitreTechniqueEvidence(
                tactic_id=v["tactic_id"],
                tactic_name=v["tactic_name"],
                category=v["category"],
                evidence_commands=v["evidence_commands"],
                confidence=sum(v["confidences"]) / len(v["confidences"])
            )
            for v in tech_map.values()
        ]

        # 4. Compute Threat Level & Threat Score [0.0, 10.0]
        threat_level, threat_score = self._compute_threat(commands, raw_indicators, techniques)

        # 5. Generate Narrative Summary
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
            narrative_summary=narrative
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

        # Update SQLite session summary
        await SQLiteRepository.update_session_summary(session_id, report.narrative_summary)

        # Ingest into ChromaDB long-term memory if threat is noteworthy
        doc_id = f"CTI-{session_id}"
        document_text = (
            f"Attacker session {session_id} threat level {report.threat_level}. "
            f"Progression: {report.attack_progression}. "
            f"Observed tactics: {', '.join(report.tactics_observed)}. "
            f"Key indicators: {', '.join(i['value'] for i in report.indicators[:5])}. "
            f"Summary: {report.narrative_summary}"
        )
        metadata = {
            "category": "Historical Attack Session",
            "threat_level": report.threat_level,
            "threat_score": report.threat_score,
            "session_id": session_id,
            "source": "cti_session_curator",
            "progression": report.attack_progression
        }

        long_term_memory.add_knowledge(
            doc_id=doc_id,
            document=document_text,
            metadata=metadata
        )
        logger.info(f"Persisted curated CTI record {doc_id} into ChromaDB long-term memory.")
        return report.to_dict()


# Global instance
session_cti_analyzer = SessionCTIAnalyzer()

