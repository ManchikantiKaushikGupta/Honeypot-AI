"""
Session-Level Attack Progression and Behavioural Analysis Component.

Analyzes attacker behavior across an entire session considering:
- Command sequence and temporal pacing (timestamps, bursts, intervals)
- Cumulative session context and historical classifications
- Suspicious multi-command combinations and attack patterns
- Stage transitions, non-linear progressions, skips, and revisits
- Distinguishing isolated suspicious probes from meaningful attack sequences
- Distinguishing directly observed activities from inferred stages
- Full explainability by preserving exact command evidence for every conclusion
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Dict, Any, Optional, Set, Tuple

from backend.classification.categories import CATEGORIES, CATEGORY_MAP, get_category
from backend.database.repository import SQLiteRepository

logger = logging.getLogger("honeypot.cti.progression")

# Standard Kill Chain / ATT&CK stage order for reference
STAGE_HIERARCHY: List[str] = [
    "reconnaissance",
    "enumeration",
    "initial_access",
    "credential_access",
    "privilege_escalation",
    "execution",
    "persistence",
    "defense_evasion",
    "lateral_movement",
    "exfiltration",
    "prompt_injection",
]

# Normalization mapping for category keys
CATEGORY_STAGE_MAP: Dict[str, str] = {
    "reconnaissance": "reconnaissance",
    "enumeration": "enumeration",
    "initial_access": "initial_access",
    "payload_delivery": "initial_access",  # payload delivery maps to initial access / delivery
    "credential_access": "credential_access",
    "privilege_escalation": "privilege_escalation",
    "execution": "execution",
    "persistence": "persistence",
    "defense_evasion": "defense_evasion",
    "lateral_movement": "lateral_movement",
    "exfiltration": "exfiltration",
    "prompt_injection": "prompt_injection",
}


@dataclass
class AttackStageRecord:
    stage: str
    label: str
    mitre_tactic_id: str
    mitre_tactic_name: str
    is_inferred: bool
    confidence: float
    first_seen: str
    last_seen: str
    command_count: int
    evidence_commands: List[str] = field(default_factory=list)
    techniques: List[str] = field(default_factory=list)
    revisit_count: int = 0
    inferred_reason: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "stage": self.stage,
            "label": self.label,
            "mitre_tactic_id": self.mitre_tactic_id,
            "mitre_tactic_name": self.mitre_tactic_name,
            "is_inferred": self.is_inferred,
            "confidence": round(self.confidence, 4),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "command_count": self.command_count,
            "evidence_commands": self.evidence_commands,
            "techniques": self.techniques,
            "revisit_count": self.revisit_count,
            "inferred_reason": self.inferred_reason,
        }


@dataclass
class SuspiciousCombination:
    pattern_name: str
    severity: str  # "LOW", "MEDIUM", "HIGH", "CRITICAL"
    description: str
    matched_commands: List[str]
    mitre_tactics: List[str]
    confidence: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pattern_name": self.pattern_name,
            "severity": self.severity,
            "description": self.description,
            "matched_commands": self.matched_commands,
            "mitre_tactics": self.mitre_tactics,
            "confidence": round(self.confidence, 4),
        }


@dataclass
class BehaviouralShift:
    from_stage: str
    to_stage: str
    timestamp: str
    description: str
    velocity: str  # "rapid (<10s)", "moderate (<2m)", "deliberate (>2m)"
    time_delta_seconds: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "from_stage": self.from_stage,
            "to_stage": self.to_stage,
            "timestamp": self.timestamp,
            "description": self.description,
            "velocity": self.velocity,
            "time_delta_seconds": round(self.time_delta_seconds, 2),
        }


@dataclass
class BehaviouralAssessment:
    primary_intent: str
    sophistication_level: str
    current_posture: str
    progression_level: str
    overall_confidence: float
    is_meaningful_attack_sequence: bool
    summary: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "primary_intent": self.primary_intent,
            "sophistication_level": self.sophistication_level,
            "current_posture": self.current_posture,
            "progression_level": self.progression_level,
            "overall_confidence": round(self.overall_confidence, 4),
            "is_meaningful_attack_sequence": self.is_meaningful_attack_sequence,
            "summary": self.summary,
        }


@dataclass
class AttackProgressionReport:
    session_id: str
    first_observed_at: str
    last_observed_at: str
    duration_seconds: float
    total_commands: int
    current_stage: str
    stages: List[AttackStageRecord]
    stage_sequence: List[str]
    skipped_stages: List[str]
    revisited_stages: List[str]
    suspicious_combinations: List[SuspiciousCombination]
    behavioural_shifts: List[BehaviouralShift]
    assessment: BehaviouralAssessment
    explainability: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "first_observed_at": self.first_observed_at,
            "last_observed_at": self.last_observed_at,
            "duration_seconds": round(self.duration_seconds, 2),
            "total_commands": self.total_commands,
            "current_stage": self.current_stage,
            "stages": [s.to_dict() for s in self.stages],
            "stage_sequence": self.stage_sequence,
            "skipped_stages": self.skipped_stages,
            "revisited_stages": self.revisited_stages,
            "suspicious_combinations": [c.to_dict() for c in self.suspicious_combinations],
            "behavioural_shifts": [s.to_dict() for s in self.behavioural_shifts],
            "assessment": self.assessment.to_dict(),
            "explainability": self.explainability,
            "progression_level": self.assessment.progression_level,
            "confidence": self.assessment.overall_confidence,
            "is_meaningful_attack_sequence": self.assessment.is_meaningful_attack_sequence,
        }


class AttackProgressionAnalyzer:
    """
    Stateful and temporal analyzer of attacker behavioral progression across sessions.
    """

    def __init__(self):
        pass

    async def analyze_session(self, session_id: str, limit: int = 300) -> AttackProgressionReport:
        """
        Loads session commands from repository, computes attack progression,
        and saves updated progression to SQLite.
        """
        commands = await SQLiteRepository.get_session_commands(session_id, limit=limit)
        report = self.analyze_commands(session_id, commands)

        # Persist analysis
        await SQLiteRepository.save_progression(session_id, report.to_dict())
        return report

    def analyze_commands(self, session_id: str, commands: List[Dict[str, Any]]) -> AttackProgressionReport:
        """
        Pure deterministic analysis of a command sequence.
        """
        if not commands:
            empty_assessment = BehaviouralAssessment(
                primary_intent="None",
                sophistication_level="None",
                current_posture="Inactive",
                progression_level="No Activity",
                overall_confidence=0.0,
                is_meaningful_attack_sequence=False,
                summary=f"No commands observed for session {session_id}.",
            )
            return AttackProgressionReport(
                session_id=session_id,
                first_observed_at="",
                last_observed_at="",
                duration_seconds=0.0,
                total_commands=0,
                current_stage="none",
                stages=[],
                stage_sequence=[],
                skipped_stages=[],
                revisited_stages=[],
                suspicious_combinations=[],
                behavioural_shifts=[],
                assessment=empty_assessment,
                explainability={},
            )

        # 1. Parse timestamps & compute duration
        first_ts, last_ts, duration, parsed_timestamps = self._calculate_timing(commands)

        # 2. Extract stages, sequence, revisits, and command evidence
        stage_records, stage_seq, revisits = self._extract_stages(commands)

        # 3. Detect suspicious multi-command combinations
        combinations = self._detect_suspicious_combinations(commands, parsed_timestamps)

        # 4. Detect behavioral shifts
        shifts = self._detect_behavioural_shifts(commands, parsed_timestamps)

        # 5. Evaluate skipped stages
        skipped_stages = self._detect_skipped_stages(stage_seq)

        # 6. Evaluate inferred stages
        inferred_stages = self._infer_additional_stages(commands, stage_records, stage_seq)
        all_stages = stage_records + inferred_stages

        # 7. Current stage
        current_stage = stage_seq[-1] if stage_seq else (all_stages[-1].stage if all_stages else "unknown")

        # 8. Distinguish isolated suspicious commands vs meaningful attack sequences & compute assessment
        assessment = self._assess_behaviour(
            commands=commands,
            stages=all_stages,
            stage_seq=stage_seq,
            combinations=combinations,
            shifts=shifts,
            duration=duration,
        )

        # 9. Build explainability mapping
        explainability = self._build_explainability(
            stages=all_stages,
            combinations=combinations,
            shifts=shifts,
            assessment=assessment,
        )

        return AttackProgressionReport(
            session_id=session_id,
            first_observed_at=first_ts,
            last_observed_at=last_ts,
            duration_seconds=duration,
            total_commands=len(commands),
            current_stage=current_stage,
            stages=all_stages,
            stage_sequence=stage_seq,
            skipped_stages=skipped_stages,
            revisited_stages=revisits,
            suspicious_combinations=combinations,
            behavioural_shifts=shifts,
            assessment=assessment,
            explainability=explainability,
        )

    def _calculate_timing(
        self, commands: List[Dict[str, Any]]
    ) -> Tuple[str, str, float, List[Optional[datetime]]]:
        """Calculates duration and parses timestamps."""
        parsed_ts: List[Optional[datetime]] = []
        for c in commands:
            raw = c.get("timestamp")
            dt = None
            if raw:
                try:
                    dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
                except Exception:
                    pass
            parsed_ts.append(dt)

        valid_ts = [t for t in parsed_ts if t is not None]
        if not valid_ts:
            return "", "", 0.0, parsed_ts

        first_dt = valid_ts[0]
        last_dt = valid_ts[-1]
        duration = max(0.0, (last_dt - first_dt).total_seconds())

        return first_dt.isoformat(), last_dt.isoformat(), duration, parsed_ts

    def _extract_stages(
        self, commands: List[Dict[str, Any]]
    ) -> Tuple[List[AttackStageRecord], List[str], List[str]]:
        """
        Extracts observed stages from commands, preserving chronology,
        tracking revisits and mapping technique IDs.
        """
        stage_records_map: Dict[str, AttackStageRecord] = {}
        stage_sequence: List[str] = []
        revisited: Set[str] = set()

        last_stage: Optional[str] = None

        for c in commands:
            raw_cat = c.get("attack_category") or "unknown"
            if raw_cat == "unknown":
                continue

            stage_key = CATEGORY_STAGE_MAP.get(raw_cat, raw_cat)
            cmd_text = c.get("command", "")
            ts = c.get("timestamp", "")
            conf = float(c.get("classification_confidence") or 0.6)
            tactic_id = c.get("mitre_tactic_id") or "N/A"
            tactic_name = c.get("attack_label") or stage_key.replace("_", " ").title()

            techs_raw = c.get("mitre_technique_ids") or ""
            tech_list = [t.strip() for t in techs_raw.split(",") if t.strip()] if isinstance(techs_raw, str) else []

            # Check for stage transition & revisit
            if stage_key != last_stage:
                stage_sequence.append(stage_key)
                if stage_key in stage_records_map:
                    revisited.add(stage_key)
                    stage_records_map[stage_key].revisit_count += 1
                last_stage = stage_key

            if stage_key not in stage_records_map:
                stage_records_map[stage_key] = AttackStageRecord(
                    stage=stage_key,
                    label=tactic_name,
                    mitre_tactic_id=tactic_id,
                    mitre_tactic_name=tactic_name,
                    is_inferred=False,
                    confidence=conf,
                    first_seen=ts,
                    last_seen=ts,
                    command_count=1,
                    evidence_commands=[cmd_text],
                    techniques=list(tech_list),
                    revisit_count=0,
                )
            else:
                rec = stage_records_map[stage_key]
                rec.last_seen = ts
                rec.command_count += 1
                if cmd_text not in rec.evidence_commands:
                    rec.evidence_commands.append(cmd_text)
                for t in tech_list:
                    if t not in rec.techniques:
                        rec.techniques.append(t)
                rec.confidence = max(rec.confidence, conf)

        return list(stage_records_map.values()), stage_sequence, list(revisited)

    def _detect_suspicious_combinations(
        self, commands: List[Dict[str, Any]], timestamps: List[Optional[datetime]]
    ) -> List[SuspiciousCombination]:
        """
        Identifies multi-command suspicious combinations and attack patterns.
        """
        combinations: List[SuspiciousCombination] = []
        cmd_texts = [c.get("command", "").strip() for c in commands]
        lower_cmds = [cmd.lower() for cmd in cmd_texts]

        # 1. Download + Permission + Execution sequence
        download_idx = -1
        chmod_idx = -1
        exec_idx = -1

        dl_regex = re.compile(r"\b(curl|wget|aria2c|scp|fetch)\b")
        chmod_regex = re.compile(r"\bchmod\s+(\+x|[0-7]{3,4})")
        exec_regex = re.compile(r"(^\./|/tmp/|bash\s+|sh\s+|python[0-9]?\s+.*\.py)")

        for i, cmd in enumerate(lower_cmds):
            if dl_regex.search(cmd):
                download_idx = i
            elif chmod_regex.search(cmd) and download_idx != -1 and i > download_idx:
                chmod_idx = i
            elif exec_regex.search(cmd) and (download_idx != -1 or chmod_idx != -1) and i > max(download_idx, chmod_idx):
                exec_idx = i
                break

        if download_idx != -1 and (chmod_idx != -1 or exec_idx != -1):
            matched = [cmd_texts[idx] for idx in [download_idx, chmod_idx, exec_idx] if idx != -1]
            combinations.append(
                SuspiciousCombination(
                    pattern_name="Payload Staging & Execution",
                    severity="HIGH" if exec_idx != -1 else "MEDIUM",
                    description="Attacker staged an external payload, altered execution permissions, and/or triggered execution.",
                    matched_commands=matched,
                    mitre_tactics=["TA0001", "TA0002"],
                    confidence=0.92 if exec_idx != -1 else 0.82,
                )
            )

        # 2. SUID Discovery + Privilege Escalation
        suid_idx = -1
        privesc_idx = -1

        suid_regex = re.compile(r"find\s+.*(-perm\s+-[0-7]*4000|-u=s)|sudo\s+-l")
        exploit_regex = re.compile(r"\b(pkexec|dirtycow|pwn|sudo\s+|su\s+-|su\s+root)\b")

        for i, cmd in enumerate(lower_cmds):
            if suid_regex.search(cmd):
                suid_idx = i
            elif exploit_regex.search(cmd) and suid_idx != -1 and i > suid_idx:
                privesc_idx = i
                break

        if suid_idx != -1 and privesc_idx != -1:
            combinations.append(
                SuspiciousCombination(
                    pattern_name="SUID Discovery & Privilege Escalation Attempt",
                    severity="CRITICAL",
                    description="Attacker searched for elevated/SUID privileges and immediately followed with privilege escalation commands.",
                    matched_commands=[cmd_texts[suid_idx], cmd_texts[privesc_idx]],
                    mitre_tactics=["TA0007", "TA0004"],
                    confidence=0.94,
                )
            )

        # 3. Reconnaissance Fingerprinting Burst
        recon_cmds = [
            i for i, c in enumerate(commands)
            if c.get("attack_category") in ("reconnaissance", "enumeration")
        ]
        if len(recon_cmds) >= 3:
            # Check if burst occurs within < 60 seconds if timestamps available
            burst = True
            if timestamps and all(timestamps[i] is not None for i in recon_cmds[:3]):
                t_diff = (timestamps[recon_cmds[-1]] - timestamps[recon_cmds[0]]).total_seconds()
                burst = t_diff <= 120.0  # within 2 minutes

            if burst:
                sample_cmds = [cmd_texts[i] for i in recon_cmds[:4]]
                combinations.append(
                    SuspiciousCombination(
                        pattern_name="Reconnaissance & System Fingerprinting Burst",
                        severity="MEDIUM",
                        description=f"Rapid succession of {len(recon_cmds)} system enumeration commands probing environment identity and architecture.",
                        matched_commands=sample_cmds,
                        mitre_tactics=["TA0043", "TA0007"],
                        confidence=0.88,
                    )
                )

        # 4. Credential Harvesting & Exfiltration Staging
        cred_cmds = [
            i for i, c in enumerate(commands)
            if c.get("attack_category") == "credential_access" or "/etc/shadow" in cmd_texts[i] or ".ssh" in cmd_texts[i]
        ]
        exfil_regex = re.compile(r"\b(tar\s+|zip\s+|gzip\s+|base64\s+|curl\s+.*(-d|-f|--data)|nc\s+.*|socat\s+)\b")
        exfil_cmds = [i for i, cmd in enumerate(lower_cmds) if exfil_regex.search(cmd)]

        if cred_cmds and exfil_cmds and any(e > cred_cmds[0] for e in exfil_cmds):
            first_c = cred_cmds[0]
            first_e = next(e for e in exfil_cmds if e > first_c)
            combinations.append(
                SuspiciousCombination(
                    pattern_name="Credential Harvesting & Staging / Exfiltration",
                    severity="CRITICAL",
                    description="Targeted reading of sensitive credentials followed by archiving, encoding, or exfiltration utility.",
                    matched_commands=[cmd_texts[first_c], cmd_texts[first_e]],
                    mitre_tactics=["TA0006", "TA0010"],
                    confidence=0.95,
                )
            )

        # 5. Defense Evasion / Anti-Forensics Log Cleanup
        cleanup_regex = re.compile(
            r"(history\s+-c|rm\s+.*(\.bash_history|/var/log)|unset\s+histfile|export\s+histfile=/dev/null|shred\s+)"
        )
        cleanup_matches = [i for i, cmd in enumerate(lower_cmds) if cleanup_regex.search(cmd)]
        if cleanup_matches:
            combinations.append(
                SuspiciousCombination(
                    pattern_name="Anti-Forensics & Defense Evasion Log Cleanup",
                    severity="HIGH",
                    description="Attempt to wipe shell history, disable logging, or delete audit traces.",
                    matched_commands=[cmd_texts[i] for i in cleanup_matches],
                    mitre_tactics=["TA0005"],
                    confidence=0.96,
                )
            )

        # 6. Interactive Reverse Shell / C2 Pipeline
        rev_shell_regex = re.compile(
            r"(nc\s+.*-e\s+/bin/(ba)?sh|bash\s+-i\s+>&|python.*socket.*connect|php\s+-r\s+.*fsockopen)"
        )
        shell_matches = [i for i, cmd in enumerate(lower_cmds) if rev_shell_regex.search(cmd)]
        if shell_matches:
            combinations.append(
                SuspiciousCombination(
                    pattern_name="Reverse Shell / Outbound C2 Callback",
                    severity="CRITICAL",
                    description="Direct interactive reverse shell socket invocation or C2 beacon command.",
                    matched_commands=[cmd_texts[i] for i in shell_matches],
                    mitre_tactics=["TA0002", "TA0011"],
                    confidence=0.98,
                )
            )

        return combinations

    def _detect_behavioural_shifts(
        self, commands: List[Dict[str, Any]], timestamps: List[Optional[datetime]]
    ) -> List[BehaviouralShift]:
        """
        Detects behavioural transitions between stages, noting transition velocity.
        """
        shifts: List[BehaviouralShift] = []
        last_stage: Optional[str] = None
        last_dt: Optional[datetime] = None

        for i, c in enumerate(commands):
            cat = c.get("attack_category") or "unknown"
            if cat == "unknown":
                continue
            stage = CATEGORY_STAGE_MAP.get(cat, cat)
            dt = timestamps[i] if i < len(timestamps) else None
            ts_str = c.get("timestamp") or ""

            if last_stage is not None and stage != last_stage:
                delta = 0.0
                if dt and last_dt:
                    delta = max(0.0, (dt - last_dt).total_seconds())

                if delta <= 10.0:
                    velocity = "rapid (<10s)"
                elif delta <= 120.0:
                    velocity = "moderate (<2m)"
                else:
                    velocity = "deliberate (>2m)"

                from_lbl = last_stage.replace("_", " ").title()
                to_lbl = stage.replace("_", " ").title()

                shifts.append(
                    BehaviouralShift(
                        from_stage=last_stage,
                        to_stage=stage,
                        timestamp=ts_str,
                        description=f"Attacker shifted behavior from {from_lbl} to {to_lbl}.",
                        velocity=velocity,
                        time_delta_seconds=delta,
                    )
                )

            last_stage = stage
            if dt:
                last_dt = dt

        return shifts

    def _detect_skipped_stages(self, stage_seq: List[str]) -> List[str]:
        """
        Identifies normal kill chain stages that were bypassed by the attacker.
        For instance, entering privilege escalation or exfiltration without reconnaissance.
        """
        if not stage_seq:
            return []

        observed = set(stage_seq)
        skipped: List[str] = []

        # If attacker jumped directly into exploitation/escalation without discovery
        if ("privilege_escalation" in observed or "credential_access" in observed) and not (
            "reconnaissance" in observed or "enumeration" in observed
        ):
            skipped.append("reconnaissance")
            skipped.append("enumeration")

        # If attacker executed payload without staging/delivery
        if "execution" in observed and "initial_access" not in observed and "payload_delivery" not in observed:
            skipped.append("initial_access")

        return list(dict.fromkeys(skipped))

    def _infer_additional_stages(
        self,
        commands: List[Dict[str, Any]],
        observed_stages: List[AttackStageRecord],
        stage_seq: List[str],
    ) -> List[AttackStageRecord]:
        """
        Infuses logically inferred attack stages when evidence strongly implies
        pre-requisite adversary actions, explicitly marking is_inferred=True.
        """
        inferred: List[AttackStageRecord] = []
        observed_keys = {s.stage for s in observed_stages}

        # If session is already executing commands at elevated privilege or doing post-exploitation,
        # but no initial access command was observed:
        if (
            "privilege_escalation" in observed_keys
            or "execution" in observed_keys
            or "credential_access" in observed_keys
        ) and "initial_access" not in observed_keys:
            first_cmd = commands[0].get("command", "") if commands else ""
            inferred.append(
                AttackStageRecord(
                    stage="initial_access",
                    label="Initial Access (Inferred)",
                    mitre_tactic_id="TA0001",
                    mitre_tactic_name="Initial Access",
                    is_inferred=True,
                    confidence=0.70,
                    first_seen=commands[0].get("timestamp", "") if commands else "",
                    last_seen=commands[0].get("timestamp", "") if commands else "",
                    command_count=0,
                    evidence_commands=[],
                    techniques=["T1078"],
                    revisit_count=0,
                    inferred_reason=(
                        "Inferred valid initial session establishment prior to observing "
                        f"post-access activity beginning with '{first_cmd}'."
                    ),
                )
            )

        return inferred

    def _assess_behaviour(
        self,
        commands: List[Dict[str, Any]],
        stages: List[AttackStageRecord],
        stage_seq: List[str],
        combinations: List[SuspiciousCombination],
        shifts: List[BehaviouralShift],
        duration: float,
    ) -> BehaviouralAssessment:
        """
        Differentiates isolated suspicious commands from meaningful attack sequences,
        and computes sophistication, posture, and progression level.
        """
        total_cmds = len(commands)
        classified_attacks = [
            c for c in commands
            if c.get("attack_category") and c.get("attack_category") != "unknown"
        ]
        observed_stages = [s for s in stages if not s.is_inferred]
        distinct_stages = {s.stage for s in observed_stages}

        # 1. Distinguish Isolated Suspicious Probes vs Meaningful Attack Sequences
        # An isolated probe has only 1 attack command with no suspicious combinations or multi-stage transitions
        is_meaningful_attack_sequence = False
        if len(combinations) > 0 or len(distinct_stages) >= 2 or len(classified_attacks) >= 3:
            is_meaningful_attack_sequence = True
        elif len(classified_attacks) == 1 and total_cmds >= 1:
            # Single isolated suspicious command!
            is_meaningful_attack_sequence = False
        elif len(classified_attacks) == 2 and len(distinct_stages) == 1 and not combinations:
            # Two simple repeated commands in the same category without escalation
            is_meaningful_attack_sequence = False

        # 2. Progression Level
        if not distinct_stages:
            progression_level = "Benign / Informational"
        elif "exfiltration" in distinct_stages:
            progression_level = "Data Exfiltration & Impact"
        elif "persistence" in distinct_stages or "defense_evasion" in distinct_stages:
            progression_level = "Post-Exploitation & Persistence"
        elif "privilege_escalation" in distinct_stages or "execution" in distinct_stages:
            progression_level = "Active Exploitation / Privilege Escalation"
        elif "credential_access" in distinct_stages:
            progression_level = "Credential Access & Access Expansion"
        elif "initial_access" in distinct_stages:
            progression_level = "Initial Foothold & Payload Delivery"
        elif "reconnaissance" in distinct_stages or "enumeration" in distinct_stages:
            progression_level = "Reconnaissance & Environment Discovery"
        else:
            progression_level = "Unclassified Activity"

        # 3. Attacker Posture
        if not is_meaningful_attack_sequence:
            if classified_attacks:
                current_posture = "Isolated Suspicious Probe"
            else:
                current_posture = "Harmless / Standard Shell Navigation"
        else:
            if "exfiltration" in distinct_stages:
                current_posture = "Exfiltration"
            elif "defense_evasion" in distinct_stages:
                current_posture = "Stealth & Evasion"
            elif "privilege_escalation" in distinct_stages or "execution" in distinct_stages:
                current_posture = "Active Host Exploitation"
            elif "credential_access" in distinct_stages:
                current_posture = "Credential Hunting"
            else:
                current_posture = "Target Reconnaissance"

        # 4. Attacker Sophistication Level
        # Consider timing (rapid scripts vs deliberate human), combinations, and evasions
        has_evasion = any(s.stage == "defense_evasion" for s in observed_stages)
        has_privesc = any(s.stage == "privilege_escalation" for s in observed_stages)
        has_c2 = any("Reverse Shell" in c.pattern_name for c in combinations)

        if not classified_attacks:
            sophistication = "Benign User / Standard Interaction"
        elif not is_meaningful_attack_sequence:
            sophistication = "Casual / Opportunistic Probe"
        elif has_evasion or has_c2:
            sophistication = "Advanced / Methodical Adversary"
        elif len(combinations) >= 2 or (has_privesc and len(distinct_stages) >= 3):
            sophistication = "Intermediate / Systematic Attacker"
        elif total_cmds > 5 and duration > 0 and (duration / max(1, total_cmds)) < 2.0:
            sophistication = "Automated Script / Fast Scanner"
        else:
            sophistication = "Novice / Script-Assisted"

        # 5. Primary Intent
        if not is_meaningful_attack_sequence:
            primary_intent = "Benign exploration or single surface probe"
        elif "exfiltration" in distinct_stages:
            primary_intent = "Data theft and system exfiltration"
        elif has_privesc:
            primary_intent = "Root/Superuser privilege escalation"
        elif "credential_access" in distinct_stages:
            primary_intent = "Credential harvesting and privilege compromise"
        elif "initial_access" in distinct_stages or "execution" in distinct_stages:
            primary_intent = "Malicious payload staging and execution"
        else:
            primary_intent = "System fingerprinting and vulnerability discovery"

        # 6. Overall Confidence Calculation
        if not classified_attacks:
            overall_conf = 0.95  # high confidence that it is benign
        elif not is_meaningful_attack_sequence:
            overall_conf = 0.55  # lower confidence when only single isolated command
        else:
            stage_confs = [s.confidence for s in observed_stages]
            combo_boost = min(0.20, len(combinations) * 0.08)
            base_conf = (sum(stage_confs) / len(stage_confs)) if stage_confs else 0.70
            overall_conf = min(0.98, base_conf + combo_boost)

        # 7. Narrative Summary
        if not is_meaningful_attack_sequence:
            if classified_attacks:
                cmd_sample = classified_attacks[0].get("command", "")
                summary = (
                    f"Session exhibited an isolated suspicious probe ('{cmd_sample}') "
                    "without subsequent attack sequencing or corroborating exploit activity."
                )
            else:
                summary = "Session contained standard benign commands with no malicious progression."
        else:
            stages_str = " -> ".join(s.replace("_", " ").title() for s in stage_seq)
            combo_str = f" Observed {len(combinations)} suspicious combinations." if combinations else ""
            summary = (
                f"Adversary progressed through sequence [{stages_str}], demonstrating {sophistication.lower()} behavior.{combo_str} "
                f"Current behavioural posture: {current_posture}."
            )

        return BehaviouralAssessment(
            primary_intent=primary_intent,
            sophistication_level=sophistication,
            current_posture=current_posture,
            progression_level=progression_level,
            overall_confidence=overall_conf,
            is_meaningful_attack_sequence=is_meaningful_attack_sequence,
            summary=summary,
        )

    def _build_explainability(
        self,
        stages: List[AttackStageRecord],
        combinations: List[SuspiciousCombination],
        shifts: List[BehaviouralShift],
        assessment: BehaviouralAssessment,
    ) -> Dict[str, Any]:
        """
        Maps every high-level conclusion to its exact empirical command evidence.
        """
        explainability: Dict[str, Any] = {
            "progression_level": {
                "conclusion": assessment.progression_level,
                "evidence_stages": [s.stage for s in stages if not s.is_inferred],
                "supporting_commands": [cmd for s in stages for cmd in s.evidence_commands],
            },
            "stages_evidence": {
                s.stage: {
                    "label": s.label,
                    "mitre_tactic_id": s.mitre_tactic_id,
                    "is_inferred": s.is_inferred,
                    "confidence": s.confidence,
                    "evidence_commands": s.evidence_commands,
                    "techniques": s.techniques,
                    "revisit_count": s.revisit_count,
                    "inferred_reason": s.inferred_reason,
                }
                for s in stages
            },
            "suspicious_combinations_evidence": [
                {
                    "pattern": c.pattern_name,
                    "severity": c.severity,
                    "commands": c.matched_commands,
                    "reasoning": c.description,
                }
                for c in combinations
            ],
            "behavioural_shifts_evidence": [
                {
                    "from_stage": s.from_stage,
                    "to_stage": s.to_stage,
                    "velocity": s.velocity,
                    "time_delta": s.time_delta_seconds,
                    "timestamp": s.timestamp,
                }
                for s in shifts
            ],
            "meaningful_attack_sequence_verdict": {
                "is_meaningful": assessment.is_meaningful_attack_sequence,
                "reasoning": (
                    "Corroborated by multi-stage transitions or correlated suspicious combinations."
                    if assessment.is_meaningful_attack_sequence
                    else "Isolated single command or benign interaction with no corroborating follow-up actions."
                ),
            },
        }
        return explainability


# Global instance
progression_analyzer = AttackProgressionAnalyzer()
