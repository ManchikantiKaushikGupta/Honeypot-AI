"""
Attack-chain and kill-chain sequencing for the AI Honeypot CTI Engine.

Reconstructs the chronological progression of attacker behavior across
MITRE ATT&CK tactics and kill-chain phases.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional

KILL_CHAIN_ORDER = [
    "reconnaissance",
    "enumeration",
    "credential_access",
    "privilege_escalation",
    "payload_delivery",
    "execution",
    "persistence",
    "defense_evasion",
    "lateral_movement",
    "exfiltration",
    "prompt_injection"
]


@dataclass
class AttackStage:
    stage_index: int
    category: str
    label: str
    mitre_tactic_id: str
    commands: List[str]
    start_time: str
    end_time: str
    command_count: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "stage_index": self.stage_index,
            "category": self.category,
            "label": self.label,
            "mitre_tactic_id": self.mitre_tactic_id,
            "commands": self.commands,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "command_count": self.command_count
        }


@dataclass
class AttackChainSummary:
    session_id: str
    total_commands: int
    stages: List[AttackStage]
    unique_tactics: List[str]
    progression_level: str
    transitions: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "total_commands": self.total_commands,
            "stages": [s.to_dict() for s in self.stages],
            "unique_tactics": self.unique_tactics,
            "progression_level": self.progression_level,
            "transitions": self.transitions
        }


class AttackChainSequencer:
    """
    Sequences commands in a session into logical attack stages and computes progression.
    """

    def sequence_session(self, session_id: str, commands: List[Dict[str, Any]]) -> AttackChainSummary:
        if not commands:
            return AttackChainSummary(
                session_id=session_id,
                total_commands=0,
                stages=[],
                unique_tactics=[],
                progression_level="No Activity",
                transitions=[]
            )

        stages: List[AttackStage] = []
        current_cat: Optional[str] = None
        current_stage_cmds: List[str] = []
        current_label = ""
        current_tactic = "N/A"
        current_start = ""
        current_end = ""
        stage_idx = 1

        for c in commands:
            cat = c.get("attack_category") or "unknown"
            label = c.get("attack_label") or "Unknown"
            tactic = c.get("mitre_tactic_id") or "N/A"
            cmd_text = c.get("command", "")
            ts = c.get("timestamp", "")

            if cat != current_cat:
                if current_stage_cmds and current_cat:
                    stages.append(AttackStage(
                        stage_index=stage_idx,
                        category=current_cat,
                        label=current_label,
                        mitre_tactic_id=current_tactic,
                        commands=list(current_stage_cmds),
                        start_time=current_start,
                        end_time=current_end,
                        command_count=len(current_stage_cmds)
                    ))
                    stage_idx += 1

                current_cat = cat
                current_label = label
                current_tactic = tactic
                current_stage_cmds = [cmd_text]
                current_start = ts
                current_end = ts
            else:
                current_stage_cmds.append(cmd_text)
                current_end = ts

        if current_stage_cmds and current_cat:
            stages.append(AttackStage(
                stage_index=stage_idx,
                category=current_cat,
                label=current_label,
                mitre_tactic_id=current_tactic,
                commands=list(current_stage_cmds),
                start_time=current_start,
                end_time=current_end,
                command_count=len(current_stage_cmds)
            ))

        # Detected category transitions
        transitions: List[str] = []
        for i in range(len(stages) - 1):
            s1 = stages[i].label
            s2 = stages[i + 1].label
            if s1 != s2:
                transitions.append(f"{s1} -> {s2}")

        # Unique MITRE tactics
        observed_tactics: List[str] = []
        for s in stages:
            if s.mitre_tactic_id and s.mitre_tactic_id != "N/A" and s.mitre_tactic_id not in observed_tactics:
                observed_tactics.append(s.mitre_tactic_id)

        # Progression level determination
        observed_cats = {s.category for s in stages if s.category != "unknown"}
        progression = self._determine_progression(observed_cats)

        return AttackChainSummary(
            session_id=session_id,
            total_commands=len(commands),
            stages=stages,
            unique_tactics=observed_tactics,
            progression_level=progression,
            transitions=transitions
        )

    def _determine_progression(self, observed_cats: set) -> str:
        if not observed_cats:
            return "Benign / Ambiguous"
        if "exfiltration" in observed_cats:
            return "Data Exfiltration"
        if "defense_evasion" in observed_cats or "persistence" in observed_cats:
            return "Post-Exploitation & Persistence"
        if "privilege_escalation" in observed_cats or "payload_delivery" in observed_cats or "execution" in observed_cats:
            return "Active Exploitation / Escalation"
        if "credential_access" in observed_cats:
            return "Credential Access"
        if "reconnaissance" in observed_cats or "enumeration" in observed_cats:
            return "Initial Reconnaissance & Discovery"
        if "prompt_injection" in observed_cats:
            return "Prompt Injection / AI Manipulation"
        return "Unclassified Activity"


# Global instance
attack_chain_sequencer = AttackChainSequencer()

