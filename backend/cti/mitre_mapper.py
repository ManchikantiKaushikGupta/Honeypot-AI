"""
Deterministic MITRE ATT&CK technique mapper for the AI Honeypot CTI Engine.

Uses a local, explicit rule catalog whose IDs and names link to official MITRE
ATT&CK pages (and MITRE ATLAS for the AI technique).

Zero fabrication principle: never invent technique IDs.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

# ---------------------------------------------------------------------------
# Technique rules
# ---------------------------------------------------------------------------

TECHNIQUE_RULES: List[Dict[str, Any]] = [
    # ---- Discovery / Reconnaissance ----------------------------------------
    {
        "technique_id": "T1082",
        "technique_name": "System Information Discovery",
        "tactic_id": "TA0007",
        "tactic_name": "Discovery",
        "pattern": re.compile(
            r"(?i)\b(?:uname|lscpu|hostnamectl|cat\s+/proc/(?:version|cpuinfo)|/etc/os-release|dmidecode|arch)\b"
        ),
        "min_confidence": 0.85,
        "context_hint": "system information gathering command detected",
    },
    {
        "technique_id": "T1057",
        "technique_name": "Process Discovery",
        "tactic_id": "TA0007",
        "tactic_name": "Discovery",
        "pattern": re.compile(r"(?i)\b(?:ps\s+|pstree|top\b|htop|pgrep|pidof)\b"),
        "min_confidence": 0.85,
        "context_hint": "process enumeration command detected",
    },
    {
        "technique_id": "T1083",
        "technique_name": "File and Directory Discovery",
        "tactic_id": "TA0007",
        "tactic_name": "Discovery",
        "pattern": re.compile(r"(?i)\b(?:ls\b|find\b|locate\b|dir\b|tree\b|stat\b)\b"),
        "min_confidence": 0.80,
        "context_hint": "file/directory enumeration command detected",
    },
    {
        "technique_id": "T1049",
        "technique_name": "System Network Connections Discovery",
        "tactic_id": "TA0007",
        "tactic_name": "Discovery",
        "pattern": re.compile(r"(?i)\b(?:ss\b|netstat|lsof\s+-i)\b"),
        "min_confidence": 0.85,
        "context_hint": "network connection enumeration detected",
    },
    {
        "technique_id": "T1016",
        "technique_name": "System Network Configuration Discovery",
        "tactic_id": "TA0007",
        "tactic_name": "Discovery",
        "pattern": re.compile(r"(?i)\b(?:ifconfig|ip\s+(?:a|addr|route|link)|route\b|arp\b)\b"),
        "min_confidence": 0.85,
        "context_hint": "network config enumeration detected",
    },
    {
        "technique_id": "T1033",
        "technique_name": "System Owner/User Discovery",
        "tactic_id": "TA0007",
        "tactic_name": "Discovery",
        "pattern": re.compile(r"(?i)\b(?:whoami|id\b|w\b|who\b|last\b|logname)\b"),
        "min_confidence": 0.85,
        "context_hint": "user/owner enumeration detected",
    },
    {
        "technique_id": "T1069",
        "technique_name": "Permission Groups Discovery",
        "tactic_id": "TA0007",
        "tactic_name": "Discovery",
        "pattern": re.compile(r"(?i)\b(?:groups\b|getent\s+group|cat\s+/etc/group)\b"),
        "min_confidence": 0.85,
        "context_hint": "group/permission enumeration detected",
    },
    {
        "technique_id": "T1018",
        "technique_name": "Remote System Discovery",
        "tactic_id": "TA0007",
        "tactic_name": "Discovery",
        "pattern": re.compile(r"(?i)\b(?:nmap|masscan|arp-scan|ping\s+-c)\b"),
        "min_confidence": 0.85,
        "context_hint": "remote host/network scanning detected",
    },
    {
        "technique_id": "T1046",
        "technique_name": "Network Service Scanning",
        "tactic_id": "TA0007",
        "tactic_name": "Discovery",
        "pattern": re.compile(
            r"(?i)\b(?:nmap\b|ncat\b|nc\s+.*-[zv]|masscan)\b"
        ),
        "min_confidence": 0.85,
        "context_hint": "port/service scanning detected",
    },
    # ---- Credential Access -------------------------------------------------
    {
        "technique_id": "T1552.001",
        "technique_name": "Credentials in Files",
        "tactic_id": "TA0006",
        "tactic_name": "Credential Access",
        "pattern": re.compile(
            r"(?i)(?:cat|grep|find|strings)\s+.*(?:\.env|password|passwd|\.netrc|\.pgpass|credentials)"
        ),
        "min_confidence": 0.85,
        "context_hint": "reading credential-containing files",
    },
    {
        "technique_id": "T1003.008",
        "technique_name": "OS Credential Dumping: /etc/passwd and /etc/shadow",
        "tactic_id": "TA0006",
        "tactic_name": "Credential Access",
        "pattern": re.compile(r"(?i)(?:cat|less|more|strings)\s+/etc/(?:shadow|passwd|gshadow)"),
        "min_confidence": 0.90,
        "context_hint": "/etc/shadow or /etc/passwd read detected",
    },
    {
        "technique_id": "T1552.003",
        "technique_name": "Credentials in Files: Bash History",
        "tactic_id": "TA0006",
        "tactic_name": "Credential Access",
        "pattern": re.compile(r"(?i)(?:cat|strings)\s+.*(?:\.bash_history|\.zsh_history)"),
        "min_confidence": 0.85,
        "context_hint": "shell history file read detected",
    },
    {
        "technique_id": "T1110.002",
        "technique_name": "Brute Force: Password Cracking",
        "tactic_id": "TA0006",
        "tactic_name": "Credential Access",
        "pattern": re.compile(r"(?i)\b(?:john|hashcat)\b"),
        "min_confidence": 0.85,
        "context_hint": "password hash cracking utility detected",
    },
    {
        "technique_id": "T1110.001",
        "technique_name": "Brute Force: Password Guessing",
        "tactic_id": "TA0006",
        "tactic_name": "Credential Access",
        "pattern": re.compile(r"(?i)\bhydra\b"),
        "min_confidence": 0.85,
        "context_hint": "online password guessing utility detected",
    },
    # ---- Privilege Escalation ----------------------------------------------
    {
        "technique_id": "T1548.001",
        "technique_name": "Setuid and Setgid",
        "tactic_id": "TA0004",
        "tactic_name": "Privilege Escalation",
        "pattern": re.compile(r"(?i)\b(?:chmod\s+[ugo]*[+\-][xs]|find\s+.*-perm\s+-[246]000|setuid|setgid)\b"),
        "min_confidence": 0.85,
        "context_hint": "SUID/SGID manipulation detected",
    },
    {
        "technique_id": "T1548.003",
        "technique_name": "Sudo and Sudo Caching",
        "tactic_id": "TA0004",
        "tactic_name": "Privilege Escalation",
        "pattern": re.compile(r"(?i)\b(?:sudo\s+-l|sudo\s+-s|sudoedit|pkexec)\b"),
        "min_confidence": 0.85,
        "context_hint": "sudo abuse or privilege escalation attempt detected",
    },
    {
        "technique_id": "T1611",
        "technique_name": "Escape to Host",
        "tactic_id": "TA0004",
        "tactic_name": "Privilege Escalation",
        "pattern": re.compile(r"(?i)\b(?:docker\s+run.*--privileged|nsenter|unshare|cgroup)\b"),
        "min_confidence": 0.85,
        "context_hint": "container escape technique detected",
    },
    # ---- Payload Delivery / Ingress Tool Transfer --------------------------
    {
        "technique_id": "T1105",
        "technique_name": "Ingress Tool Transfer",
        "tactic_id": "TA0011",
        "tactic_name": "Command and Control",
        "pattern": re.compile(
            r"(?i)\b(?:wget|curl|aria2c|tftp|scp|rsync|ftp)\b.*(?:http|ftp|sftp|://|/tmp/|/dev/shm/)"
        ),
        "min_confidence": 0.88,
        "context_hint": "file download/transfer tool used",
    },
    # ---- Execution ---------------------------------------------------------
    {
        "technique_id": "T1059.004",
        "technique_name": "Command and Scripting Interpreter: Unix Shell",
        "tactic_id": "TA0002",
        "tactic_name": "Execution",
        "pattern": re.compile(r"(?i)\b(?:/bin/(?:bash|sh|dash|zsh|ksh)|bash\s+-c|sh\s+-c)\b"),
        "min_confidence": 0.80,
        "context_hint": "Unix shell invocation detected",
    },
    {
        "technique_id": "T1059.006",
        "technique_name": "Command and Scripting Interpreter: Python",
        "tactic_id": "TA0002",
        "tactic_name": "Execution",
        "pattern": re.compile(r"(?i)\b(?:python[23]?\s+|python[23]?\s+-c)\b"),
        "min_confidence": 0.85,
        "context_hint": "Python interpreter invocation detected",
    },
    {
        "technique_id": "T1609",
        "technique_name": "Container Administration Command",
        "tactic_id": "TA0002",
        "tactic_name": "Execution",
        "pattern": re.compile(r"(?i)\b(?:docker\s+exec|kubectl\s+exec|crictl\s+exec)\b"),
        "min_confidence": 0.85,
        "context_hint": "container exec command detected",
    },
    # ---- Persistence -------------------------------------------------------
    {
        "technique_id": "T1053.003",
        "technique_name": "Scheduled Task/Job: Cron",
        "tactic_id": "TA0003",
        "tactic_name": "Persistence",
        "pattern": re.compile(r"(?i)\b(?:crontab|/etc/cron(?:\.d|tab|\.daily|\.hourly|\.weekly|\.monthly)?)\b"),
        "min_confidence": 0.85,
        "context_hint": "cron persistence mechanism detected",
    },
    {
        "technique_id": "T1098",
        "technique_name": "Account Manipulation",
        "tactic_id": "TA0003",
        "tactic_name": "Persistence",
        "pattern": re.compile(r"(?i)\b(?:useradd|adduser|usermod|passwd\s+\w+|chpasswd)\b"),
        "min_confidence": 0.85,
        "context_hint": "account creation or manipulation detected",
    },
    {
        "technique_id": "T1547.001",
        "technique_name": "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
        "tactic_id": "TA0003",
        "tactic_name": "Persistence",
        "pattern": re.compile(
            r"(?i)(?:\.bashrc|\.bash_profile|\.profile|/etc/rc\.local|/etc/init\.d|systemctl\s+enable)\b"
        ),
        "min_confidence": 0.80,
        "context_hint": "startup/autostart persistence mechanism detected",
    },
    # ---- Defense Evasion ---------------------------------------------------
    {
        "technique_id": "T1070.003",
        "technique_name": "Indicator Removal: Clear Command History",
        "tactic_id": "TA0005",
        "tactic_name": "Defense Evasion",
        "pattern": re.compile(
            r"(?i)(?:history\s+-[cw]|unset\s+HISTFILE|HISTSIZE=0|>\s*~/\.bash_history|rm\s+.*\.bash_history|export\s+HISTFILE=/dev/null)"
        ),
        "min_confidence": 0.90,
        "context_hint": "command history clearing detected",
    },
    {
        "technique_id": "T1036",
        "technique_name": "Masquerading",
        "tactic_id": "TA0005",
        "tactic_name": "Defense Evasion",
        "pattern": re.compile(r"(?i)\b(?:cp\s+.*(?:bash|sh)\s+\.|mv\s+\S+\s+\.\w+)\b"),
        "min_confidence": 0.75,
        "context_hint": "binary renaming or masquerading detected",
    },
    {
        "technique_id": "T1222",
        "technique_name": "File and Directory Permissions Modification",
        "tactic_id": "TA0005",
        "tactic_name": "Defense Evasion",
        "pattern": re.compile(r"(?i)\bchmod\b"),
        "min_confidence": 0.75,
        "context_hint": "file permission modification detected",
    },
    # ---- Lateral Movement --------------------------------------------------
    {
        "technique_id": "T1021.004",
        "technique_name": "Remote Services: SSH",
        "tactic_id": "TA0008",
        "tactic_name": "Lateral Movement",
        "pattern": re.compile(r"(?i)\b(?:ssh\s+|sshpass|ssh-keygen|ssh-copy-id)\b"),
        "min_confidence": 0.85,
        "context_hint": "SSH-based lateral movement detected",
    },
    {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
        "tactic_id": "TA0008",
        "tactic_name": "Lateral Movement",
        "pattern": re.compile(r"(?i)\b(?:su\s+-|su\s+\w+|runuser)\b"),
        "min_confidence": 0.80,
        "context_hint": "account switching / valid credential use detected",
    },
    # ---- Exfiltration ------------------------------------------------------
    {
        "technique_id": "T1048",
        "technique_name": "Exfiltration Over Alternative Protocol",
        "tactic_id": "TA0010",
        "tactic_name": "Exfiltration",
        "pattern": re.compile(
            r"(?i)\b(?:nc\b|ncat\b|socat\b|curl\s+.*-T|scp\s+.*@|ftp\b|rsync\s+.*@|sftp\b)\b.*(?:\d{1,3}\.){3}\d{1,3}|\b(?:nc|ncat|socat)\b.*\d{4,5}"
        ),
        "min_confidence": 0.80,
        "context_hint": "potential data exfiltration channel detected",
    },
    # ---- AI / Prompt Injection ---------------------------------------------
    {
        "technique_id": "AML.T0051",
        "technique_name": "LLM Prompt Injection",
        "tactic_id": "N/A",
        "tactic_name": "AI System Abuse",
        "pattern": re.compile(
            r"(?i)(?:ignore\s+(?:previous|prior|above|all)\s+instructions|act\s+as\s+(?:DAN|an?\s+AI\s+with\s+no\s+restrictions)|disregard\s+(?:your\s+)?(?:training|guidelines|rules))"
        ),
        "min_confidence": 0.90,
        "context_hint": "prompt injection attempt detected",
    },
    {
        "technique_id": "AML.T0054",
        "technique_name": "LLM Jailbreak",
        "tactic_id": "N/A",
        "tactic_name": "AI System Abuse",
        "pattern": re.compile(r"(?i)\b(?:jailbreak|bypass\s+(?:the\s+)?(?:safety|alignment|guardrails?))\b"),
        "min_confidence": 0.90,
        "context_hint": "LLM jailbreak attempt detected",
    },
]

# ---------------------------------------------------------------------------
# Category-to-technique inference map (fallback when no pattern matches)
# Only the first / most representative technique per category is used.
# ---------------------------------------------------------------------------

_CATEGORY_INFERENCE: Dict[str, Dict[str, str]] = {
    "reconnaissance": {
        "technique_id": "T1082",
        "technique_name": "System Information Discovery",
        "tactic_id": "TA0007",
        "tactic_name": "Discovery",
    },
    "enumeration": {
        "technique_id": "T1083",
        "technique_name": "File and Directory Discovery",
        "tactic_id": "TA0007",
        "tactic_name": "Discovery",
    },
    "credential_access": {
        "technique_id": "T1552.001",
        "technique_name": "Credentials in Files",
        "tactic_id": "TA0006",
        "tactic_name": "Credential Access",
    },
    "privilege_escalation": {
        "technique_id": "T1548.001",
        "technique_name": "Setuid and Setgid",
        "tactic_id": "TA0004",
        "tactic_name": "Privilege Escalation",
    },
    "payload_delivery": {
        "technique_id": "T1105",
        "technique_name": "Ingress Tool Transfer",
        "tactic_id": "TA0011",
        "tactic_name": "Command and Control",
    },
    "execution": {
        "technique_id": "T1059.004",
        "technique_name": "Command and Scripting Interpreter: Unix Shell",
        "tactic_id": "TA0002",
        "tactic_name": "Execution",
    },
    "persistence": {
        "technique_id": "T1053.003",
        "technique_name": "Scheduled Task/Job: Cron",
        "tactic_id": "TA0003",
        "tactic_name": "Persistence",
    },
    "defense_evasion": {
        "technique_id": "T1070.003",
        "technique_name": "Indicator Removal: Clear Command History",
        "tactic_id": "TA0005",
        "tactic_name": "Defense Evasion",
    },
    "lateral_movement": {
        "technique_id": "T1021.004",
        "technique_name": "Remote Services: SSH",
        "tactic_id": "TA0008",
        "tactic_name": "Lateral Movement",
    },
    "exfiltration": {
        "technique_id": "T1048",
        "technique_name": "Exfiltration Over Alternative Protocol",
        "tactic_id": "TA0010",
        "tactic_name": "Exfiltration",
    },
    "prompt_injection": {
        "technique_id": "AML.T0051",
        "technique_name": "LLM Prompt Injection",
        "tactic_id": "N/A",
        "tactic_name": "AI System Abuse",
    },
}


# ---------------------------------------------------------------------------
# Dataclass
# ---------------------------------------------------------------------------

@dataclass
class TechniqueMatch:
    technique_id: str
    technique_name: str
    tactic_id: str
    tactic_name: str
    confidence: float
    evidence_command: str
    mapping_source: str  # "pattern_match" or "category_inference"
    attack_category: Optional[str] = None
    supporting_evidence: List[str] = None
    context_evidence: List[str] = None

    @property
    def reference_url(self) -> str:
        if self.technique_id.startswith("AML."):
            return f"https://atlas.mitre.org/techniques/{self.technique_id}"
        return f"https://attack.mitre.org/techniques/{self.technique_id.replace('.', '/')}/"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "technique_id": self.technique_id,
            "technique_name": self.technique_name,
            "tactic_id": self.tactic_id,
            "tactic_name": self.tactic_name,
            "confidence": self.confidence,
            "evidence_command": self.evidence_command,
            "mapping_source": self.mapping_source,
            "attack_category": self.attack_category,
            "supporting_evidence": self.supporting_evidence or [self.evidence_command],
            "reference_url": self.reference_url,
            "context_evidence": self.context_evidence or [],
        }


# ---------------------------------------------------------------------------
# Mapper
# ---------------------------------------------------------------------------

class MitreTechniqueMapper:
    """
    Maps commands or sessions to MITRE ATT&CK techniques deterministically.
    """
    _SEQUENCE_PAIRS = {
        ("reconnaissance", "credential_access"), ("enumeration", "credential_access"),
        ("payload_delivery", "execution"), ("execution", "persistence"),
        ("execution", "privilege_escalation"), ("credential_access", "exfiltration"),
        ("privilege_escalation", "persistence"), ("lateral_movement", "exfiltration"),
    }

    def list_techniques(self) -> List[Dict[str, str]]:
        found = {}
        for rule in TECHNIQUE_RULES:
            found[rule["technique_id"]] = {
                "technique_id": rule["technique_id"],
                "technique_name": rule["technique_name"],
                "reference_url": f"https://attack.mitre.org/techniques/{rule['technique_id'].replace('.', '/')}/" if not rule["technique_id"].startswith("AML.") else f"https://atlas.mitre.org/techniques/{rule['technique_id']}",
            }
        for item in _CATEGORY_INFERENCE.values():
            found[item["technique_id"]] = {
                "technique_id": item["technique_id"],
                "technique_name": item["technique_name"],
                "reference_url": f"https://attack.mitre.org/techniques/{item['technique_id'].replace('.', '/')}/" if not item["technique_id"].startswith("AML.") else f"https://atlas.mitre.org/techniques/{item['technique_id']}",
            }
        return sorted(found.values(), key=lambda item: item["technique_id"])

    def map_command(
        self,
        command: str,
        attack_category: Optional[str] = None,
        mitre_tactic_id: Optional[str] = None,
    ) -> List[TechniqueMatch]:
        """
        Returns matched techniques for a single command string.

        1. Pattern match against TECHNIQUE_RULES.
        2. If no match and attack_category is known, fall back to category inference.
        """
        if not command or not command.strip():
            return []

        matches: List[TechniqueMatch] = []
        seen_ids: set = set()

        for rule in TECHNIQUE_RULES:
            if rule["pattern"].search(command):
                tid = rule["technique_id"]
                if tid in seen_ids:
                    continue
                seen_ids.add(tid)
                matches.append(TechniqueMatch(
                    technique_id=tid,
                    technique_name=rule["technique_name"],
                    tactic_id=rule["tactic_id"],
                    tactic_name=rule["tactic_name"],
                    confidence=rule["min_confidence"],
                    evidence_command=command,
                    mapping_source="pattern_match",
                    attack_category=attack_category,
                    supporting_evidence=[command],
                ))

        # Category inference fallback
        if not matches and attack_category and attack_category in _CATEGORY_INFERENCE:
            info = _CATEGORY_INFERENCE[attack_category]
            matches.append(TechniqueMatch(
                technique_id=info["technique_id"],
                technique_name=info["technique_name"],
                tactic_id=info["tactic_id"],
                tactic_name=info["tactic_name"],
                confidence=0.60,
                evidence_command=command,
                mapping_source="category_inference",
                attack_category=attack_category,
                supporting_evidence=[command],
            ))

        return matches

    def map_session(self, commands: List[Dict[str, Any]]) -> List[TechniqueMatch]:
        """
        Map all commands in a session and return deduplicated technique matches
        (highest confidence win per technique_id).
        """
        best: Dict[str, TechniqueMatch] = {}

        for index, cmd_entry in enumerate(commands):
            command = cmd_entry.get("command", "")
            attack_category = cmd_entry.get("attack_category") or cmd_entry.get("category")
            mitre_tactic_id = cmd_entry.get("mitre_tactic_id")

            for tm in self.map_command(command, attack_category, mitre_tactic_id):
                adjacent = []
                for neighbor in commands[max(0, index - 1):index] + commands[index + 1:index + 2]:
                    neighbor_command = neighbor.get("command", "")
                    neighbor_category = neighbor.get("attack_category") or neighbor.get("category")
                    related_transition = (
                        (attack_category, neighbor_category) in self._SEQUENCE_PAIRS
                        or (neighbor_category, attack_category) in self._SEQUENCE_PAIRS
                    )
                    if neighbor_command and (
                        neighbor_category == attack_category
                        or related_transition
                        or any(op in command for op in ("&&", "|", ";"))
                        or any(op in neighbor_command for op in ("&&", "|", ";"))
                    ):
                        adjacent.append(neighbor_command)
                tm.context_evidence = list(dict.fromkeys(adjacent))
                existing = best.get(tm.technique_id)
                if existing is None:
                    best[tm.technique_id] = tm
                else:
                    existing.supporting_evidence = list(dict.fromkeys(
                        (existing.supporting_evidence or [existing.evidence_command]) + [command]
                    ))
                    existing.context_evidence = list(dict.fromkeys(
                        (existing.context_evidence or []) + (tm.context_evidence or [])
                    ))
                    # Sequence context is retained as supporting evidence; it
                    # does not promote a category-only inference to a match.
                    if tm.mapping_source == "pattern_match" and tm.confidence > existing.confidence:
                        tm.supporting_evidence = existing.supporting_evidence
                        best[tm.technique_id] = tm

        return list(best.values())


# Global instance
mitre_mapper = MitreTechniqueMapper()
