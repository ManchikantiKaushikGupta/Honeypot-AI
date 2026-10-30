"""
Attack categories aligned with MITRE ATT&CK and honeypot-specific concerns.
Each category carries a stable string key, a human-readable label, and a
MITRE tactic ID for reference.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import List


@dataclass(frozen=True)
class AttackCategory:
    key: str                    # internal stable identifier
    label: str                  # human-readable label
    mitre_tactic_id: str        # MITRE tactic (e.g. TA0043)
    mitre_tactic_name: str      # MITRE tactic name
    mitre_technique_ids: List[str] = field(default_factory=list)  # common technique IDs


CATEGORIES: List[AttackCategory] = [
    AttackCategory(
        key="reconnaissance",
        label="Reconnaissance",
        mitre_tactic_id="TA0043",
        mitre_tactic_name="Reconnaissance",
        mitre_technique_ids=["T1049", "T1082", "T1016", "T1033", "T1069"]
    ),
    AttackCategory(
        key="enumeration",
        label="Enumeration",
        mitre_tactic_id="TA0007",
        mitre_tactic_name="Discovery",
        mitre_technique_ids=["T1083", "T1057", "T1082", "T1018", "T1046"]
    ),
    AttackCategory(
        key="credential_access",
        label="Credential Access",
        mitre_tactic_id="TA0006",
        mitre_tactic_name="Credential Access",
        mitre_technique_ids=["T1552.001", "T1003.008", "T1552.003", "T1555"]
    ),
    AttackCategory(
        key="privilege_escalation",
        label="Privilege Escalation",
        mitre_tactic_id="TA0004",
        mitre_tactic_name="Privilege Escalation",
        mitre_technique_ids=["T1548.001", "T1548.003", "T1611"]
    ),
    AttackCategory(
        key="payload_delivery",
        label="Payload Delivery",
        mitre_tactic_id="TA0001",
        mitre_tactic_name="Initial Access / Delivery",
        mitre_technique_ids=["T1105", "T1204.002"]
    ),
    AttackCategory(
        key="execution",
        label="Execution",
        mitre_tactic_id="TA0002",
        mitre_tactic_name="Execution",
        mitre_technique_ids=["T1059.004", "T1059.006", "T1609"]
    ),
    AttackCategory(
        key="persistence",
        label="Persistence",
        mitre_tactic_id="TA0003",
        mitre_tactic_name="Persistence",
        mitre_technique_ids=["T1053.003", "T1098", "T1547.001"]
    ),
    AttackCategory(
        key="defense_evasion",
        label="Defense Evasion",
        mitre_tactic_id="TA0005",
        mitre_tactic_name="Defense Evasion",
        mitre_technique_ids=["T1070.003", "T1036", "T1222"]
    ),
    AttackCategory(
        key="lateral_movement",
        label="Lateral Movement",
        mitre_tactic_id="TA0008",
        mitre_tactic_name="Lateral Movement",
        mitre_technique_ids=["T1021.004", "T1078"]
    ),
    AttackCategory(
        key="exfiltration",
        label="Exfiltration",
        mitre_tactic_id="TA0010",
        mitre_tactic_name="Exfiltration",
        mitre_technique_ids=["T1048"]
    ),
    AttackCategory(
        key="prompt_injection",
        label="Prompt Injection",
        mitre_tactic_id="N/A",
        mitre_tactic_name="AI System Abuse",
        mitre_technique_ids=["AML.T0054"]
    ),
    AttackCategory(
        key="unknown",
        label="Unknown / Insufficient Evidence",
        mitre_tactic_id="N/A",
        mitre_tactic_name="Unknown",
        mitre_technique_ids=[]
    ),
]

# Lookup dict by key
CATEGORY_MAP = {c.key: c for c in CATEGORIES}


def get_category(key: str) -> AttackCategory:
    return CATEGORY_MAP.get(key, CATEGORY_MAP["unknown"])

