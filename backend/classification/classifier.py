"""
Rule-based attack classifier.

classify(command) → ClassificationResult
  primary_category     – key of the top-scoring category (str)
  primary_label        – human-readable label (str)
  confidence           – [0.0, 1.0] float (never exact 1.0 when rule-based)
  matched_evidence     – list of evidence strings from matched rules
  secondary_categories – other categories that also fired
  mitre_tactic_id      – MITRE tactic of primary category
  mitre_tactic_name    – MITRE tactic name
  mitre_technique_ids  – MITRE technique IDs for primary category
  is_uncertain         – True when confidence < UNCERTAINTY_THRESHOLD
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import List, Dict

from backend.classification.categories import get_category, CATEGORY_MAP
from backend.classification.rules import _RULES

logger = logging.getLogger("honeypot.classification.classifier")

UNCERTAINTY_THRESHOLD = 0.40   # below this → flag as uncertain
MAX_CONFIDENCE = 0.97           # rule-based can never be "certain"


@dataclass
class ClassificationResult:
    """Structured output of the attack classifier."""
    primary_category: str
    primary_label: str
    confidence: float
    matched_evidence: List[str]
    secondary_categories: List[str]
    mitre_tactic_id: str
    mitre_tactic_name: str
    mitre_technique_ids: List[str]
    is_uncertain: bool
    raw_scores: Dict[str, float] = field(default_factory=dict)
    classification_method: str = "rule-based"

    def to_dict(self) -> dict:
        return {
            "primary_category": self.primary_category,
            "primary_label": self.primary_label,
            "confidence": round(self.confidence, 4),
            "matched_evidence": self.matched_evidence,
            "secondary_categories": self.secondary_categories,
            "mitre_tactic_id": self.mitre_tactic_id,
            "mitre_tactic_name": self.mitre_tactic_name,
            "mitre_technique_ids": self.mitre_technique_ids,
            "is_uncertain": self.is_uncertain,
            "classification_method": self.classification_method,
        }


class RuleBasedClassifier:
    """
    Transparent rule-based attack classifier.

    All rules are statically defined in rules.py.  The classifier is
    deterministic, fast, and requires no training data.  It serves as the
    Phase 5 baseline; a Scikit-learn model can be added later if a labeled
    dataset with measurable benefit is available.
    """

    def classify(self, command: str) -> ClassificationResult:
        """
        Classify a single command string and return a structured result.
        The command is lower-cased for keyword matching but kept original
        for regex matching (regexes carry (?i) internally).
        """
        if not command or not command.strip():
            return self._unknown("Empty command")

        lower_cmd = command.lower().strip()
        category_scores: Dict[str, float] = {}
        category_evidence: Dict[str, List[str]] = {}

        for rule in _RULES:
            matched = False

            # Regex match takes priority
            if rule.regex is not None:
                try:
                    if rule.regex.search(command):
                        matched = True
                except Exception as e:
                    logger.warning(f"Regex error during classification: {e}")

            # Keyword match (substring, lower-cased)
            if not matched and rule.keywords:
                for kw in rule.keywords:
                    if kw.lower() in lower_cmd:
                        matched = True
                        break

            if matched:
                cat = rule.category
                category_scores[cat] = category_scores.get(cat, 0.0) + rule.weight
                category_evidence.setdefault(cat, [])
                if rule.evidence and rule.evidence not in category_evidence[cat]:
                    category_evidence[cat].append(rule.evidence)

        if not category_scores:
            return self._unknown("No rules matched")

        # Primary category: highest cumulative weight
        primary_key = max(category_scores, key=lambda k: category_scores[k])
        raw_confidence = category_scores[primary_key]

        # Normalise to [0, MAX_CONFIDENCE]:
        # A single rule with weight 1.0 → ~0.70 confidence (not certain).
        # Multiple rules stacking → approaches MAX_CONFIDENCE asymptotically.
        normalised = min(MAX_CONFIDENCE, raw_confidence / (raw_confidence + 0.5))

        primary_cat = get_category(primary_key)
        evidence = category_evidence.get(primary_key, [])

        # Secondary categories: all others that fired (sorted by score desc)
        secondary = [
            k for k in sorted(category_scores, key=lambda k: category_scores[k], reverse=True)
            if k != primary_key
        ]

        is_uncertain = normalised < UNCERTAINTY_THRESHOLD

        return ClassificationResult(
            primary_category=primary_key,
            primary_label=primary_cat.label,
            confidence=normalised,
            matched_evidence=evidence,
            secondary_categories=secondary,
            mitre_tactic_id=primary_cat.mitre_tactic_id,
            mitre_tactic_name=primary_cat.mitre_tactic_name,
            mitre_technique_ids=list(primary_cat.mitre_technique_ids),
            is_uncertain=is_uncertain,
            raw_scores=dict(category_scores),
        )

    def _unknown(self, reason: str) -> ClassificationResult:
        cat = get_category("unknown")
        return ClassificationResult(
            primary_category="unknown",
            primary_label=cat.label,
            confidence=0.0,
            matched_evidence=[reason],
            secondary_categories=[],
            mitre_tactic_id=cat.mitre_tactic_id,
            mitre_tactic_name=cat.mitre_tactic_name,
            mitre_technique_ids=[],
            is_uncertain=True,
            raw_scores={},
        )


# Global singleton
classifier = RuleBasedClassifier()

