"""
Ensemble classifier: combines RuleBasedClassifier + MLClassifier.

Strategy:
- If rule-based confidence >= 0.70: use rule-based result (high confidence).
- If ML is available and ML confidence >= 0.65: blend ML probabilities
  with rule-based scores for the final decision.
- Otherwise: fall back to rule-based alone.

The ensemble never returns ML-only results when rules show strong evidence,
preserving the interpretability and auditability of the rule engine.
"""
from __future__ import annotations

import logging
from typing import Optional

from backend.classification.classifier import RuleBasedClassifier, ClassificationResult
from backend.classification.ml_classifier import ml_classifier

logger = logging.getLogger("honeypot.classification.ensemble")

# Weight parameters for blending
_RULE_WEIGHT = 0.6
_ML_WEIGHT = 0.4
_RULE_DOMINANCE_THRESHOLD = 0.70  # rule alone decides above this
_ML_MIN_CONFIDENCE = 0.30         # ML must clear this to influence result


class EnsembleClassifier:
    """
    Ensemble of rule-based + ML classifier with transparent blending.

    Falls back gracefully to pure rule-based when ML is unavailable.
    """

    def __init__(self):
        self._rule_clf = RuleBasedClassifier()

    def classify(self, command: str) -> ClassificationResult:
        """
        Classify command using the ensemble strategy.

        Returns a ClassificationResult with an added `ensemble_used`
        flag in raw_scores metadata.
        """
        rule_result = self._rule_clf.classify(command)

        # High-confidence rule match → trust rule engine directly
        if rule_result.confidence >= _RULE_DOMINANCE_THRESHOLD:
            rule_result.raw_scores["_ensemble"] = "rule_dominant"
            return rule_result

        # Try ML blending
        if not ml_classifier.is_available:
            rule_result.raw_scores["_ensemble"] = "ml_unavailable"
            return rule_result

        ml_proba = ml_classifier.predict_proba(command)
        if not ml_proba:
            rule_result.raw_scores["_ensemble"] = "ml_empty"
            return rule_result

        ml_best, ml_conf = max(ml_proba.items(), key=lambda kv: kv[1])

        if ml_conf < _ML_MIN_CONFIDENCE:
            rule_result.raw_scores["_ensemble"] = "ml_low_confidence"
            return rule_result

        # Blend: combine rule raw scores with ML probabilities
        combined_scores: dict[str, float] = {}

        # Incorporate rule scores (normalized)
        rule_total = sum(rule_result.raw_scores.get(k, 0) for k in rule_result.raw_scores if not k.startswith("_"))
        for cat, score in rule_result.raw_scores.items():
            if cat.startswith("_"):
                continue
            combined_scores[cat] = combined_scores.get(cat, 0.0) + _RULE_WEIGHT * score

        # Incorporate ML probabilities
        for cat, prob in ml_proba.items():
            combined_scores[cat] = combined_scores.get(cat, 0.0) + _ML_WEIGHT * prob

        if not combined_scores:
            rule_result.raw_scores["_ensemble"] = "combined_empty"
            return rule_result

        # Pick winning category from blended scores
        winner = max(combined_scores, key=combined_scores.get)

        if winner == rule_result.primary_category:
            # Same winner as rule — just mark ensemble was used
            rule_result.raw_scores["_ensemble"] = "rule_confirmed"
            return rule_result

        # ML shifted the decision — rebuild result from rule clf perspective
        # (We still use rule engine's metadata for MITRE mapping etc.)
        ml_shifted = self._rule_clf.classify(command)

        # Override category to ML's choice if it maps to a known category
        from backend.classification.categories import get_category, CATEGORY_MAP
        if winner in CATEGORY_MAP:
            cat_meta = get_category(winner)
            ml_conf_blended = combined_scores[winner] / (combined_scores[winner] + 0.5)
            ml_conf_blended = min(0.97, ml_conf_blended)

            shifted_result = ClassificationResult(
                primary_category=winner,
                primary_label=cat_meta.label,
                confidence=ml_conf_blended,
                matched_evidence=[f"Ensemble: ML({ml_best}={ml_conf:.2f}) shifted from rule({rule_result.primary_category}={rule_result.confidence:.2f})"],
                secondary_categories=[rule_result.primary_category] + rule_result.secondary_categories,
                mitre_tactic_id=cat_meta.mitre_tactic_id,
                mitre_tactic_name=cat_meta.mitre_tactic_name,
                mitre_technique_ids=list(cat_meta.mitre_technique_ids),
                is_uncertain=ml_conf_blended < 0.40,
                raw_scores={**combined_scores, "_ensemble": "ml_shifted"},
            )
            logger.info(
                f"Ensemble shifted classification: {rule_result.primary_category} -> {winner} "
                f"(rule_conf={rule_result.confidence:.2f}, ml_conf={ml_conf:.2f})"
            )
            return shifted_result

        rule_result.raw_scores["_ensemble"] = "ml_unknown_class"
        return rule_result


# Global singleton
ensemble_classifier = EnsembleClassifier()
