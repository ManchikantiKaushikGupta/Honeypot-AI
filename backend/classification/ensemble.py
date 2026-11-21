"""
Ensemble classifier: combines RuleBasedClassifier + MLClassifier.

Strategy:
- Rule Dominance: If rule-based confidence >= 0.65 with distinct rule evidence,
  trust the deterministic rule engine directly.
- ML Generalization: If rules yield "unknown" (or insufficient evidence) but ML
  has high confidence (>= 0.50) in a known attack class, ML guides the decision.
- Blending: If rules have moderate confidence (< 0.65) and ML provides probability
  scores, blend rule weights (60%) and ML probabilities (40%).
- Safety Guardrail: A low-confidence ML prediction is never allowed to override
  a strong deterministic rule.
- Ambiguity Detection: Flag commands where competing categories are within a narrow margin.
- Duplicate Prevention: Internal LRU cache prevents redundant re-evaluation.
- Fallback: Gracefully falls back to pure rule-based when ML is unavailable or fails.
"""
from __future__ import annotations

import logging
from collections import OrderedDict
from typing import Optional, Dict

from backend.classification.classifier import RuleBasedClassifier, ClassificationResult
from backend.classification.categories import get_category, CATEGORY_MAP
from backend.classification.ml_classifier import ml_classifier

logger = logging.getLogger("honeypot.classification.ensemble")

# Ensemble blending hyperparameters
_RULE_WEIGHT = 0.60
_ML_WEIGHT = 0.40
_RULE_DOMINANCE_THRESHOLD = 0.65   # Rule dominates if confidence >= 0.65
_ML_DECISIVE_THRESHOLD = 0.28      # ML guides unknown commands if probability >= 0.28 with margin
_ML_OVERRIDE_THRESHOLD = 0.45      # ML must reach this with strong margin to override a weak rule
_AMBIGUITY_MARGIN = 0.06           # Score difference below which input is flagged ambiguous


class EnsembleClassifier:
    """
    Ensemble of rule-based + ML classifier with confidence-aware decision logic.

    Maintains the ClassificationResult schema and tags each decision with
    the classification_method: "rule-based", "ml", or "ensemble".
    """

    def __init__(self, cache_size: int = 1024):
        self._rule_clf = RuleBasedClassifier()
        self._cache: OrderedDict[str, ClassificationResult] = OrderedDict()
        self._cache_size = cache_size

    def clear_cache(self) -> None:
        """Clear the duplicate-prevention classification cache."""
        self._cache.clear()

    def classify(self, command: str) -> ClassificationResult:
        """
        Classify a command using the confidence-aware ensemble strategy.
        Prevents duplicate re-classification via caching.
        """
        if not command or not command.strip():
            return self._rule_clf.classify(command)

        cache_key = command.strip()
        if cache_key in self._cache:
            self._cache.move_to_end(cache_key)
            return self._cache[cache_key]

        result = self._classify_uncached(command)

        # Cache result
        if len(self._cache) >= self._cache_size:
            self._cache.popitem(last=False)
        self._cache[cache_key] = result

        return result

    def _classify_uncached(self, command: str) -> ClassificationResult:
        rule_result = self._rule_clf.classify(command)

        # 1. High-confidence deterministic rule match -> trust rule engine directly
        if rule_result.confidence >= _RULE_DOMINANCE_THRESHOLD and rule_result.primary_category != "unknown":
            rule_result.classification_method = "rule-based"
            rule_result.raw_scores["_ensemble"] = "rule_dominant"
            return rule_result

        # 2. Check ML availability
        if not ml_classifier.is_available:
            rule_result.classification_method = "rule-based"
            rule_result.raw_scores["_ensemble"] = "ml_unavailable"
            return rule_result

        # 3. Query ML classifier
        ml_proba = ml_classifier.predict_proba(command)
        if not ml_proba:
            rule_result.classification_method = "rule-based"
            rule_result.raw_scores["_ensemble"] = "ml_empty"
            return rule_result

        ml_best, ml_conf = max(ml_proba.items(), key=lambda kv: kv[1])

        # 4. If rule returned "unknown" / benign
        if rule_result.primary_category == "unknown":
            # If ML also uncertain or predicts unknown -> remain unknown/benign
            if ml_best == "unknown" or ml_conf < _ML_DECISIVE_THRESHOLD:
                rule_result.classification_method = "rule-based"
                rule_result.raw_scores = {**ml_proba, "_ensemble": "benign_or_unknown"}
                return rule_result

            # ML detects a recognized attack category with high confidence
            if ml_best in CATEGORY_MAP:
                cat_meta = get_category(ml_best)
                secondary = [
                    k for k, p in sorted(ml_proba.items(), key=lambda kv: kv[1], reverse=True)
                    if k != ml_best and p > 0.15 and k != "unknown"
                ]
                is_uncertain = ml_conf < 0.45
                return ClassificationResult(
                    primary_category=ml_best,
                    primary_label=cat_meta.label,
                    confidence=round(min(0.95, ml_conf), 4),
                    matched_evidence=[f"ML Classifier pattern match ({ml_best} conf={ml_conf:.2f})"],
                    secondary_categories=secondary,
                    mitre_tactic_id=cat_meta.mitre_tactic_id,
                    mitre_tactic_name=cat_meta.mitre_tactic_name,
                    mitre_technique_ids=list(cat_meta.mitre_technique_ids),
                    is_uncertain=is_uncertain,
                    raw_scores={**ml_proba, "_ensemble": "ml_guided"},
                    classification_method="ml",
                )

        # 5. Rule matched with weak/moderate confidence (< _RULE_DOMINANCE_THRESHOLD)
        # Blend rule raw scores with ML probabilities
        combined_scores: Dict[str, float] = {}

        # Normalize rule scores
        clean_rule_scores = {k: v for k, v in rule_result.raw_scores.items() if not k.startswith("_")}
        rule_max = max(clean_rule_scores.values()) if clean_rule_scores else 1.0

        for cat, score in clean_rule_scores.items():
            norm_score = score / rule_max if rule_max > 0 else score
            combined_scores[cat] = combined_scores.get(cat, 0.0) + _RULE_WEIGHT * norm_score

        for cat, prob in ml_proba.items():
            combined_scores[cat] = combined_scores.get(cat, 0.0) + _ML_WEIGHT * prob

        if not combined_scores:
            rule_result.classification_method = "rule-based"
            rule_result.raw_scores["_ensemble"] = "blend_empty"
            return rule_result

        # Identify top categories from blended scores
        sorted_blended = sorted(combined_scores.items(), key=lambda kv: kv[1], reverse=True)
        winner, top_score = sorted_blended[0]
        runner_up_margin = (top_score - sorted_blended[1][1]) if len(sorted_blended) > 1 else 1.0
        is_ambiguous = runner_up_margin < _AMBIGUITY_MARGIN and len(sorted_blended) > 1

        # Check agreement
        if winner == rule_result.primary_category:
            # Rule confirmed by ML
            blended_conf = min(0.97, max(rule_result.confidence, top_score / (top_score + 0.4)))
            rule_result.confidence = round(blended_conf, 4)
            rule_result.classification_method = "ensemble"
            rule_result.raw_scores = {**combined_scores, "_ensemble": "rule_confirmed"}
            if is_ambiguous:
                rule_result.is_uncertain = True
                rule_result.matched_evidence.append(
                    f"Ambiguous: close score with runner-up {sorted_blended[1][0]}"
                )
            return rule_result

        # Winner differs from rule.
        # Strict guardrail: Do not allow low-confidence ML to override a rule!
        # Only allow shift if ML is highly confident AND rule confidence was weak (< 0.55).
        if ml_conf >= _ML_OVERRIDE_THRESHOLD and rule_result.confidence < 0.55 and winner in CATEGORY_MAP:
            cat_meta = get_category(winner)
            blended_conf = min(0.95, top_score / (top_score + 0.4))
            evidence = [
                f"Ensemble: ML ({ml_best}={ml_conf:.2f}) shifted decision from weak rule ({rule_result.primary_category}={rule_result.confidence:.2f})"
            ]
            if is_ambiguous:
                evidence.append(f"Ambiguous classification: runner-up {sorted_blended[1][0]}")

            secondary = [rule_result.primary_category] + [
                k for k, _ in sorted_blended[1:] if k != rule_result.primary_category and k != "unknown"
            ]
            shifted_result = ClassificationResult(
                primary_category=winner,
                primary_label=cat_meta.label,
                confidence=round(blended_conf, 4),
                matched_evidence=evidence,
                secondary_categories=secondary,
                mitre_tactic_id=cat_meta.mitre_tactic_id,
                mitre_tactic_name=cat_meta.mitre_tactic_name,
                mitre_technique_ids=list(cat_meta.mitre_technique_ids),
                is_uncertain=blended_conf < 0.40 or is_ambiguous,
                raw_scores={**combined_scores, "_ensemble": "ml_shifted"},
                classification_method="ensemble",
            )
            logger.info(
                f"Ensemble shifted classification: {rule_result.primary_category} -> {winner} "
                f"(rule_conf={rule_result.confidence:.2f}, ml_conf={ml_conf:.2f})"
            )
            return shifted_result

        # Guardrail triggered: Preserve deterministic rule over weak/uncertain ML shift
        rule_result.classification_method = "rule-based"
        rule_result.raw_scores = {**combined_scores, "_ensemble": "rule_retained_over_ml"}
        if is_ambiguous:
            rule_result.is_uncertain = True
            rule_result.matched_evidence.append(
                f"Ambiguity noted between rule ({rule_result.primary_category}) and ML ({ml_best})"
            )
        return rule_result


# Global singleton
ensemble_classifier = EnsembleClassifier()
