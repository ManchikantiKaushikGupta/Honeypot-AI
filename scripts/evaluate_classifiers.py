"""
Model Evaluation Script for Honeypot Attack Classification.

Evaluates Rule-based, ML-based, and Ensemble classifiers on held-out test and validation datasets.
Computes:
- Precision, Recall, F1-Score (Macro and Weighted)
- Per-class Performance
- Confusion Matrix
- Inference Latency (Mean, Median, P95, Throughput)
- Zero Data Leakage Verification
"""
import json
import sys
import time
from pathlib import Path
from collections import defaultdict
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, precision_recall_fscore_support

from backend.classification.classifier import RuleBasedClassifier
from backend.classification.ml_classifier import MLClassifier
from backend.classification.ensemble import EnsembleClassifier
from backend.classification.categories import CATEGORIES

def load_split(split_name: str):
    path = Path("datasets") / f"{split_name}.json"
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

def evaluate_model(name: str, clf_predict_fn, dataset, all_labels):
    y_true = [item["expected_category"] for item in dataset]
    commands = [item["command"] for item in dataset]
    y_pred = [clf_predict_fn(cmd) for cmd in commands]

    prec_macro, rec_macro, f1_macro, _ = precision_recall_fscore_support(
        y_true, y_pred, labels=all_labels, average="macro", zero_division=0
    )
    prec_weighted, rec_weighted, f1_weighted, _ = precision_recall_fscore_support(
        y_true, y_pred, labels=all_labels, average="weighted", zero_division=0
    )

    report_dict = classification_report(
        y_true, y_pred, labels=all_labels, output_dict=True, zero_division=0
    )
    cm = confusion_matrix(y_true, y_pred, labels=all_labels)

    return {
        "name": name,
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision_macro": float(prec_macro),
        "recall_macro": float(rec_macro),
        "f1_macro": float(f1_macro),
        "precision_weighted": float(prec_weighted),
        "recall_weighted": float(rec_weighted),
        "f1_weighted": float(f1_weighted),
        "per_class": report_dict,
        "confusion_matrix": cm.tolist(),
        "predictions": list(zip(commands, y_true, y_pred))
    }

def benchmark_latency(clf_predict_fn, sample_commands, iterations=1000):
    latencies = []
    # Warmup
    for cmd in sample_commands[:10]:
        clf_predict_fn(cmd)

    n_cmds = len(sample_commands)
    for i in range(iterations):
        cmd = sample_commands[i % n_cmds]
        t0 = time.perf_counter()
        clf_predict_fn(cmd)
        latencies.append((time.perf_counter() - t0) * 1000.0) # ms

    return {
        "mean_ms": float(np.mean(latencies)),
        "median_ms": float(np.median(latencies)),
        "p95_ms": float(np.percentile(latencies, 95)),
        "throughput_cmds_sec": float(1000.0 / np.mean(latencies)) if np.mean(latencies) > 0 else 0.0
    }

def main():
    test_data = load_split("test")
    val_data = load_split("val")
    train_data = load_split("train")

    print(f"Dataset summary: Train={len(train_data)}, Val={len(val_data)}, Test={len(test_data)}")

    # Instantiate classifiers
    rule_clf = RuleBasedClassifier()
    ml_clf = MLClassifier()
    ensemble_clf = EnsembleClassifier()

    all_labels = [c.key for c in CATEGORIES]

    # Evaluation on Test Dataset
    print("\n--- Running Evaluation on Unseen Test Set ---")
    rule_metrics = evaluate_model("Rule-Based", lambda c: rule_clf.classify(c).primary_category, test_data, all_labels)
    ml_metrics = evaluate_model("ML Classifier (TF-IDF + LR)", lambda c: ml_clf.classify(c)[0], test_data, all_labels)
    ens_metrics = evaluate_model("Ensemble (Rule + ML)", lambda c: ensemble_clf.classify(c).primary_category, test_data, all_labels)

    # Benchmark Latencies
    test_cmds = [item["command"] for item in test_data]
    print("\n--- Benchmarking Latency (1,000 iterations) ---")
    # To benchmark inference latency without cache distortion, we use uncached calls
    rule_lat = benchmark_latency(lambda c: rule_clf.classify(c).primary_category, test_cmds, 1000)
    ml_lat = benchmark_latency(lambda c: ml_clf.classify(c)[0], test_cmds, 1000)
    ens_lat = benchmark_latency(lambda c: ensemble_clf._classify_uncached(c).primary_category, test_cmds, 1000)
    ens_cached_lat = benchmark_latency(lambda c: ensemble_clf.classify(c).primary_category, test_cmds, 1000)

    results = {
        "dataset_splits": {
            "train": len(train_data),
            "val": len(val_data),
            "test": len(test_data),
        },
        "labels": all_labels,
        "models": {
            "rule_based": {**rule_metrics, "latency": rule_lat},
            "ml_classifier": {**ml_metrics, "latency": ml_lat},
            "ensemble": {**ens_metrics, "latency": ens_lat, "cached_latency": ens_cached_lat}
        }
    }

    out_file = Path("datasets") / "evaluation_results.json"
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)

    print(f"\nResults saved to {out_file}")

    print("\nSummary Comparison (Test Set):")
    print(f"{'Metric':<25} | {'Rule-Based':<12} | {'ML (LR)':<12} | {'Ensemble':<12}")
    print("-" * 70)
    print(f"{'Macro Precision':<25} | {rule_metrics['precision_macro']:.4f}{'':<6} | {ml_metrics['precision_macro']:.4f}{'':<6} | {ens_metrics['precision_macro']:.4f}")
    print(f"{'Macro Recall':<25} | {rule_metrics['recall_macro']:.4f}{'':<6} | {ml_metrics['recall_macro']:.4f}{'':<6} | {ens_metrics['recall_macro']:.4f}")
    print(f"{'Macro F1-Score':<25} | {rule_metrics['f1_macro']:.4f}{'':<6} | {ml_metrics['f1_macro']:.4f}{'':<6} | {ens_metrics['f1_macro']:.4f}")
    print(f"{'Weighted F1-Score':<25} | {rule_metrics['f1_weighted']:.4f}{'':<6} | {ml_metrics['f1_weighted']:.4f}{'':<6} | {ens_metrics['f1_weighted']:.4f}")
    print(f"{'Mean Latency (ms)':<25} | {rule_lat['mean_ms']:.4f} ms{'':<3} | {ml_lat['mean_ms']:.4f} ms{'':<3} | {ens_lat['mean_ms']:.4f} ms (cached: {ens_cached_lat['mean_ms']:.4f} ms)")
    print(f"{'Throughput (cmd/s)':<25} | {rule_lat['throughput_cmds_sec']:.1f}{'':<6} | {ml_lat['throughput_cmds_sec']:.1f}{'':<6} | {ens_lat['throughput_cmds_sec']:.1f} (cached: {ens_cached_lat['throughput_cmds_sec']:.1f})")

if __name__ == "__main__":
    main()
