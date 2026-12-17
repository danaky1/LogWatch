"""Fit on train, select abstention on validation, evaluate once on held-out test."""
import argparse
import hashlib
import json
import platform
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np
import sklearn
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix, f1_score

from logwatch.classification import CLASSES, ModelClassifier, clean_text, rule_category
from logwatch.sandbox import SandboxStore as Store
from scripts.build_dataset import validate


def metrics(truth, predicted):
    labels = sorted(CLASSES) + ["unknown"]
    normal = [i for i, label in enumerate(truth) if label == "normal"]
    return {"macro_f1": f1_score(truth, predicted, labels=sorted(CLASSES), average="macro", zero_division=0),
            "coverage": sum(p != "unknown" for p in predicted) / len(predicted),
            "false_positive_rate_on_normal": sum(predicted[i] not in ("normal", "unknown") for i in normal) / len(normal),
            "labels": labels, "confusion_matrix": confusion_matrix(truth, predicted, labels=labels).tolist(),
            "macro_f1_labels": sorted(CLASSES),
            "classification_report": classification_report(truth, predicted, labels=sorted(CLASSES), output_dict=True, zero_division=0)}


def replay(rows, classifier):
    """Scenario-level check on synthetic families, separate from event metrics."""
    store = Store(classifier=classifier)
    groups = {}
    for row in rows:
        groups.setdefault(row["group"], []).append(row)
    base = datetime.now(timezone.utc) - timedelta(hours=1)
    expected = set()
    try:
        for index, (group, samples) in enumerate(sorted(groups.items())):
            label = samples[0]["label"]
            if label != "normal":
                expected.add((group, {"authentication_failure": "brute_force", "access_denied": "forbidden_access", "dependency_unavailable": "database_unavailable"}[label]))
            events = [{"event_id": row["id"], "service": group, "source_ip": "192.0.2.1", "message": row["message"],
                       "timestamp": (base + timedelta(seconds=index * 120 + i * 2)).isoformat()} for i, row in enumerate(samples)]
            store.ingest(events)
        detected = {(item["service"], item["type"]) for item in store.incidents()}
        tp, fp, fn = len(expected & detected), len(detected - expected), len(expected - detected)
        return {"true_positive_scenarios": tp, "false_positive_scenarios": fp, "missed_scenarios": fn,
                "precision": tp / (tp + fp) if tp + fp else 0, "recall": tp / (tp + fn) if tp + fn else 0,
                "limitation": "Synthetic family-level replay; not independent real-world incident evaluation"}
    finally:
        store.close()


def train(corpus, output):
    raw = Path(corpus).read_bytes()
    rows = [json.loads(line) for line in raw.decode("utf-8").splitlines() if line.strip()]
    validate(rows)
    splits = {split: [r for r in rows if r["split"] == split] for split in ("train", "validation", "test")}
    vectorizer = TfidfVectorizer(analyzer="char", ngram_range=(3, 5), preprocessor=clean_text,
                                 lowercase=False, sublinear_tf=True, max_features=12000)
    train_rows = splits["train"]
    matrix = vectorizer.fit_transform([r["message"] for r in train_rows])
    estimator = LogisticRegression(C=4.0, max_iter=1000, random_state=42, class_weight="balanced")
    estimator.fit(matrix, [r["label"] for r in train_rows])
    validation = splits["validation"]
    probabilities = estimator.predict_proba(vectorizer.transform([r["message"] for r in validation]))
    candidates = []
    for threshold in (0.4, 0.5, 0.6, 0.7, 0.8):
        predictions = [str(estimator.classes_[np.argmax(p)]) if max(p) >= threshold else "unknown" for p in probabilities]
        score = f1_score([r["label"] for r in validation], predictions, labels=sorted(CLASSES), average="macro", zero_division=0)
        candidates.append((score, threshold))
    _, threshold = max(candidates)  # Prefer more abstention if validation F1 is tied.
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    model = {"format": "logwatch-tfidf-logreg-v1", "classes": estimator.classes_.tolist(),
             "vocabulary": {token: int(i) for token, i in vectorizer.vocabulary_.items()}, "idf": vectorizer.idf_.tolist(),
             "coefficients": estimator.coef_.tolist(), "intercepts": estimator.intercept_.tolist(), "threshold": threshold,
             "metadata": {"corpus_sha256": hashlib.sha256(raw).hexdigest(), "sklearn": sklearn.__version__,
                          "python": platform.python_version(), "preprocessing": "clean_text-v1",
                          "training_examples": len(train_rows), "provenance": sorted({r["provenance"] for r in rows})}}
    model_path = output / "model.json"
    model_path.write_text(json.dumps(model, ensure_ascii=False, sort_keys=True), encoding="utf-8")
    runtime = ModelClassifier(model_path)
    # Verify exported standard-library implementation against sklearn on every split.
    for split, samples in splits.items():
        expected = estimator.predict_proba(vectorizer.transform([r["message"] for r in samples]))
        actual = np.array([runtime.probabilities(r["message"]) for r in samples])
        if not np.allclose(expected, actual, atol=1e-10):
            raise RuntimeError(f"JSON inference does not match sklearn on {split}")
    test = splits["test"]
    truth = [r["label"] for r in test]
    baseline = [rule_category(r["message"]) for r in test]
    # The old rules have no normal class: unmatched messages count as normal for this baseline only.
    baseline = ["normal" if p == "unknown" else p for p in baseline]
    start = time.perf_counter()
    predictions = [runtime.predict(r["message"]) for r in test]
    elapsed = time.perf_counter() - start
    from logwatch.classification import RuleClassifier
    report = {"warning": "SYNTHETIC development corpus only. Metrics do not establish real-world quality.",
              "classifier": runtime.name, "model_sha256": hashlib.sha256(model_path.read_bytes()).hexdigest(),
              "corpus_sha256": model["metadata"]["corpus_sha256"],
              "split_sizes": {name: len(samples) for name, samples in splits.items()},
              "split_policy": "Disjoint template families AND run IDs AND canonical messages; fixed before training",
              "effective_template_counts": {name: len({r["group"] for r in samples}) for name, samples in splits.items()},
              "test_rule_signature_matches": sum(rule_category(r["message"]) != "unknown" for r in test),
              "evaluation_limitations": ["Numeric variants are not independent observations; only 8 test template families",
                                         "Synthetic template holdout is not representative of production log distribution",
                                         "Model probabilities are uncalibrated; unknown is threshold abstention, not reliable novelty detection"],
              "selected_threshold": threshold, "validation_candidates": [{"macro_f1": s, "threshold": t} for s, t in candidates],
              "rules": metrics(truth, baseline), "hybrid": metrics(truth, [p["category"] for p in predictions]),
              "rules_baseline_policy": "Unmatched rules predictions mapped to normal only for event-level comparison",
              "mean_event_inference_ms": 1000 * elapsed / len(test), "json_matches_sklearn": True,
              "incident_replay": {"rules": replay(test, RuleClassifier()), "hybrid": replay(test, runtime)}}
    (output / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    (output / "test_predictions.jsonl").write_text("".join(json.dumps({"id": r["id"], "truth": r["label"], **p}) + "\n" for r, p in zip(test, predictions)), encoding="utf-8")
    print(json.dumps({"model": str(model_path), "report": str(output / "report.json"),
                      "rules_macro_f1": report["rules"]["macro_f1"], "hybrid_macro_f1": report["hybrid"]["macro_f1"],
                      "warning": report["warning"]}))
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", default="data/ml/corpus.jsonl")
    parser.add_argument("--output", default="data/ml")
    args = parser.parse_args()
    train(args.corpus, args.output)
