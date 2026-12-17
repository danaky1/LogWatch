import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

from logwatch.classification import CLASSES, ModelClassifier, clean_text, load_classifier
from logwatch.sandbox import SandboxStore as Store
from scripts.build_dataset import build_dataset, validate


def fixture_model():
    return {"format": "logwatch-tfidf-logreg-v1", "classes": sorted(CLASSES),
            "vocabulary": {"aut": 0}, "idf": [1.0], "coefficients": [[0.0]] * 4,
            "intercepts": [0.0, 8.0, 0.0, 0.0], "threshold": 0.7}


class MLTests(unittest.TestCase):
    def test_dataset_reproducibility_and_no_split_leakage(self):
        rows = build_dataset()
        self.assertEqual(rows, build_dataset())
        self.assertEqual(len(rows), 640)
        groups = {s: {r["group"] for r in rows if r["split"] == s} for s in ("train", "validation", "test")}
        self.assertFalse(groups["train"] & groups["test"])
        self.assertFalse(groups["validation"] & groups["test"])
        leaked = dict(rows[0], id="leaked", split="test")
        with self.assertRaises(ValueError):
            validate(rows + [leaked])

    def test_canonical_duplicate_detection(self):
        rows = build_dataset()
        leaked = dict(rows[0], id="leaked", split="test", group="new-family", run_id="new-run",
                      message=rows[0]["message"].replace("200", "201"))
        with self.assertRaises(ValueError):
            validate(rows + [leaked])
        self.assertEqual(clean_text("IP 192.0.2.5 account123"), clean_text("IP 192.0.2.9 account456"))

    def test_json_model_inference_abstention_and_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "model.json"
            path.write_text(json.dumps(fixture_model()))
            model = ModelClassifier(path)
            self.assertEqual(model.predict("authentication failed")["category"], "authentication_failure")
            self.assertGreater(model.predict("authentication failed")["confidence"], 0.99)
            self.assertEqual(model.predict("????")["category"], "unknown")
            store = Store(classifier=model)
            try:
                store.ingest([{"event_id": str(i), "message": "authentication failed", "service": "ml", "source_ip": "192.0.2.1"} for i in range(5)])
                self.assertEqual(store.incidents()[0]["evidence_count"], 5)
                self.assertEqual(store.events()[0]["classifier"], model.name)
                self.assertIn(model.name, store.incidents()[0]["reason"])
            finally:
                store.close()

    def test_incompatible_models_and_modes_fail_explicitly(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "model.json"
            bad = fixture_model()
            bad["idf"] = []
            path.write_text(json.dumps(bad))
            with self.assertRaises(ValueError):
                ModelClassifier(path)
        with self.assertRaises(ValueError):
            load_classifier("hybrid")
        with self.assertRaises(ValueError):
            load_classifier("silent-fallback")

    def test_database_cannot_mix_rule_and_ml_results(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Store()
            store.ingest([{"message": "normal request"}])
            self.addCleanup(store.close)
            store.db.connection.close()
            path = Path(directory) / "model.json"
            path.write_text(json.dumps(fixture_model()))
            with self.assertRaisesRegex(ValueError, "Classifier differs"):
                store.reopen(classifier=ModelClassifier(path))
            reopened = store.reopen()
            self.assertEqual(len(reopened.events()), 1)
            reopened.close()


@unittest.skipUnless(importlib.util.find_spec("sklearn"), "Optional training dependencies not installed")
class TrainingTests(unittest.TestCase):
    def test_training_export_and_report(self):
        from scripts.train_model import train
        with tempfile.TemporaryDirectory() as directory:
            corpus = Path(directory) / "data.jsonl"
            corpus.write_text("".join(json.dumps(r) + "\n" for r in build_dataset(variants=5)), encoding="utf-8")
            report = train(corpus, Path(directory) / "output")
            self.assertTrue(report["json_matches_sklearn"])
            self.assertEqual(report["split_sizes"], {"train": 80, "validation": 40, "test": 40})
            self.assertIn("SYNTHETIC", report["warning"])
            self.assertGreaterEqual(report["hybrid"]["macro_f1"], 0)


if __name__ == "__main__":
    unittest.main()
