"""Serve the trained LSNM2024 packet-and-context LightGBM classifier."""

import json
import math
from pathlib import Path
from threading import Lock

import lightgbm as lgb
import numpy as np


MODEL_RUN = "lsnm2024_final"
DEMO_SAMPLES = (
    {"id": 1767, "label": "Benign"},
    {"id": 4386, "label": "MITM ARP Spoofing"},
    {"id": 36506, "label": "SQL Injection"},
    {"id": 28694, "label": "ICMP Flood"},
)
FLOAT32_MAX = float(np.finfo(np.float32).max)
ATTACK_MAPPING = {
    "Benign": "BENIGN",
    "MITM ARP Spoofing": "ARPSpoofing",
    "DoS": "DoS",
    "ICMP Flood": "DoS",
    "SYN Flood": "DoS",
    "DDoS ICMP": "DDoS",
    "DDoS RAW IP": "DDoS",
    "DDoS UDP": "DDoS",
    "Port Scan": "PortScan",
    "FTP Brute Force": "BruteForce",
    "SSH Brute Force": "BruteForce",
    "SQL Injection": "WebAttack",
    "XSS": "WebAttack",
}


class LsnmDetector:
    def __init__(self, root, run=MODEL_RUN):
        self.root = Path(root)
        self.run = run
        model_dir = self.root / "models" / run
        self.report = json.loads((self.root / "outputs" / run / "metrics.json").read_text(encoding="utf-8"))
        self.classes = self.report["classes"]
        self.features = self.report["packet_features"] + self.report["additional_context_features"]
        self.categories = {
            feature: {code: name for name, code in mapping.items()}
            for feature, mapping in self.report["category_codes"].items()
        }
        self.mitre = json.loads((self.root / "src/mitre_mapping.json").read_text(encoding="utf-8-sig"))
        self.lightgbm = lgb.Booster(model_file=str(model_dir / "lightgbm.txt"))
        self.predict_lock = Lock()
        if (
            self.lightgbm.feature_name() != [name.replace(" ", "_") for name in self.features]
            or self.lightgbm.num_model_per_iteration() != len(self.classes)
        ):
            raise ValueError("LSNM2024 model and feature metadata differ")

        source = self.root / "data/lsnm2024_v2/original_test_context.npz"
        with np.load(source, allow_pickle=False) as sample:
            test = sample["split"] == 2
            self.labels = sample["labels"][test]
            self.rows = np.column_stack((sample["base"][test], sample["context"][test]))
            metadata = json.loads(str(sample["metadata"]))
        if (
            not metadata.get("original_test")
            or self.rows.shape[1] != len(self.features)
            or np.bincount(self.labels, minlength=len(self.classes)).tolist() != self.report["counts"]["test"]
        ):
            raise ValueError("LSNM2024 sample and benchmark metadata differ")
        self.by_class = {name: np.flatnonzero(self.labels == i) for i, name in enumerate(self.classes)}
        for key, codes in self.categories.items():
            column = self.features.index(key)
            self.rows[~np.isin(self.rows[:, column], list(codes)), column] = np.nan
        self.rng = np.random.default_rng()

    def model_info(self):
        return {
            "model_run": self.run,
            "dataset": self.report["dataset"],
            "classes": self.classes,
            "feature_count": len(self.features),
            "sample_count": len(self.rows),
            "primary_model": "LightGBM",
            "benchmark": self.metrics()[0],
            "demo_samples": DEMO_SAMPLES,
        }

    def metrics(self):
        benchmarks = [{
            "name": "Within-capture test",
            "description": "Later packets from the same capture files",
            "test_count": sum(self.report["counts"]["test"]),
            "split_counts": self._split_counts(self.report),
            "models": self._model_scores(self.report),
        }]
        capture_test = self.root / "outputs/lsnm2024_context/metrics.json"
        if capture_test.is_file():
            report = json.loads(capture_test.read_text(encoding="utf-8"))
            benchmarks.append({
                "name": "Mixed CSV holdout",
                "description": "Whole CSVs held out for FTP exploitation, SQL injection, and XSS",
                "test_count": sum(report["counts"]["test"]),
                "split_counts": self._split_counts(report),
                "models": self._model_scores(report),
            })
        return benchmarks

    @staticmethod
    def _split_counts(report):
        return {split: sum(counts) for split, counts in report["counts"].items()}

    @staticmethod
    def _model_scores(report):
        scores = report["models"]["context"]["LightGBM"]
        headline = {
            metric: scores[metric] for metric in ("accuracy", "macro_f1", "benign_false_positive_rate")
        }
        return {"LightGBM": {
            **headline,
            "per_class": [{"label": label, "recall": scores["per_class"][label]["recall"],
                           "test_count": scores["per_class"][label]["support"]} for label in report["classes"]],
        }}

    def sample(self, class_name="ANY"):
        key = next((name for name in self.classes if name.casefold() == class_name.casefold()), None)
        if key is None and class_name.upper() != "ANY":
            raise ValueError(f"Unknown LSNM2024 class: {class_name}")
        index = int(self.rng.choice(self.by_class[key])) if key else int(self.rng.integers(len(self.rows)))
        return self.sample_by_id(index + 1)

    def sample_by_id(self, sample_id):
        if type(sample_id) is not int or not 1 <= sample_id <= len(self.rows):
            raise ValueError("Choose a valid recorded sample ID.")
        index = sample_id - 1
        label = self.classes[self.labels[index]]
        return {
            "id": index + 1,
            "sample_id": f"Test packet #{index + 1:,}",
            "class_name": label,
            "true_label": label,
            "features": {
                name: float(value) if np.isfinite(value) else None
                for name, value in zip(self.features, self.rows[index])
            },
        }

    def predict(self, features, explain=True):
        if not isinstance(features, dict) or features.keys() != set(self.features):
            raise ValueError(f"Provide the {len(self.features)} LSNM2024 feature fields")
        values = []
        for name in self.features:
            value = features[name]
            if value is not None:
                if type(value) not in (int, float) or abs(value) > FLOAT32_MAX or not math.isfinite(value):
                    raise ValueError(f"{name} must be a finite number or null")
                if name in self.categories and value not in self.categories[name]:
                    raise ValueError(f"Unknown category code for {name}")
            values.append(value)
        if all(value is None for value in values):
            raise ValueError("At least one feature value is required")
        vector = np.asarray([values], dtype=np.float32)
        with self.predict_lock:
            lgb_prob = self.lightgbm.predict(vector, num_threads=2)[0]
            lgb_index = int(lgb_prob.argmax())
            attributions = self._attributions(vector, features, lgb_index) if explain else []
        label = self.classes[lgb_index]
        mapping = self.mitre.get(ATTACK_MAPPING.get(label))
        return {
            "prediction": label,
            "confidence": round(float(lgb_prob[lgb_index]) * 100, 2),
            "is_attack": label != "Benign",
            "class_breakdown": [
                {"label": name, "lgb_prob": round(float(lgb_prob[i]) * 100, 2)}
                for i, name in enumerate(self.classes)
            ],
            "attributions": attributions,
            "mitre": {key: mapping[key] for key in (
                "technique_id", "technique_name", "tactic", "severity", "recommended_action"
            )} if mapping else None,
        }

    def _attributions(self, vector, features, class_index):
        contribution = self.lightgbm.predict(vector, pred_contrib=True, num_threads=2)
        scores = contribution.reshape(len(self.classes), len(self.features) + 1)[class_index, :-1]
        top = np.argsort(np.abs(scores))[::-1][:4]
        result = []
        for i in top:
            if scores[i] == 0:
                continue
            name = self.features[i]
            result.append({
                "feature": name,
                "value": self.categories.get(name, {}).get(features[name], features[name]),
                "raw_score_contribution": round(float(scores[i]), 4),
            })
        return result
