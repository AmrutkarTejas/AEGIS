"""Evaluate richer directional flow evidence on new, recording-disjoint captures."""

import argparse
from collections import Counter
from contextlib import contextmanager
import csv
import hashlib
import io
import json
from pathlib import Path
from zipfile import ZipFile

import lightgbm as lgb
import numpy as np
from sklearn.metrics import balanced_accuracy_score, classification_report, confusion_matrix, f1_score
from sklearn.utils.class_weight import compute_sample_weight

from train_independent_capture_flows import (
    CLASSES, FEATURES, ROOT, WEB_PORTS, flow_features, load_darpa, load_unsw,
)


EXTRA = {
    "forward_payload_bytes": ("Total Length of Fwd Packet", "Total Length of Fwd Packets"),
    "reverse_payload_bytes": ("Total Length of Bwd Packet", "Total Length of Bwd Packets"),
    "forward_length_max": ("Fwd Packet Length Max",),
    "reverse_length_max": ("Bwd Packet Length Max",),
    "forward_length_std": ("Fwd Packet Length Std",),
    "reverse_length_std": ("Bwd Packet Length Std",),
    "forward_iat_mean": ("Fwd IAT Mean",),
    "reverse_iat_mean": ("Bwd IAT Mean",),
    "forward_iat_std": ("Fwd IAT Std",),
    "reverse_iat_std": ("Bwd IAT Std",),
    "forward_data_packets": ("Fwd Act Data Pkts", "act_data_pkt_fwd"),
}
RICH = FEATURES + tuple(EXTRA) + ("reverse_payload_fraction",)
GROUPS = {
    "train": ["UNSW-NB15 January recording (FTP service)", "UNSW-NB15 February recording (FTP service)",
              "Berkat 2026 enriched web recordings"],
    "validation": ["Corrected CSE-CIC-IDS2018 February 22 web recording", "DARPA IDEVAL week 3 Wednesday"],
    "test": ["Corrected CICIDS2017 Thursday web recording", "DARPA IDEVAL week 2 Friday"],
}


@contextmanager
def csv_rows(path):
    if path.suffix == ".zip":
        with ZipFile(path) as archive, archive.open("thursday.csv") as source:
            yield csv.reader(io.TextIOWrapper(source, encoding="utf-8-sig", newline=""))
    else:
        with path.open(encoding="utf-8-sig", newline="") as source:
            yield csv.reader(source)


def read_web(path):
    rng = np.random.default_rng(42)
    rows, controls = [], []
    with csv_rows(path) as reader:
        header = [name.strip() for name in next(reader)]
        required = {
            "port": ("Dst Port", "Destination Port"),
            "fwd": ("Total Fwd Packet", "Total Fwd Packets"),
            "bwd": ("Total Bwd packets", "Total Backward Packets"),
            **EXTRA,
        }
        columns = {key: next(header.index(alias) for alias in aliases if alias in header)
                   for key, aliases in required.items()}
        label_index = header.index("Label")
        duration_index = header.index("Flow Duration")
        protocol_index = header.index("Protocol") if "Protocol" in header else None
        attempted_index = header.index("Attempted Category") if "Attempted Category" in header else None
        seen_controls = 0
        for row in reader:
            if len(row) != len(header):
                continue
            label = row[label_index].strip().casefold()
            if "attempted" in label or (attempted_index is not None and row[attempted_index] not in ("", "-1")):
                continue
            if label == "benign":
                selected = "Benign"
            elif "sql injection" in label or label.endswith(" - sql"):
                selected = "SQL Injection"
            elif "xss" in label:
                selected = "XSS"
            else:
                continue
            try:
                service = int(float(row[columns["port"]]))
                if service not in WEB_PORTS or (protocol_index is not None and row[protocol_index] != "6"):
                    continue
                base = flow_features(float(row[duration_index]) / 1e6,
                                     int(float(row[columns["fwd"]])), int(float(row[columns["bwd"]])), {service})
                extra = tuple(float(row[columns[name]]) / (1e6 if "_iat_" in name else 1) for name in EXTRA)
            except (ValueError, TypeError, OverflowError):
                continue
            total = extra[0] + extra[1]
            features = base + extra + (extra[1] / max(total, 1),)
            if not all(np.isfinite(features)) or min(features) < 0:
                continue
            item = features, selected
            if selected != "Benign":
                rows.append(item)
            else:
                seen_controls += 1
                if len(controls) < 40_000:
                    controls.append(item)
                else:
                    index = rng.integers(seen_controls)
                    if index < len(controls):
                        controls[index] = item
    sample = rng.choice(len(controls), min(len(rows), len(controls)), replace=False)
    output = rows + [controls[int(i)] for i in sample]
    print(path.name, dict(Counter(label for _, label in output)), flush=True)
    return output


def ftp_only(rows):
    rng = np.random.default_rng(43)
    exploit = [(vector, label) for vector, label in rows if label == "FTP Exploitation" and vector[5]]
    controls = [(vector, label) for vector, label in rows if label == "Benign" and vector[5]]
    sample = rng.choice(len(controls), min(len(exploit), len(controls)), replace=False)
    return [(vector + (np.nan,) * (len(RICH) - len(FEATURES)), label)
            for vector, label in exploit + [controls[int(i)] for i in sample]]


def evaluate(y, prediction):
    matrix = confusion_matrix(y, prediction, labels=np.arange(len(CLASSES)))
    return {
        "accuracy": float(np.mean(y == prediction)),
        "balanced_accuracy": balanced_accuracy_score(y, prediction),
        "macro_f1": f1_score(y, prediction, average="macro"),
        "confusion_matrix": matrix.tolist(),
        "per_class": classification_report(y, prediction, labels=np.arange(len(CLASSES)),
                                            target_names=CLASSES, output_dict=True, zero_division=0),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=ROOT / ".aegis-local/capture-research")
    parser.add_argument("--tshark", type=Path, default=Path("C:/Program Files/Wireshark/tshark.exe"))
    parser.add_argument("--output", type=Path, default=ROOT / "outputs/xss_directional_capture_lightgbm")
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Choose an unused output directory")
    folder = args.data
    benchmark = {
        "train": read_web(folder / "capture_sqli_cleaned.csv") + read_web(folder / "capture_xss_cleaned.csv"),
        "validation": read_web(folder / "cic2018-web-corrected.csv"),
        "test": read_web(folder / "cic2017-corrected.zip"),
    }
    # Ignore exact duplicate web vectors across groups as a conservative precaution.
    test_keys = {x for x, _ in benchmark["test"]}
    validation_keys = {x for x, _ in benchmark["validation"]}
    removed_train = sum(x in test_keys or x in validation_keys for x, _ in benchmark["train"])
    removed_validation = sum(x in test_keys for x, _ in benchmark["validation"])
    benchmark["train"] = [(x, y) for x, y in benchmark["train"] if x not in test_keys and x not in validation_keys]
    benchmark["validation"] = [(x, y) for x, y in benchmark["validation"] if x not in test_keys]

    unsw = load_unsw(folder)
    benchmark["train"].extend(ftp_only(unsw["train"] + unsw["test"]))
    truncated = {}
    for split, stem in (("validation", "darpa-w3wed"), ("test", "darpa-w2fri")):
        data, truncated[split] = load_darpa(folder, args.tshark, stem)
        benchmark[split].extend(ftp_only(data))
    counts = {split: dict(Counter(label for _, label in rows)) for split, rows in benchmark.items()}
    if any(set(c) != set(CLASSES) for c in counts.values()):
        raise ValueError(f"A recording split lacks one or more class labels: {counts}")
    print("Flows per recording split", counts, flush=True)

    def array(split):
        x, y = zip(*benchmark[split])
        return np.array(x), np.array([CLASSES.index(label) for label in y])

    train, train_y = array("train")
    val, val_y = array("validation")
    scores, best = [], None
    for columns, leaves in ((FEATURES, 15), (RICH, 15), (RICH, 31)):
        width = len(columns)
        fit = lgb.Dataset(train[:, :width], label=train_y, feature_name=list(columns),
                          weight=compute_sample_weight("balanced", train_y))
        valid = lgb.Dataset(val[:, :width], label=val_y, reference=fit,
                            weight=compute_sample_weight("balanced", val_y))
        model = lgb.train(
            {"objective": "multiclass", "num_class": len(CLASSES), "metric": "multi_logloss",
             "num_leaves": leaves, "learning_rate": 0.06, "min_data_in_leaf": 16,
             "verbosity": -1, "num_threads": 3, "seed": 42}, fit, num_boost_round=120,
            valid_sets=[valid], callbacks=[lgb.early_stopping(15, verbose=False)],
        )
        r = evaluate(val_y, model.predict(val[:, :width], num_threads=3).argmax(axis=1))
        score = .75 * r["balanced_accuracy"] + .25 * r["per_class"]["XSS"]["f1-score"]
        trial = {"features": columns, "leaves": leaves, "rounds": model.best_iteration, "score": score,
                 "validation_balanced_accuracy": r["balanced_accuracy"], "validation_xss": r["per_class"]["XSS"]}
        scores.append(trial)
        print("Validation", trial, flush=True)
        if best is None or score > best[0]:
            best = score, width, model, trial

    args.output.mkdir(parents=True, exist_ok=False)
    artifact = args.output / "lightgbm.txt"
    best[2].save_model(str(artifact))
    test, test_y = array("test")
    checkpoint = ROOT / "models/independent_capture_80_18/lightgbm.txt"
    old = lgb.Booster(model_file=str(checkpoint))
    restored = lgb.Booster(model_file=str(artifact))
    report = {
        "model": "LightGBM", "classes": CLASSES, "groups": GROUPS, "flow_counts": counts,
        "overlap_rows_removed": {"train": removed_train, "validation": removed_validation},
        "darpa_partial_tail": truncated, "validation_trials": scores, "selected": best[3],
        "test_baseline": evaluate(test_y, old.predict(test[:, :len(FEATURES)], num_threads=3).argmax(axis=1)),
        "test": evaluate(test_y, restored.predict(test[:, :best[1]], num_threads=3).argmax(axis=1)),
    }
    report["model_sha256"] = hashlib.sha256(artifact.read_bytes()).hexdigest()
    (args.output / "metrics.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Fresh test accuracy: {report['test']['accuracy']:.2%}. "
          f"Prior checkpoint on the same test: {report['test_baseline']['accuracy']:.2%}.", flush=True)


if __name__ == "__main__":
    main()
