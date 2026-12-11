"""Evaluate a richer web-flow false-positive filter on separate captures."""

import argparse
import hashlib
import json
from pathlib import Path

import lightgbm as lgb
import numpy as np
from sklearn.neighbors import NearestNeighbors
from sklearn.utils.class_weight import compute_sample_weight

from evaluate_flow_baseline_refinement import BASELINE, arrays
from evaluate_flow_capture_shift import predict
from train_independent_capture_flows import CLASSES, FEATURES, ROOT, load_darpa
from train_web_flow_capture_holdout import EXTRA, RICH, evaluate, ftp_only, read_web


WEB_CLASSES = np.array([0, 2, 3])


def representation(x):
    """Use the same directional definitions on the CICFlowMeter recordings."""
    fwd_bytes, rev_bytes = x[:, len(FEATURES):len(FEATURES) + 2].T
    fwd_packets, rev_packets = x[:, 1:3].T
    active_forward = x[:, len(FEATURES) + tuple(EXTRA).index("forward_data_packets")]
    extras = np.column_stack((fwd_bytes / np.maximum(1, fwd_packets),
                              rev_bytes / np.maximum(1, rev_packets),
                              active_forward / np.maximum(1, fwd_packets)))
    return np.column_stack((x[:, :5], x[:, len(FEATURES):], extras))


def revise(previous, probabilities, classes, threshold):
    updated = previous.copy()
    available = np.isfinite(probabilities).all(axis=1)
    benign = available & (probabilities[:, 0] >= threshold)
    updated[benign] = 0
    if classes == 3:
        confident_attack = available & (probabilities[:, 1:].max(axis=1) >= max(threshold, 0.75))
        updated[confident_attack] = WEB_CLASSES[probabilities[confident_attack].argmax(axis=1)]
    return updated


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=ROOT / ".aegis-local/capture-research")
    parser.add_argument("--output", type=Path, default=ROOT / "outputs/flow_false_positive_filter")
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Choose an unused output directory")
    raw = args.data
    parent = ROOT / "outputs/flow_capture_shift"
    base_report = json.loads((parent / "metrics.json").read_text(encoding="utf-8"))
    checkpoint = BASELINE / "lightgbm.txt"
    if hashlib.sha256(checkpoint.read_bytes()).hexdigest() != base_report["baseline_sha256"]:
        raise ValueError("Preserved baseline checksum mismatch")
    baseline = lgb.Booster(model_file=str(checkpoint))
    fallback = lgb.Booster(model_file=str(parent / "candidate_web.txt"))
    support = NearestNeighbors(n_neighbors=1).fit(np.load(parent / "february_web_support.npy", allow_pickle=False))
    config = base_report["selected"]

    def existing(x):
        return predict(baseline, fallback, support, config["radius"], config["min_probability"], x[:, :len(FEATURES)])

    train_rows = read_web(raw / "capture_sqli_cleaned.csv") + read_web(raw / "capture_xss_cleaned.csv")
    validation_rows = json.loads((raw / "cic2018-web-benchmark-rows.json").read_text(encoding="utf-8"))
    train, y = arrays(train_rows)
    val, val_y = arrays(validation_rows)
    val_previous = existing(val)
    train_features, val_features = representation(train), representation(val)
    val_before = evaluate(val_y, val_previous)
    trials, best = [], None
    for classes in (2, 3):
        labels = (y == 0).astype(int) if classes == 2 else np.searchsorted(WEB_CLASSES, y)
        fit = lgb.Dataset(train_features, label=labels, weight=compute_sample_weight("balanced", labels))
        for leaves in (7, 15, 31):
            params = {"objective": "binary" if classes == 2 else "multiclass", "num_leaves": leaves,
                      "min_data_in_leaf": 20, "learning_rate": .08, "verbosity": -1, "num_threads": 2, "seed": 42}
            if classes == 3:
                params["num_class"] = 3
            model = lgb.train(params, fit, num_boost_round=80)
            for iteration in (12, 35, 80):
                p = model.predict(val_features, num_iteration=iteration, num_threads=2)
                if classes == 2:
                    p = np.column_stack((p, 1 - p))
                for threshold in (0.5, 0.6, 0.7, 0.8, 0.9, 0.95):
                    metrics = evaluate(val_y, revise(val_previous, p, classes, threshold))
                    keeps_attacks = all(metrics["per_class"][label]["recall"] >= val_before["per_class"][label]["recall"]
                                        for label in ("SQL Injection", "XSS"))
                    trial = {"classes": classes, "leaves": leaves, "iteration": iteration, "threshold": threshold,
                             "accuracy": metrics["accuracy"], "balanced_accuracy": metrics["balanced_accuracy"],
                             "preserves_validation_attack_recall": keeps_attacks}
                    trials.append(trial)
                    rank = (keeps_attacks, metrics["accuracy"], metrics["balanced_accuracy"])
                    if best is None or rank > best[0]:
                        best = rank, model, trial
    _, model, selected = best
    print("Validation selection", selected, flush=True)

    args.output.mkdir(parents=True, exist_ok=False)
    model_path = args.output / "web_filter.txt"
    model.save_model(str(model_path), num_iteration=selected["iteration"])
    restored = lgb.Booster(model_file=str(model_path))

    def score(features, labels):
        before = existing(features)
        # FTP and records with the original seven features use the saved fallback as before.
        available = np.isfinite(features[:, len(FEATURES):]).all(axis=1) & (features[:, 6] == 1) & (features[:, 5] == 0)
        p = np.full((len(features), selected["classes"]), np.nan)
        if available.any():
            scored = restored.predict(representation(features[available]), num_threads=2)
            p[available] = np.column_stack((scored, 1 - scored)) if selected["classes"] == 2 else scored
        return {"prior": evaluate(labels, before),
                "filtered": evaluate(labels, revise(before, p, selected["classes"], selected["threshold"]))}

    original_rows = json.loads((raw / "unsw-baseline-rows.json").read_text(encoding="utf-8"))["test"]
    original, original_y = arrays(original_rows)
    original = np.pad(original.astype(float), ((0, 0), (0, len(RICH) - len(FEATURES))), constant_values=np.nan)
    original_result = score(original, original_y)
    if original_result["prior"]["confusion_matrix"] != base_report["original_holdout"]["candidate"]["confusion_matrix"]:
        raise ValueError("Original fallback benchmark could not be reproduced")
    tshark = Path("C:/Program Files/Wireshark/tshark.exe")
    ftp, _ = load_darpa(raw, tshark, "darpa-w2fri")
    later_rows = read_web(raw / "cic2017-corrected.zip") + ftp_only(ftp)
    later, later_y = arrays(later_rows)
    later_result = score(later, later_y)
    if later_result["prior"]["confusion_matrix"] != base_report["later_holdout"]["candidate"]["confusion_matrix"]:
        raise ValueError("Later fallback benchmark could not be reproduced")
    before = existing(later)
    false_alarms = (later_y == 0) & (before != 0)
    true_benign = (later_y == 0) & (before == 0)
    observed = np.isfinite(later[:, len(FEATURES):]).all(axis=1)
    diagnostic_columns = (0, 1, 2, len(FEATURES), len(FEATURES) + 1)
    benign_diagnostic = {name: {
        "count": int((mask & observed).sum()),
        "median": dict(zip((RICH[i] for i in diagnostic_columns),
                           np.median(later[mask & observed][:, diagnostic_columns], axis=0).tolist()))
    } for name, mask in (("benign_false_alarms_web", false_alarms), ("correct_benign_web", true_benign))}
    with (args.output / "metrics.json").open("w", encoding="utf-8") as stream:
        json.dump({"training": "Berkat web recordings", "validation": "CSE-CIC-IDS2018 February 22",
                   "validation_prior": val_before, "selection": selected, "trials": trials,
                   "original": original_result, "later": later_result, "classes": CLASSES,
                   "diagnosis": benign_diagnostic}, stream, indent=2)
    for split, result in (("Original", original_result), ("Later", later_result)):
        print(split, {name: round(metrics["accuracy"] * 100, 2) for name, metrics in result.items()}, flush=True)


if __name__ == "__main__":
    main()
