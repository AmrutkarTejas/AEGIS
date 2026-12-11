"""Diagnose capture shift and evaluate a web-flow fallback for the saved baseline."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

import lightgbm as lgb
import numpy as np
from sklearn.neighbors import NearestNeighbors
from sklearn.utils.class_weight import compute_sample_weight

from evaluate_flow_baseline_refinement import BASELINE, arrays, recalls
from train_independent_capture_flows import CLASSES, FEATURES, ROOT, load_berkat, load_darpa, load_unsw
from train_web_flow_capture_holdout import evaluate, ftp_only, read_web


WEB_CLASSES = np.array([0, 2, 3])
FTP = 1
FTP_FLAG, WEB_FLAG = (FEATURES.index(name) for name in ("ftp_service", "web_service"))
DISTANCE_COLUMNS = (0, 1, 2)


def basic(rows):
    return [(vector[:len(FEATURES)], label) for vector, label in rows]


def web_service(features):
    return (features[:, WEB_FLAG] == 1) & (features[:, FTP_FLAG] == 0)


def support_space(features):
    return np.log1p(features[:, DISTANCE_COLUMNS])


def predict(baseline, web_model, support, radius, confidence, features):
    decisions = baseline.predict(features, num_threads=2)
    original = decisions.argmax(axis=1)
    eligible = web_service(features)
    if not eligible.any():
        return original
    local = decisions[eligible].copy()
    local[:, FTP] = -1
    corrected = local.argmax(axis=1)
    if web_model is not None:
        distance = support.kneighbors(support_space(features[eligible]), return_distance=True)[0][:, 0]
        probabilities = web_model.predict(features[eligible, :FTP_FLAG], num_threads=2)
        use_fallback = ((distance > radius) | (original[eligible] == FTP)) & (probabilities.max(axis=1) >= confidence)
        corrected[use_fallback] = WEB_CLASSES[probabilities[use_fallback].argmax(axis=1)]
    original[eligible] = corrected
    return original


def cache(path, factory):
    if path.is_file():
        return json.loads(path.read_text(encoding="utf-8"))
    value = factory()
    path.write_text(json.dumps(value), encoding="utf-8")
    return value


def diagnose(train_features, train_labels, later_features, later_labels, predictions, radius_model):
    web = web_service(later_features)
    medians = {}
    for label in WEB_CLASSES:
        train_values = train_features[(train_labels == label) & web_service(train_features)]
        later_values = later_features[(later_labels == label) & web]
        medians[CLASSES[label]] = {
            name: dict(zip((FEATURES[i] for i in DISTANCE_COLUMNS), np.median(values[:, DISTANCE_COLUMNS], axis=0).tolist()))
            for name, values in (("train", train_values), ("later", later_values)) if len(values)
        }
    distances = radius_model.kneighbors(support_space(later_features[web]), return_distance=True)[0][:, 0]
    return {"web_flows": int(web.sum()), "web_flows_predicted_ftp": int((web & (predictions == FTP)).sum()),
            "median_distances": {"later_web": float(np.median(distances))},
            "medians_by_class": medians}


def metrics(features, labels, baseline, candidate, support, radius, confidence):
    old_predictions = baseline.predict(features, num_threads=2).argmax(axis=1)
    predictions = predict(baseline, candidate, support, radius, confidence, features)
    return {"baseline": evaluate(labels, old_predictions), "candidate": evaluate(labels, predictions)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=ROOT / ".aegis-local/capture-research")
    parser.add_argument("--tshark", type=Path, default=Path("C:/Program Files/Wireshark/tshark.exe"))
    parser.add_argument("--output", type=Path, default=ROOT / "outputs/flow_capture_shift")
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Choose an unused output directory")
    raw = args.data
    checkpoint = BASELINE / "lightgbm.txt"
    saved = json.loads((BASELINE / "metrics.json").read_text(encoding="utf-8"))
    checksum = hashlib.sha256(checkpoint.read_bytes()).hexdigest()
    if checksum != saved["model_sha256"]:
        raise ValueError("Preserved baseline checksum mismatch")
    baseline = lgb.Booster(model_file=str(checkpoint))
    # Only February participates in training. January is scored after selection.
    unsw = cache(raw / "unsw-baseline-rows.json", lambda: load_unsw(raw))
    train_x, train_y = arrays(unsw["train"])
    validation_rows = cache(raw / "cic2018-web-benchmark-rows.json", lambda: read_web(raw / "cic2018-web-corrected.csv"))
    validation_x, validation_y = arrays(basic(validation_rows))
    web = web_service(train_x) & np.isin(train_y, WEB_CLASSES)
    source_x, source_y = train_x[web], train_y[web]
    extra_x, extra_y = arrays(load_berkat(raw))
    extra_web = web_service(extra_x)
    extra_x, extra_y = extra_x[extra_web], extra_y[extra_web]
    support = NearestNeighbors(n_neighbors=1).fit(support_space(source_x))
    print("February web training", Counter(CLASSES[i] for i in source_y), flush=True)
    print("Berkat web training", Counter(CLASSES[i] for i in extra_y), flush=True)
    combined_x = np.vstack((source_x, extra_x))[:, :FTP_FLAG]
    combined_y = np.searchsorted(WEB_CLASSES, np.concatenate((source_y, extra_y)))
    models = [("service_constraint", None)]
    for source_fraction in (0.25, 0.5, 0.75):
        weights = np.concatenate((compute_sample_weight("balanced", source_y) * source_fraction / len(source_y),
                                  compute_sample_weight("balanced", extra_y) * (1 - source_fraction) / len(extra_y)))
        dataset = lgb.Dataset(combined_x, label=combined_y, weight=weights * len(weights),
                              feature_name=list(FEATURES[:FTP_FLAG]))
        for leaves in (7, 15):
            for rounds in (12, 50):
                model = lgb.train({"objective": "multiclass", "num_class": 3, "num_leaves": leaves,
                                   "min_data_in_leaf": 12, "learning_rate": 0.08, "verbosity": -1,
                                   "num_threads": 2, "seed": 42}, dataset, num_boost_round=rounds)
                models.append((f"web_{source_fraction}_{leaves}_{rounds}", model))
    old_predictions = baseline.predict(validation_x, num_threads=2).argmax(axis=1)
    val_baseline = evaluate(validation_y, old_predictions)
    best, trials = None, []
    for name, model in models:
        settings = ((0.0, 0.0),) if model is None else ((radius, confidence) for radius in (0.0, 0.2, 0.5, 1.0, 1.5)
                                                        for confidence in (0.0, 0.5, 0.65))
        for radius, confidence in settings:
            guesses = predict(baseline, model, support, radius, confidence, validation_x)
            score = evaluate(validation_y, guesses)
            gains = score["per_class"]["SQL Injection"]["recall"] > val_baseline["per_class"]["SQL Injection"]["recall"]
            rank = (gains and score["accuracy"] > val_baseline["accuracy"], score["balanced_accuracy"], score["accuracy"])
            trial = {"strategy": name, "radius": radius, "min_probability": confidence,
                     "accuracy": score["accuracy"], "balanced_accuracy": score["balanced_accuracy"],
                     "per_class_recall": dict(zip(CLASSES, recalls(score)))}
            trials.append(trial)
            if best is None or rank > best[0]:
                best = rank, model, trial
    _, model, selected = best
    print("Validation selection", selected, flush=True)

    original_x, original_y = arrays(unsw["test"])
    original = metrics(original_x, original_y, baseline, model, support, selected["radius"], selected["min_probability"])
    if original["baseline"]["confusion_matrix"] != saved["test"]["confusion_matrix"]:
        raise ValueError("Original holdout does not reproduce the checkpoint")
    ftp, _ = load_darpa(raw, args.tshark, "darpa-w2fri")
    later_x, later_y = arrays(basic(read_web(raw / "cic2017-corrected.zip") + ftp_only(ftp)))
    later = metrics(later_x, later_y, baseline, model, support, selected["radius"], selected["min_probability"])
    service_only = evaluate(later_y, predict(baseline, None, support, 0.0, 0.0, later_x))
    diagnosis = diagnose(train_x, train_y, later_x, later_y, baseline.predict(later_x).argmax(axis=1), support)
    diagnosis["median_distances"]["validation_web"] = float(np.median(support.kneighbors(support_space(validation_x))[0]))
    original_passes = (original["candidate"]["accuracy"] >= original["baseline"]["accuracy"] and
                       all(new >= old for old, new in zip(recalls(original["baseline"]), recalls(original["candidate"]))))
    args.output.mkdir(parents=True, exist_ok=False)
    if model is not None:
        model.save_model(str(args.output / "candidate_web.txt"))
        np.save(args.output / "february_web_support.npy", support_space(source_x))
    report = {"baseline_sha256": checksum, "classes": CLASSES, "diagnosis": diagnosis,
              "train_recordings": ["UNSW-NB15 February", "Berkat web recordings"],
              "validation_recording": "Corrected CSE-CIC-IDS2018 February 22",
              "validation_baseline": val_baseline, "validation_trials": trials, "selected": selected,
              "original_holdout": original, "later_holdout": later, "later_service_constraint": service_only,
              "original_nonregression": original_passes}
    (args.output / "metrics.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    for name, comparisons in (("Original", original), ("Later", later)):
        print(name, {key: round(value["accuracy"] * 100, 2) for key, value in comparisons.items()}, flush=True)


if __name__ == "__main__":
    main()
