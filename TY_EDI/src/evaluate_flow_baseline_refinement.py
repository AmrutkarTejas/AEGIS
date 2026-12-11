"""Evaluate a targeted SQL Injection/XSS refinement of the preserved four-class baseline."""

import argparse
import hashlib
import json
from pathlib import Path

import lightgbm as lgb
import numpy as np
from sklearn.utils.class_weight import compute_sample_weight

from train_independent_capture_flows import FEATURES, ROOT, SOURCES, CLASSES, load_berkat, load_darpa, load_unsw
from train_web_flow_capture_holdout import EXTRA, evaluate, ftp_only, read_web


SQL, XSS = (CLASSES.index(name) for name in ("SQL Injection", "XSS"))
BASELINE = ROOT / "models/independent_capture_80_18"
DIRECTIONAL = ("forward_minus_reverse_bytes_per_packet", "log_forward_reverse_iat_ratio")
PACKET_COLUMNS = tuple(range(5))
DIRECTIONAL_COLUMNS = PACKET_COLUMNS + (len(FEATURES), len(FEATURES) + 1)


def directional(base, forward_bytes, reverse_bytes, forward_iat, reverse_iat):
    forward, reverse = base[1:3]
    size = forward_bytes / forward - reverse_bytes / reverse if forward and reverse else np.nan
    timing = np.log((forward_iat + 1e-6) / (reverse_iat + 1e-6)) if forward > 1 and reverse > 1 else np.nan
    return size, timing


def unsw_directional(row, base):
    return directional(base, float(row[7]), float(row[8]), float(row[30]) / 1000, float(row[31]) / 1000)


def berkat_directional(row, base):
    keys = ("forward_payload_bytes", "reverse_payload_bytes", "forward_iat_mean", "reverse_iat_mean")
    values = [float(next(row[key] for key in EXTRA[name] if key in row)) for name in keys]
    return directional(base, *values[:2], values[2] / 1e6, values[3] / 1e6)


def add_missing_directional(rows):
    return [(vector[:len(FEATURES)] + (np.nan,) * len(DIRECTIONAL), label) for vector, label in rows]


def add_cic_directional(rows):
    indexes = [len(FEATURES) + list(EXTRA).index(name) for name in
               ("forward_payload_bytes", "reverse_payload_bytes", "forward_iat_mean", "reverse_iat_mean")]
    return [(vector[:len(FEATURES)] + directional(vector, *(vector[index] for index in indexes)), label)
            for vector, label in rows]


def arrays(rows):
    vectors, labels = zip(*rows)
    return np.asarray(vectors), np.asarray([CLASSES.index(label) for label in labels])


def refine(probabilities, scores, threshold):
    """Reconsider the attack subtype while preserving the baseline incident decisions."""
    original = probabilities.argmax(axis=1)
    eligible = (original == SQL) | (original == XSS)
    refined = original.copy()
    refined[eligible] = np.where(scores[eligible] > threshold, XSS, SQL)
    return refined


def subtype_scores(baseline_probabilities, candidate, features, columns):
    if candidate is not None:
        return candidate.predict(features[:, columns], num_threads=2)
    p = baseline_probabilities
    return p[:, XSS] / np.maximum(p[:, XSS] + p[:, SQL], np.finfo(float).tiny)


def recalls(metrics):
    return [metrics["per_class"][name]["recall"] for name in CLASSES]


def nonregression(before, after):
    return (after["accuracy"] > before["accuracy"]
            and after["balanced_accuracy"] > before["balanced_accuracy"]
            and all(new >= old for old, new in zip(recalls(before), recalls(after))))


def pair(model, candidate, threshold, columns, rows):
    features, labels = arrays(rows)
    probabilities = model.predict(features[:, :len(FEATURES)], num_threads=2)
    baseline = evaluate(labels, probabilities.argmax(axis=1))
    scores = subtype_scores(probabilities, candidate, features, columns)
    return {"baseline": baseline, "refinement": evaluate(labels, refine(probabilities, scores, threshold))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=ROOT / ".aegis-local/capture-research")
    parser.add_argument("--tshark", type=Path, default=Path("C:/Program Files/Wireshark/tshark.exe"))
    parser.add_argument("--output", type=Path, default=ROOT / "outputs/flow_baseline_refinement")
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Choose an unused output directory")

    checkpoint = BASELINE / "lightgbm.txt"
    checkpoint_hash = hashlib.sha256(checkpoint.read_bytes()).hexdigest()
    saved = json.loads((BASELINE / "metrics.json").read_text(encoding="utf-8"))
    if saved["model_sha256"] != checkpoint_hash:
        raise ValueError("Preserved baseline checksum mismatch")
    baseline = lgb.Booster(model_file=str(checkpoint))

    print("Loading independent training and validation recordings", flush=True)
    data = load_unsw(args.data, unsw_directional)
    darpa, _ = load_darpa(args.data, args.tshark)
    validation = load_berkat(args.data, berkat_directional) + add_missing_directional(darpa)
    train_x, train_y = arrays(data["train"])
    val_x, val_y = arrays(validation)
    web = (train_y == SQL) | (train_y == XSS)
    val_probabilities = baseline.predict(val_x[:, :len(FEATURES)], num_threads=2)
    val_baseline = evaluate(val_y, val_probabilities.argmax(axis=1))

    models = [("baseline_subtype_calibration", None, ())]
    labels = train_y[web] == XSS
    names = FEATURES + DIRECTIONAL
    feature_sets = {"packet": PACKET_COLUMNS, "directional": DIRECTIONAL_COLUMNS,
                    "size": PACKET_COLUMNS + (len(FEATURES),), "timing": PACKET_COLUMNS + (len(FEATURES) + 1,)}
    for feature_set, columns in feature_sets.items():
        for leaves in (4, 8, 15):
            fit = lgb.Dataset(train_x[web][:, columns], label=labels, weight=compute_sample_weight("balanced", labels),
                              feature_name=[names[index] for index in columns])
            specialist = lgb.train({"objective": "binary", "num_leaves": leaves, "min_data_in_leaf": 8,
                                    "learning_rate": .06, "verbosity": -1, "num_threads": 2, "seed": 42},
                                   fit, num_boost_round=90)
            models.append((f"{feature_set}_lightgbm_{leaves}_leaves", specialist, columns))

    trials, best = [], None
    for name, model, columns in models:
        scores = subtype_scores(val_probabilities, model, val_x, columns)
        for threshold in (0.25, 0.35, 0.45, 0.5, 0.55, 0.65, 0.75):
            result = evaluate(val_y, refine(val_probabilities, scores, threshold))
            passes = nonregression(val_baseline, result)
            trial = {"strategy": name, "features": [names[index] for index in columns],
                     "threshold": threshold, "passes_validation": passes,
                     "accuracy": result["accuracy"], "balanced_accuracy": result["balanced_accuracy"],
                     "class_recall": dict(zip(CLASSES, recalls(result)))}
            trials.append(trial)
            # Even if nothing passes validation, evaluate the strongest trial for diagnosis only.
            rank = (passes, result["balanced_accuracy"], result["accuracy"])
            if best is None or rank > best[0]:
                best = rank, model, columns, trial
    _, candidate, columns, selection = best
    print(f"Validation-selected trial: {selection}", flush=True)

    original = pair(baseline, candidate, selection["threshold"], columns, data["test"])
    if original["baseline"]["confusion_matrix"] != saved["test"]["confusion_matrix"]:
        raise ValueError("Original holdout does not reproduce the preserved baseline")
    ftp, _ = load_darpa(args.data, args.tshark, "darpa-w2fri")
    later_rows = add_cic_directional(read_web(args.data / "cic2017-corrected.zip")) + add_missing_directional(ftp_only(ftp))
    later = pair(baseline, candidate, selection["threshold"], columns, later_rows)
    passes_known_holdouts = all(nonregression(group["baseline"], group["refinement"]) for group in (original, later))
    args.output.mkdir(parents=True, exist_ok=False)
    if candidate is not None:
        candidate.save_model(str(args.output / "candidate_web_subtype.txt"))
    report = {"baseline": str(checkpoint.relative_to(ROOT)), "baseline_sha256": checkpoint_hash,
              "classes": CLASSES, "recording_groups": SOURCES,
              "later_test_groups": ["Corrected CICIDS2017 Thursday", "DARPA IDEVAL week 2 Friday"],
              "validation_baseline": val_baseline, "validation_trials": trials, "selected": selection,
              "original_holdout": original, "later_holdout": later,
              "passes_known_holdouts": passes_known_holdouts, "active_research_baseline": str(checkpoint.relative_to(ROOT))}
    (args.output / "metrics.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    for name, result in (("Original holdout", original), ("Later holdout", later)):
        print(f"{name}: {result['baseline']['accuracy']:.2%} baseline, {result['refinement']['accuracy']:.2%} trial", flush=True)


if __name__ == "__main__":
    main()
