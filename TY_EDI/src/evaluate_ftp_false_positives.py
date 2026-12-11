"""Evaluate FTP confirmation without changing the original flow-only path."""

import hashlib
import json
from pathlib import Path

import lightgbm as lgb
import numpy as np
from sklearn.neighbors import NearestNeighbors

from evaluate_flow_baseline_refinement import BASELINE, arrays
from evaluate_flow_capture_shift import predict
from evaluate_flow_false_positives import representation, revise
from train_independent_capture_flows import FEATURES, ROOT, load_darpa
from train_web_flow_capture_holdout import evaluate, ftp_only, read_web


def ftp_space(vectors):
    return np.log1p(vectors[:, :3] * np.array([1000, 1, 1]))


def ftp_override(base, vectors, benign_reference, attack_reference, radius):
    updated = base.copy()
    coords = ftp_space(vectors)
    benign = benign_reference.kneighbors(coords, n_neighbors=4)[0][:, -1]
    attack = attack_reference.kneighbors(coords)[0][:, 0]
    updated[(base == 1) & (benign < radius) & (attack > 2 * radius)] = 0
    return updated


def main():
    data = ROOT / ".aegis-local/capture-research"
    shift = ROOT / "outputs/flow_capture_shift"
    web = ROOT / "outputs/flow_false_positive_filter"
    output = ROOT / "outputs/flow_ftp_capture_reference"
    if output.exists():
        raise FileExistsError(output)
    original_data = json.loads((data / "unsw-baseline-rows.json").read_text(encoding="utf-8"))
    web_report = json.loads((web / "metrics.json").read_text(encoding="utf-8"))
    shift_report = json.loads((shift / "metrics.json").read_text(encoding="utf-8"))
    checkpoint = BASELINE / "lightgbm.txt"
    checksum = hashlib.sha256(checkpoint.read_bytes()).hexdigest()
    if checksum != shift_report["baseline_sha256"]:
        raise ValueError("Preserved baseline checksum mismatch")
    baseline = lgb.Booster(model_file=str(checkpoint))
    fallback = lgb.Booster(model_file=str(shift / "candidate_web.txt"))
    web_filter = lgb.Booster(model_file=str(web / "web_filter.txt"))
    support = NearestNeighbors(n_neighbors=1).fit(np.load(shift / "february_web_support.npy", allow_pickle=False))
    config = shift_report["selected"]
    web_config = web_report["selection"]

    def previous(x):
        return predict(baseline, fallback, support, config["radius"], config["min_probability"], x[:, :len(FEATURES)])

    def observe_ftp(stem):
        cached = data / f"{stem}-ftp-rows.json"
        if cached.is_file():
            return json.loads(cached.read_text(encoding="utf-8"))
        rows, _ = load_darpa(data, Path("C:/Program Files/Wireshark/tshark.exe"), stem)
        return rows

    source, source_y = arrays(observe_ftp("darpa-w3wed"))
    reference = ftp_space(source)
    benign_reference = NearestNeighbors(n_neighbors=4).fit(reference[source_y == 0])
    attack_reference = NearestNeighbors(n_neighbors=1).fit(reference[source_y == 1])
    validation_x, validation_y = arrays(original_data["train"])
    controls = (validation_x[:, 5] == 1) & np.isin(validation_y, (0, 1))
    val, val_y = validation_x[controls], validation_y[controls]
    before = previous(val)
    attack = val_y == 1
    prior_detected = (before[attack] == 1).sum()
    prior_correct = (before == val_y).sum()
    selected = ((int(prior_correct), 0), {"radius": 0.0})
    trials = []
    for radius in (0.025, 0.05, 0.10, 0.20, 0.30):
        after = ftp_override(before, val, benign_reference, attack_reference, radius)
        training_base = np.ones(len(source), dtype=int)
        calibration = ftp_override(training_base, source, benign_reference, attack_reference, radius)
        detected = int((after[attack] == 1).sum())
        correct = int((after == val_y).sum())
        coverage = int(((calibration == 0) & (source_y == 0)).sum())
        trial = {"radius": radius, "validation_correct": correct,
                 "validation_ftp_detected": detected, "reference_benign_coverage": coverage}
        trials.append(trial)
        rank = correct, coverage
        if detected >= prior_detected and rank > selected[0]:
            selected = rank, trial
    _, setting = selected
    print(f"FTP validation correct: {prior_correct}/{len(val)} before. Selected {setting}", flush=True)

    ftp_rows = ftp_only([(tuple(vector), label) for vector, label in observe_ftp("darpa-w2fri")])
    ftp_vectors, ftp_y = arrays(ftp_rows)
    web_vectors, web_y = arrays(read_web(data / "cic2017-corrected.zip"))
    probabilities = web_filter.predict(representation(web_vectors), num_threads=2)
    if web_config["classes"] == 2:
        probabilities = np.column_stack((probabilities, 1 - probabilities))
    web_prediction = revise(previous(web_vectors), probabilities, web_config["classes"], web_config["threshold"])
    ftp_prediction = previous(ftp_vectors)
    labels = np.concatenate((web_y, ftp_y))
    before_result = evaluate(labels, np.concatenate((web_prediction, ftp_prediction)))
    if before_result["confusion_matrix"] != web_report["later"]["filtered"]["confusion_matrix"]:
        raise ValueError("Saved web filter benchmark could not be reproduced")
    refined_ftp = ftp_override(ftp_prediction, ftp_vectors, benign_reference, attack_reference, setting["radius"])
    result = evaluate(labels, np.concatenate((web_prediction, refined_ftp)))
    original_x, original_y = arrays(original_data["test"])
    original = evaluate(original_y, previous(original_x))
    if original["confusion_matrix"] != web_report["original"]["filtered"]["confusion_matrix"]:
        raise ValueError("Original holdout differs from the saved web filter")
    output.mkdir(parents=True, exist_ok=False)
    np.savez_compressed(output / "ftp_reference.npz", benign=reference[source_y == 0], attack=reference[source_y == 1])
    report = {"baseline_sha256": checksum, "training": "DARPA week 3 Wednesday",
              "validation": "UNSW-NB15 February (unseen by the FTP reference, used by the upstream baseline)",
              "validation_count": len(val),
              "validation_baseline_correct": int(prior_correct), "selection": setting, "trials": trials,
              "later_before": before_result, "later_after": result, "original": original}
    (output / "metrics.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Later {result['accuracy']:.2%}. Original {original['accuracy']:.2%}.", flush=True)


if __name__ == "__main__":
    main()
