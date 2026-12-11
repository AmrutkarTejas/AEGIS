"""Train one 16-class LightGBM from packet CSVs with documented recording groups."""

import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
from zipfile import ZipFile

import lightgbm as lgb
import numpy as np
from sklearn.utils.class_weight import compute_sample_weight

from train_lsnm2024_context import CATEGORIES, CLASS_NAMES, CONTEXT, DATA, FEATURES, SEED, evaluate, extract_capture


CLASSES = list(CLASS_NAMES.values())
SPLITS = ("train", "validation", "test")


def check_manifest(entries):
    counts = defaultdict(set)
    for entry in entries:
        label = CLASS_NAMES[entry["folder"]]
        counts[label].add(entry.get("recording_id") or entry["file"])
    short = {label: len(SPLITS) - len(counts[label]) for label in CLASSES if len(counts[label]) < len(SPLITS)}
    if short:
        gaps = ", ".join(f"{label}: {missing}" for label, missing in short.items())
        raise ValueError(f"Missing at least {sum(short.values())} independent class-by-recording assignments. {gaps}")

    assignments, files = {}, set()
    coverage = {name: set() for name in SPLITS}
    for entry in entries:
        file, group, split = (entry[key] for key in ("file", "recording_id", "split"))
        if not group or file in files or split not in SPLITS or entry["rows"] < 1:
            raise ValueError(f"Invalid recording assignment for {file}")
        files.add(file)
        if assignments.setdefault(group, split) != split:
            raise ValueError(f"Recording {group} occurs in multiple splits")
        coverage[split].add(CLASS_NAMES[entry["folder"]])
    missing = {name: sorted(set(CLASSES) - labels) for name, labels in coverage.items() if len(labels) < len(CLASSES)}
    if missing:
        raise ValueError(f"Class coverage is incomplete: {missing}")


def make_split(archive, captures, split, train_vocab, max_rows):
    rng = np.random.default_rng(SEED)
    features, labels = [], []
    for capture in captures:
        if capture["split"] != split:
            continue
        rows = capture["rows"]
        chosen = np.sort(rng.choice(rows, min(rows, max_rows), replace=False))
        vocab = train_vocab if split == "train" else [values.copy() for values in train_vocab]
        base, context, _, _ = extract_capture(archive, capture, chosen, vocab, whole_capture_split=SPLITS.index(split))
        if split != "train":
            for index, known in enumerate(train_vocab, start=len(FEATURES) - len(CATEGORIES)):
                base[base[:, index] >= len(known), index] = np.nan
        features.append(np.column_stack((base, context)))
        labels.append(np.full(len(base), CLASSES.index(CLASS_NAMES[capture["folder"]])))
    return np.concatenate(features), np.concatenate(labels)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, default=DATA / "dataset.zip")
    parser.add_argument("--manifest", type=Path, default=DATA / "audit.json")
    parser.add_argument("--output", type=Path, default=Path("outputs/lsnm2024_capture_disjoint"))
    parser.add_argument("--rows-per-file", type=int, default=30_000)
    parser.add_argument("--threads", type=int, default=4)
    args = parser.parse_args()
    if args.rows_per_file < 1 or args.threads < 1 or args.output.exists():
        parser.error("Use positive limits and a fresh output directory")
    captures = json.loads(args.manifest.read_text(encoding="utf-8"))["captures"]
    try:
        check_manifest(captures)
    except (KeyError, ValueError) as error:
        parser.error(str(error))

    vocab = [{} for _ in CATEGORIES]
    feature_names = [name.replace(" ", "_") for name in (*FEATURES, *CONTEXT)]
    counts = {}
    with ZipFile(args.archive) as archive:
        seen = {}
        for capture in captures:
            with archive.open(capture["file"]) as source:
                digest = hashlib.file_digest(source, "sha256").hexdigest()
            prior = seen.setdefault(digest, capture["split"])
            if prior != capture["split"]:
                raise ValueError(f"Duplicate file content crosses splits: {capture['file']}")

        train, y_train = make_split(archive, captures, "train", vocab, args.rows_per_file)
        validation, y_val = make_split(archive, captures, "validation", vocab, args.rows_per_file)
        kwargs = {"feature_name": feature_names, "categorical_feature": [name.replace(" ", "_") for name in CATEGORIES]}
        fit = lgb.Dataset(train, label=y_train, weight=compute_sample_weight("balanced", y_train), **kwargs)
        hold = lgb.Dataset(validation, label=y_val, reference=fit, weight=compute_sample_weight("balanced", y_val))
        model = lgb.train({"objective": "multiclass", "num_class": len(CLASSES), "metric": "multi_logloss",
                           "learning_rate": 0.06, "num_leaves": 63, "num_threads": args.threads,
                           "verbosity": -1, "seed": SEED}, fit, num_boost_round=300, valid_sets=[hold],
                          callbacks=[lgb.early_stopping(25, verbose=False)])
        args.output.mkdir(parents=True, exist_ok=False)
        artifact = args.output / "lightgbm.txt"
        model.save_model(str(artifact))
        test, y_test = make_split(archive, captures, "test", vocab, args.rows_per_file)

    for name, labels in zip(SPLITS, (y_train, y_val, y_test), strict=True):
        counts[name] = dict(zip(CLASSES, np.bincount(labels, minlength=len(CLASSES)).tolist(), strict=True))
    saved = lgb.Booster(model_file=str(artifact))
    metrics = evaluate(y_test, saved.predict(test, num_threads=args.threads), CLASSES)
    report = {"classes": CLASSES, "features": feature_names, "counts": counts,
              "category_codes": dict(zip(CATEGORIES, vocab, strict=True)), "captures": captures,
              "model_sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(), "test": metrics}
    (args.output / "metrics.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Whole-capture test accuracy: {metrics['accuracy']:.2%}")
    for name in CLASSES:
        print(f"{name}: {metrics['per_class'][name]['recall']:.2%} recall")


if __name__ == "__main__":
    main()
