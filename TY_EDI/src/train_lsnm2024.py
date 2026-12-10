"""Benchmark LightGBM and XGBoost on the official LSNM2024 v2 packet CSVs."""

import argparse
import csv
import hashlib
import io
import json
import math
import time
from collections import Counter
from pathlib import Path, PurePosixPath
from zipfile import ZipFile

import lightgbm as lgb
import numpy as np
import pandas as pd
import xgboost as xgb
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
)
from sklearn.utils.class_weight import compute_sample_weight


ARCHIVE_SHA256 = "f8213ac5df47370137b17e9027e10a8b18a52984724ceaa0ccb97b668e5eb254"
SEED = 42
CATEGORIES = ("Ethernet Type", "IP Protocol", "HTTP Request Method")
NUMERIC = (
    "Length", "IP Length", "IP TTL", "IP Flags", "IP Fragment Offset",
    "IP Version", "IP DSCP Field", "TCP Length", "TCP Flags",
    "TCP Window Size", "UDP Length", "ICMP Type", "HTTP Response Code",
    "HTTP Content-Length",
)
FEATURES = NUMERIC + CATEGORIES
CLASS_NAMES = {
    "ARP-spoof": "MITM ARP Spoofing",
    "Benign": "Benign",
    "DDOS RAW": "DDoS RAW IP",
    "DDOS icmp": "DDoS ICMP",
    "DDOS-UDP": "DDoS UDP",
    "DOS": "DoS",
    "Exploiting FTP": "FTP Exploitation",
    "FTP Brute Force": "FTP Brute Force",
    "Fuzzing": "Fuzzing",
    "ICMP Flood": "ICMP Flood",
    "Port Scanning": "Port Scan",
    "Remote Code Execution": "Remote Code Execution",
    "SQL injection": "SQL Injection",
    "SSH Brute Force": "SSH Brute Force",
    "syn flood": "SYN Flood",
    "XSS": "XSS",
}
ROW_LABELS = {
    "ARP-spoof": "mitm-arp-spoofing",
    "Benign": "normal",
    "Exploiting FTP": "exploiting-ftp",
    "Fuzzing": "fuzzing",
}


def audit_captures(archive):
    captures = []
    for member in sorted(archive.namelist()):
        path = PurePosixPath(member)
        if path.suffix.lower() != ".csv":
            continue
        folder = path.parts[2] if path.parts[1] == "Malicious" else path.parts[1]
        with archive.open(member) as stream:
            rows = csv.reader(io.TextIOWrapper(stream, encoding="utf-8-sig", newline=""))
            header = next(rows)
            label_index = header.index("label") if "label" in header else None
            observed_labels = Counter()
            count = 0
            for row in rows:
                if not row:
                    continue
                if len(row) != len(header):
                    raise ValueError(f"Malformed row in {member}")
                count += 1
                if label_index is not None:
                    observed_labels[row[label_index].strip().casefold()] += 1
        captures.append({"file": member, "folder": folder, "rows": count, "labels": dict(observed_labels)})
        print(f"Counted {count:,} rows in {path.name}", flush=True)
    return captures


def number(value):
    value = value.split(",", 1)[0].strip()
    if not value:
        return np.nan
    try:
        result = int(value, 16) if value.lower().startswith("0x") else float(value)
        return result if math.isfinite(result) else np.nan
    except ValueError:
        return np.nan


def load_sample(archive, captures, class_index, cap, rng):
    train, test, splits = [], [], []
    for folder, label in class_index.items():
        files = [capture for capture in captures if capture["folder"] == folder]
        total = sum(capture["rows"] for capture in files)
        chosen = np.sort(rng.choice(total, min(total, cap), replace=False))
        offset = 0
        for capture in files:
            end = offset + capture["rows"]
            left, right = chosen.searchsorted([offset, end])
            indices = iter(chosen[left:right] - offset)
            target = next(indices, None)
            offset = end
            if target is None:
                continue
            records = []
            with archive.open(capture["file"]) as stream:
                rows = csv.reader(io.TextIOWrapper(stream, encoding="utf-8-sig", newline=""))
                header = next(rows)
                columns = [header.index(name) for name in FEATURES]
                time_column = header.index("Frame Time (Epoch)")
                for index, row in enumerate(row for row in rows if row):
                    if index != target:
                        continue
                    numerical = tuple(number(row[c]) for c in columns[:len(NUMERIC)])
                    categorical = tuple(row[c].split(",", 1)[0].strip() for c in columns[len(NUMERIC):])
                    records.append((number(row[time_column]), numerical + categorical + (label,)))
                    target = next(indices, None)
                    if target is None:
                        break
            if len(records) != right - left:
                raise ValueError(f"Row count changed for {capture['file']}")
            timestamps = np.asarray([stamp for stamp, _ in records])
            time_based = np.isfinite(timestamps).all() and timestamps.min() < timestamps.max()
            if time_based:
                records.sort(key=lambda record: record[0])
            cutoff = int(0.8 * len(records))
            train_end = cutoff - max(1, len(records) // 100)
            if time_based and 0 < cutoff < len(records):
                test_start = records[cutoff][0]
                while train_end > 0 and records[train_end - 1][0] >= test_start:
                    train_end -= 1
            training_rows = [row for _, row in records[:max(0, train_end)]]
            test_rows = [row for _, row in records[cutoff:]]
            train.extend(training_rows)
            test.extend(test_rows)
            splits.append({
                "file": capture["file"],
                "split_basis": "timestamp" if time_based else "row order",
                "train": len(training_rows),
                "test": len(test_rows),
            })
        print(f"Prepared samples for {CLASS_NAMES[folder]}", flush=True)
    return train, test, splits


def feature_matrix(rows, categories=None):
    frame = pd.DataFrame.from_records(rows, columns=(*FEATURES, "label"))
    if categories is None:
        categories = {name: sorted(set(frame[name]) - {""}) for name in CATEGORIES}
    for name in CATEGORIES:
        observed = frame[name].where(frame[name].isin(categories[name]))
        codes = pd.Categorical(observed, categories=categories[name]).codes.astype(np.float32)
        codes[codes < 0] = np.nan
        frame[name] = codes
    return frame.loc[:, FEATURES].astype(np.float32), frame["label"].to_numpy(), categories


def benchmark(train, test, model_dir, class_names, threads):
    x_train, y_train, categories = feature_matrix(train)
    x_test, y_test, _ = feature_matrix(test, categories)
    labels = np.arange(len(class_names))
    if not (np.array_equal(np.unique(y_train), labels) and np.array_equal(np.unique(y_test), labels)):
        raise ValueError("At least one class has no training or test rows")
    weights = compute_sample_weight("balanced", y_train)
    models = [
        ("LightGBM", lgb.LGBMClassifier(n_estimators=100, max_depth=7, num_leaves=31,
                                      n_jobs=threads, random_state=SEED, verbosity=-1)),
        ("XGBoost", xgb.XGBClassifier(n_estimators=100, max_depth=6, tree_method="hist",
                                    n_jobs=threads, random_state=SEED)),
    ]
    results = {}
    for name, model in models:
        print(f"Training {name} on {len(y_train):,} packets", flush=True)
        start = time.perf_counter()
        model.fit(x_train, y_train, sample_weight=weights)
        seconds = time.perf_counter() - start
        prediction = model.predict(x_test)
        if name == "LightGBM":
            path = model_dir / "lightgbm.txt"
            model.booster_.save_model(str(path))
            restored = lgb.Booster(model_file=str(path)).predict(x_test.iloc[:128]).argmax(axis=1)
        else:
            path = model_dir / "xgboost.ubj"
            model.save_model(path)
            reloaded = xgb.XGBClassifier(n_jobs=threads)
            reloaded.load_model(path)
            restored = reloaded.predict(x_test.iloc[:128])
        if not np.array_equal(restored, prediction[:128]):
            raise RuntimeError(f"{name} predictions changed after reloading the model")
        result = {
            "fit_seconds": seconds,
            "accuracy": accuracy_score(y_test, prediction),
            "balanced_accuracy": balanced_accuracy_score(y_test, prediction),
            "macro_f1": f1_score(y_test, prediction, average="macro"),
            "weighted_f1": f1_score(y_test, prediction, average="weighted"),
            "classification_report": classification_report(
                y_test, prediction, labels=labels, target_names=class_names, output_dict=True, zero_division=0,
            ),
            "confusion_matrix": confusion_matrix(y_test, prediction, labels=labels).tolist(),
        }
        results[name] = result
        print(f"{name}: accuracy={result['accuracy']:.4f} macro-F1={result['macro_f1']:.4f}", flush=True)
    return results, categories, y_train, y_test


def main():
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, default=root / "data/lsnm2024_v2/dataset.zip")
    parser.add_argument("--audit", type=Path, help="Use counts from an existing archive audit")
    parser.add_argument("--cap-per-class", type=int, default=15000)
    parser.add_argument("--threads", type=int, default=2)
    args = parser.parse_args()
    if args.cap_per_class < 100 or args.threads < 1:
        parser.error("use at least 100 packets per class and at least one training thread")

    with args.archive.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != ARCHIVE_SHA256:
            raise ValueError("The archive does not match the official LSNM2024 v2 file")
    with ZipFile(args.archive) as archive:
        captures = json.loads(args.audit.read_text(encoding="utf-8"))["captures"] if args.audit else audit_captures(archive)
        counts = Counter()
        for capture in captures:
            folder = capture["folder"]
            if capture.get("width_mismatches"):
                raise ValueError(f"Malformed rows in {capture['file']}")
            if capture["labels"] and set(label.casefold() for label in capture["labels"]) != {ROW_LABELS.get(folder)}:
                raise ValueError(f"Unexpected row labels in {capture['file']}")
            counts[folder] += capture["rows"]
        if set(counts) != set(CLASS_NAMES):
            raise ValueError(f"Unexpected capture classes: {sorted(counts)}")
        class_index = {folder: i for i, folder in enumerate(CLASS_NAMES)}
        train, test, splits = load_sample(archive, captures, class_index, args.cap_per_class, np.random.default_rng(SEED))

    model_dir = root / "models/lsnm2024_v2"
    output_dir = root / "outputs/lsnm2024_v2"
    model_dir.mkdir(parents=True, exist_ok=True)
    output_dir.mkdir(parents=True, exist_ok=True)
    class_names = list(CLASS_NAMES.values())
    results, categories, y_train, y_test = benchmark(train, test, model_dir, class_names, args.threads)
    metadata = {
        "dataset": "LSNM2024 v2",
        "source": "https://doi.org/10.17632/7pzyfvv9jn.2",
        "archive_sha256": ARCHIVE_SHA256,
        "sample_cap_per_class": args.cap_per_class,
        "random_seed": SEED,
        "features": list(FEATURES),
        "category_encodings": categories,
        "classes": class_names,
        "published_csv_counts": {CLASS_NAMES[folder]: count for folder, count in counts.items()},
        "train_counts": dict(zip(class_names, np.bincount(y_train).tolist())),
        "test_counts": dict(zip(class_names, np.bincount(y_test).tolist())),
        "capture_splits": splits,
        "models": results,
    }
    (output_dir / "metrics.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    print(f"Saved metrics to {output_dir / 'metrics.json'}", flush=True)


if __name__ == "__main__":
    main()
