"""Compare packet-only and causal traffic-context models on LSNM2024 v2."""

import argparse
import csv
import hashlib
import io
import json
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from zipfile import ZipFile

import lightgbm as lgb
import numpy as np
import xgboost as xgb
from sklearn.metrics import accuracy_score, balanced_accuracy_score, classification_report, confusion_matrix, f1_score
from sklearn.utils.class_weight import compute_sample_weight

from train_lsnm2024 import ARCHIVE_SHA256, CATEGORIES, CLASS_NAMES, FEATURES, NUMERIC, SEED, number


ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data/lsnm2024_v2"
CONTEXT = (
    "flow_packets", "flow_bytes", "flow_elapsed", "flow_gap",
    "flow_mean_length", "flow_reverse_packets", "flow_reverse_bytes",
    "flow_syn", "flow_ack", "flow_reset", "flow_fin",
    "source_packets", "source_bytes", "source_distinct_peers", "source_distinct_ports",
    "target_packets", "target_bytes", "target_distinct_peers", "target_distinct_ports",
    "window_packets", "window_bytes", "service_port",
)
WINDOW_SECONDS = 5
PACKET_FIELDS = (
    "Frame Time (Epoch)", "IP Source", "IP Destination", "Source", "Destination",
    "IP Protocol", "Protocol", "TCP Source Port", "TCP Destination Port",
    "UDP Source Port", "UDP Destination Port", "Length", "TCP Flags",
)
PACKET_DTYPE = np.dtype([
    ("time", "f8"), ("src", "i4"), ("dst", "i4"), ("protocol", "i2"),
    ("sport", "u2"), ("dport", "u2"), ("length", "f4"), ("flags", "u2"),
])


@dataclass(slots=True)
class Flow:
    first_time: float
    last_time: float
    first_source: tuple
    packets: int = 0
    bytes: float = 0
    reverse_packets: int = 0
    reverse_bytes: float = 0
    syn: int = 0
    ack: int = 0
    reset: int = 0
    fin: int = 0

    def observe(self, stamp, source, length, flags):
        gap = stamp - self.last_time
        self.last_time = stamp
        self.packets += 1
        self.bytes += length
        if source != self.first_source:
            self.reverse_packets += 1
            self.reverse_bytes += length
        self.syn += bool(flags & 2)
        self.ack += bool(flags & 16)
        self.reset += bool(flags & 4)
        self.fin += bool(flags & 1)
        return gap


@dataclass(slots=True)
class Endpoint:
    packets: int = 0
    bytes: float = 0
    peers: set = field(default_factory=set)
    ports: set = field(default_factory=set)

    def observe(self, peer, port, length):
        self.packets += 1
        self.bytes += length
        self.peers.add(peer)
        if port:
            self.ports.add(port)


def unsigned(value):
    result = number(value)
    return int(result) if 0 <= result <= 65535 else 0


def most_recent_context(packets, order, selected_rows, split):
    """Use only packets at or before each observation inside its split and window."""
    features = np.empty((len(selected_rows), len(CONTEXT)), dtype=np.float32)
    selected = {int(index): row for row, index in enumerate(selected_rows)}
    previous_window = None
    for index in order:
        stamp, src, dst, protocol, sport, dport, length, flags = packets[index]
        window = (split[index], int(stamp // WINDOW_SECONDS))
        if window != previous_window:
            flows, sources, targets = {}, {}, {}
            window_packets, window_bytes = 0, 0
            previous_window = window
        source, target = (src, sport), (dst, dport)
        key = (protocol, source, target) if source <= target else (protocol, target, source)
        flow = flows.get(key)
        if flow is None:
            flow = flows[key] = Flow(stamp, stamp, source)
        gap = flow.observe(stamp, source, length, flags)
        source_stats = sources.get(src)
        if source_stats is None:
            source_stats = sources[src] = Endpoint()
        target_stats = targets.get(dst)
        if target_stats is None:
            target_stats = targets[dst] = Endpoint()
        source_stats.observe(dst, dport, length)
        target_stats.observe(src, dport, length)
        window_packets += 1
        window_bytes += length
        row = selected.get(int(index))
        if row is None:
            continue
        port = min(sport, dport) if sport and dport else max(sport, dport)
        features[row] = (
            flow.packets, flow.bytes, stamp - flow.first_time, gap,
            flow.bytes / flow.packets, flow.reverse_packets, flow.reverse_bytes,
            flow.syn, flow.ack, flow.reset, flow.fin,
            source_stats.packets, source_stats.bytes, len(source_stats.peers), len(source_stats.ports),
            target_stats.packets, target_stats.bytes, len(target_stats.peers), len(target_stats.ports),
            window_packets, window_bytes, port if 0 < port < 1024 else np.nan,
        )
    return features


def original_partitions(stamps, chosen):
    selected_times = stamps[chosen]
    selected_order = np.argsort(selected_times, kind="stable")
    times = selected_times[selected_order]
    cutoff = int(0.8 * len(chosen))
    training_end = cutoff - max(1, len(chosen) // 100)
    while training_end > 0 and times[training_end - 1] >= times[cutoff]:
        training_end -= 1
    validation_start = int(training_end * 0.8)
    validation_time = times[validation_start]
    fit_end = min(validation_start, int(np.searchsorted(times, validation_time, side="left")))
    packet_split = np.searchsorted([validation_time, times[cutoff]], stamps, side="right")
    observation_split = np.full(len(chosen), 3, dtype=np.uint8)
    observation_split[selected_order[:fit_end]] = 0
    observation_split[selected_order[validation_start:training_end]] = 1
    observation_split[selected_order[cutoff:]] = 2
    return packet_split, observation_split


def extract_capture(archive, capture, chosen, vocab, whole_capture_split=None, original=False, feature_builder=None):
    count = capture["rows"]
    packets = np.empty(count, dtype=PACKET_DTYPE)
    base = np.empty((len(chosen), len(FEATURES)), dtype=np.float32)
    hosts, protocols, traffic_types = {}, {}, Counter()
    pointer, read = 0, 0
    with archive.open(capture["file"]) as stream:
        reader = csv.reader(io.TextIOWrapper(stream, encoding="utf-8-sig", newline=""))
        header = next(reader)
        if feature_builder:
            feature_builder.set_header(header)
        fields = [header.index(name) for name in PACKET_FIELDS]
        nums = [header.index(name) for name in NUMERIC]
        cats = [header.index(name) for name in CATEGORIES]
        label_column = header.index("label") if "label" in header else None
        labels = Counter()
        for row in reader:
            if not row:
                continue
            stamp, ip_src, ip_dst, src, dst, ip_proto, proto, ts, td, us, ud, length, flags = (
                row[index].split(",", 1)[0].strip() for index in fields
            )
            traffic_types[proto or ip_proto or "unknown"] += 1
            ip_proto = ip_proto or proto
            src = hosts.setdefault(ip_src or src, len(hosts))
            dst = hosts.setdefault(ip_dst or dst, len(hosts))
            protocol = protocols.setdefault(ip_proto, len(protocols))
            packets[read] = (float(stamp), src, dst, protocol, unsigned(ts or us), unsigned(td or ud),
                             unsigned(length), unsigned(flags))
            if label_column is not None:
                labels[row[label_column].strip().casefold()] += 1
            if pointer < len(chosen) and read == chosen[pointer]:
                numeric = [number(row[index]) for index in nums]
                categorical = []
                for column, index in enumerate(cats):
                    value = row[index].split(",", 1)[0].strip()
                    mapping = vocab[column]
                    categorical.append(mapping.setdefault(value, len(mapping)) if value else np.nan)
                base[pointer] = numeric + categorical
                pointer += 1
            if feature_builder:
                feature_builder.observe(row, read)
            read += 1
    expected_labels = {key.casefold(): value for key, value in capture["labels"].items()}
    if read != count or dict(labels) != expected_labels or pointer != len(chosen):
        raise ValueError(f"CSV audit mismatch in {capture['file']}")
    if not np.isfinite(packets["time"]).all():
        raise ValueError(f"Invalid timestamp in {capture['file']}")

    order = np.argsort(packets["time"], kind="stable")
    stamps = packets["time"][order]
    if original:
        split, observations = original_partitions(packets["time"], chosen)
    elif whole_capture_split is None:
        thresholds = stamps[[int(count * 0.6), int(count * 0.8)]]
        split = np.searchsorted(thresholds, packets["time"], side="right").astype(np.uint8)
        observations = split[chosen]
    else:
        split = np.full(count, whole_capture_split, dtype=np.uint8)
        observations = split[chosen]
    extra = most_recent_context(packets, order, chosen, split)
    keep = observations < 3
    if feature_builder:
        extra = np.column_stack((extra, feature_builder.aggregate(packets, order, chosen, split)))
    return base[keep], extra[keep], observations[keep], traffic_types.most_common(5)


def prepare(archive_path, audit, max_rows, original=False):
    with archive_path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != ARCHIVE_SHA256:
            raise ValueError("The archive does not match the official LSNM2024 v2 file")
    captures = json.loads(audit.read_text(encoding="utf-8"))["captures"]
    ids = {name: index for index, name in enumerate(CLASS_NAMES)}
    vocab = [{} for _ in CATEGORIES]
    rng = np.random.default_rng(SEED)
    base, context, split, labels, details = [], [], [], [], []
    if original:
        # Reproduce the first benchmark's class-level random sample and capture order.
        counts = json.loads((ROOT / "outputs/lsnm2024_v2/metrics.json").read_text(encoding="utf-8"))
        max_rows = counts["sample_cap_per_class"]
        selected = {}
        for folder in CLASS_NAMES:
            files = [capture for capture in captures if capture["folder"] == folder]
            size = sum(capture["rows"] for capture in files)
            positions = np.sort(rng.choice(size, min(size, max_rows), replace=False))
            offset = 0
            for capture in files:
                end = offset + capture["rows"]
                start_index, end_index = positions.searchsorted([offset, end])
                selected[capture["file"]] = positions[start_index:end_index] - offset
                offset = end
    with ZipFile(archive_path) as archive:
        for capture in captures:
            folder = capture["folder"]
            members = sorted((c for c in captures if c["folder"] == folder), key=lambda c: c["rows"])
            # Reserve the second-largest CSV for test if it offers meaningful support.
            held_out = not original and len(members) > 1 and members[-2]["rows"] >= 2000
            fixed = 2 if held_out and capture is members[-2] else None
            # A held-out class uses the other CSVs only for training and validation.
            chosen = selected[capture["file"]] if original else np.sort(
                rng.choice(capture["rows"], min(max_rows, capture["rows"]), replace=False)
            )
            if not len(chosen):
                continue
            features, extra, partition, protocols = extract_capture(archive, capture, chosen, vocab, fixed, original)
            if held_out and fixed is None:
                keep = partition != 2
                features, extra, partition = features[keep], extra[keep], partition[keep]
            base.append(features)
            context.append(extra)
            split.append(partition)
            labels.append(np.full(len(partition), ids[folder], dtype=np.uint8))
            details.append({
                "file": capture["file"], "class": CLASS_NAMES[folder], "csv_rows": capture["rows"],
                "explicit_row_label": bool(capture["labels"]), "top_packet_protocols": protocols,
                "whole_csv_test": fixed == 2,
                "samples_by_split": np.bincount(partition, minlength=3).tolist(),
            })
            print(f"Extracted {PurePosixPath(capture['file']).name}: {details[-1]['samples_by_split']}", flush=True)
    return np.concatenate(base), np.concatenate(context), np.concatenate(split), np.concatenate(labels), vocab, details


def evaluate(y, probabilities, names):
    prediction = probabilities.argmax(axis=1)
    labels = np.arange(len(names))
    matrix = confusion_matrix(y, prediction, labels=labels)
    benign = names.index("Benign")
    return {
        "accuracy": accuracy_score(y, prediction),
        "balanced_accuracy": balanced_accuracy_score(y, prediction),
        "macro_f1": f1_score(y, prediction, labels=labels, average="macro", zero_division=0),
        "benign_false_positive_rate": float(1 - matrix[benign, benign] / matrix[benign].sum()),
        "confusion_matrix": matrix.tolist(),
        "per_class": classification_report(y, prediction, labels=labels, target_names=names,
                                          output_dict=True, zero_division=0),
    }


def verify_original_baseline(base, y, vocab, names, threads):
    previous = json.loads((ROOT / "outputs/lsnm2024_v2/metrics.json").read_text(encoding="utf-8"))
    if list(np.bincount(y)) != list(previous["test_counts"].values()) or names != previous["classes"]:
        raise ValueError("The reconstructed test set does not match the first benchmark")
    encoded = base.copy()
    for index, (name, mapping) in enumerate(zip(CATEGORIES, vocab), start=len(NUMERIC)):
        original = {value: code for code, value in enumerate(previous["category_encodings"][name])}
        transform = np.array([original.get(value, np.nan) for value in mapping], dtype=np.float32)
        present = np.isfinite(base[:, index])
        encoded[present, index] = transform[base[present, index].astype(int)]
    directory = ROOT / "models/lsnm2024_v2"
    originals = {
        "LightGBM": lgb.Booster(model_file=str(directory / "lightgbm.txt")).predict(encoded, num_threads=threads),
        "XGBoost": xgb.Booster(model_file=directory / "xgboost.ubj").predict(
            xgb.DMatrix(encoded, feature_names=list(FEATURES), nthread=threads)),
    }
    results = {}
    for name, predictions in originals.items():
        result = evaluate(y, predictions, names)
        if result["confusion_matrix"] != previous["models"][name]["confusion_matrix"]:
            raise ValueError(f"The reconstructed test set did not reproduce the original {name} confusion matrix")
        results[name] = result
    print(f"Both original confusion matrices reproduced across {len(y):,} test packets", flush=True)
    return results


def compare(base, context, split, y, rounds, threads, output, model_dir, vocab, details, original=False,
            lightgbm_only=False):
    names = list(CLASS_NAMES.values())
    train, validation, test = (split == index for index in range(3))
    for mask in (train, validation, test):
        if len(np.unique(y[mask])) != len(names):
            raise ValueError("Each partition must contain all classes")
    weights = compute_sample_weight("balanced", y[train])
    benign_multiplier = 1.0 if original else 2.0
    weights[y[train] == names.index("Benign")] *= benign_multiplier
    choices = sorted(set((rounds // 2, rounds * 3 // 4, rounds)))
    variants = [("context", np.column_stack((base, context)), FEATURES + CONTEXT)]
    if lightgbm_only:
        results = {}
    elif original:
        results = {"packet": verify_original_baseline(base[test], y[test], vocab, names, threads)}
    else:
        variants.insert(0, ("packet", base, FEATURES))
        results = {}
    for variant, matrix, columns in variants:
        # Derive the usable categorical codes from training rows only.
        matrix = matrix.copy()
        for index in range(len(NUMERIC), len(FEATURES)):
            known = np.unique(matrix[train, index])
            matrix[~np.isin(matrix[:, index], known), index] = np.nan
        results[variant] = {}
        x_train = matrix[train]
        x_val = matrix[validation]
        x_test = matrix[test]
        for kind in (("LightGBM",) if lightgbm_only else ("LightGBM", "XGBoost")):
            print(f"Training {kind} with {variant} features on {len(x_train):,} observations", flush=True)
            started = time.perf_counter()
            if kind == "LightGBM":
                model = lgb.train(
                    {"objective": "multiclass", "num_class": len(names), "num_leaves": 63,
                     "max_depth": 8, "learning_rate": 0.12, "num_threads": threads,
                     "verbosity": -1, "seed": SEED},
                    lgb.Dataset(x_train, label=y[train], weight=weights, feature_name=[c.replace(" ", "_") for c in columns]),
                    num_boost_round=rounds,
                )
            else:
                model = xgb.train(
                    {"objective": "multi:softprob", "num_class": len(names), "max_depth": 7,
                     "learning_rate": 0.12, "tree_method": "hist", "nthread": threads, "seed": SEED},
                    xgb.DMatrix(x_train, label=y[train], weight=weights, nthread=threads),
                    num_boost_round=rounds,
                )
                x_val = xgb.DMatrix(matrix[validation], nthread=threads)
                x_test = xgb.DMatrix(matrix[test], nthread=threads)
            fit_seconds = time.perf_counter() - started

            def predict(data, limit):
                if kind == "LightGBM":
                    return model.predict(data, num_iteration=limit, num_threads=threads)
                return model.predict(data, iteration_range=(0, limit))

            scores = [f1_score(y[validation], predict(x_val, n).argmax(axis=1), average="macro")
                      for n in choices]
            best = choices[int(np.argmax(scores))]
            probabilities = predict(x_test, best)
            if variant == "context":
                if kind == "LightGBM":
                    artifact = model_dir / "lightgbm.txt"
                    model.save_model(str(artifact), num_iteration=best)
                    restored = lgb.Booster(model_file=str(artifact)).predict(x_test, num_threads=threads)
                else:
                    artifact = model_dir / "xgboost.ubj"
                    model[:best].save_model(artifact)
                    reloaded = xgb.Booster(model_file=artifact)
                    restored = reloaded.predict(x_test)
                if not np.array_equal(probabilities.argmax(axis=1), restored.argmax(axis=1)):
                    raise RuntimeError(f"Saved {kind} model changed predictions")
            metrics = evaluate(y[test], probabilities, names)
            metrics.update({"fit_seconds": fit_seconds, "rounds": best, "validation_macro_f1": max(scores)})
            results[variant][kind] = metrics
            print(f"{kind} {variant}: accuracy={metrics['accuracy']:.4f}, macro-F1={metrics['macro_f1']:.4f}",
                  flush=True)
            del model, probabilities
    report = {
        "dataset": "LSNM2024 v2", "classes": names, "seed": SEED,
        "packet_features": FEATURES, "additional_context_features": CONTEXT,
        "window_seconds": WINDOW_SECONDS, "benign_training_weight_multiplier": benign_multiplier,
        "benchmark": "original test reconstruction" if original else "mixed CSV and time holdout",
        "category_codes": {
            name: {value: code for value, code in mapping.items()
                   if np.any(base[train, len(NUMERIC) + index] == code)}
            for index, (name, mapping) in enumerate(zip(CATEGORIES, vocab))
        },
        "counts": {name: np.bincount(y[mask], minlength=len(names)).tolist()
                   for name, mask in zip(("train", "validation", "test"), (train, validation, test))},
        "captures": details, "models": results,
    }
    output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Saved {output}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, default=DATA / "dataset.zip")
    parser.add_argument("--audit", type=Path, default=DATA / "audit.json")
    parser.add_argument("--max-per-csv", type=int, default=18000)
    parser.add_argument("--rounds", type=int, default=100)
    parser.add_argument("--threads", type=int, default=2)
    parser.add_argument("--cache", type=Path, help="Save or reuse the extracted feature sample")
    parser.add_argument("--original-test", action="store_true",
                        help="Reproduce the original packet test set and use an earlier validation split")
    parser.add_argument("--finalize-lightgbm", action="store_true",
                        help="Train one dashboard LightGBM in a separate model directory")
    args = parser.parse_args()
    if args.max_per_csv < 100 or args.rounds < 4 or args.threads < 1:
        parser.error("need at least 100 samples per CSV, 4 rounds, and 1 thread")
    if args.finalize_lightgbm and not args.original_test:
        parser.error("--finalize-lightgbm requires --original-test for dashboard sample compatibility")
    if args.finalize_lightgbm:
        run_name = "lsnm2024_final"
    else:
        run_name = "lsnm2024_original_test" if args.original_test else "lsnm2024_context"
    output_dir = ROOT / "outputs" / run_name
    model_dir = ROOT / "models" / run_name
    output_dir.mkdir(parents=True, exist_ok=True)
    model_dir.mkdir(parents=True, exist_ok=True)
    output = output_dir / "metrics.json"
    if args.cache and args.cache.exists():
        with np.load(args.cache, allow_pickle=False) as saved:
            meta = json.loads(str(saved["metadata"]))
            if (meta["sample_cap"] != args.max_per_csv or meta["archive_sha256"] != ARCHIVE_SHA256
                    or meta.get("original_test", False) != args.original_test):
                raise ValueError("Feature cache does not match this experiment")
            base, context, split, y = (saved[key] for key in ("base", "context", "split", "labels"))
            vocab, details = meta["vocab"], meta["captures"]
    else:
        base, context, split, y, vocab, details = prepare(args.archive, args.audit, args.max_per_csv, args.original_test)
        if args.cache:
            metadata = json.dumps({"sample_cap": args.max_per_csv, "archive_sha256": ARCHIVE_SHA256,
                                   "original_test": args.original_test,
                                   "vocab": vocab, "captures": details})
            with args.cache.open("xb") as stream:
                np.savez_compressed(stream, base=base, context=context, split=split, labels=y, metadata=metadata)
    compare(base, context, split, y, args.rounds, args.threads, output, model_dir, vocab, details, args.original_test,
            args.finalize_lightgbm)


if __name__ == "__main__":
    main()
