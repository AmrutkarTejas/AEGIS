"""Train LightGBM against the frozen LSNM2024 mixed CSV and time holdout."""

import argparse
from concurrent.futures import ProcessPoolExecutor
import hashlib
import json
from pathlib import Path
from zipfile import ZipFile

import lightgbm as lgb
import numpy as np
from sklearn.metrics import balanced_accuracy_score
from sklearn.utils.class_weight import compute_sample_weight

from train_lsnm2024_context import (
    ARCHIVE_SHA256, CATEGORIES, CLASS_NAMES, CONTEXT, DATA, FEATURES, NUMERIC, ROOT, SEED,
    evaluate, extract_capture,
)


FIELDS = ("Protocol", "TCP Length", "HTTP Request URI", "HTTP Response Code", "HTTP Content Type", "Info")
APPLICATION = (
    "dissected_http", "dissected_ftp", "dissected_tls", "dissected_dns",
    "tcp_payload_length", "http_uri_length", "http_parameter_count",
    "http_encoded_character_count", "http_punctuation_count", "http_status_family",
    "http_has_content_type", "ftp_status_family",
)
HISTORY = (
    "history_packets", "history_reverse_fraction", "history_payload_fraction",
    "history_payload_mean", "history_syn_fraction", "history_reset_fraction",
    "history_http_fraction", "history_ftp_fraction", "history_ftp_error_fraction",
    "history_http_requests", "history_uri_length_mean", "history_http_encoded_mean",
    "history_http_punctuation_mean", "history_elapsed",
    "source_packet_fraction", "target_packet_fraction", "flow_reverse_fraction",
    "source_bytes_per_packet", "target_bytes_per_packet",
)
HISTORY_SECONDS = 30


class ApplicationFeatures:
    def __init__(self, size):
        self.packet = np.zeros((size, len(APPLICATION)), dtype=np.float32)

    def set_header(self, header):
        self.fields = [header.index(name) for name in FIELDS]

    def observe(self, row, index):
        protocol, payload, uri, status, content_type, info = (row[i] for i in self.fields)
        http = protocol.startswith("HTTP")
        ftp = protocol in ("FTP", "FTP-DATA")
        status = status.split(",", 1)[0].strip()
        # Only store structural counts and broad response categories from the packet summaries.
        ftp_reply = info.partition("Response: ")[2][:3] if ftp else ""
        self.packet[index] = (
            http, ftp, protocol.startswith("TLS"), protocol in ("DNS", "MDNS", "LLMNR"),
            int(payload) if payload.isdecimal() else 0, len(uri), int("?" in uri) + uri.count("&"),
            uri.count("%"), sum(uri.count(character) for character in "<>'\"()"),
            int(status[0]) if status.isdecimal() else 0, bool(content_type),
            int(ftp_reply[0]) if len(ftp_reply) == 3 and ftp_reply.isdecimal() else 0,
        )

    def aggregate(self, packets, order, chosen, partition):
        history = np.zeros((len(chosen), len(HISTORY) - 5), dtype=np.float32)
        selected = {int(position): index for index, position in enumerate(chosen)}
        previous_window = None
        for position in order:
            timestamp, source, target, protocol, sport, dport, _, flags = packets[position]
            window = int(partition[position]), int(timestamp // HISTORY_SECONDS)
            if window != previous_window:
                flows = {}
                previous_window = window
            sender, receiver = (source, sport), (target, dport)
            key = (protocol, *sorted((sender, receiver)))
            state = flows.get(key)
            if state is None:
                state = flows[key] = [timestamp, sender] + [0] * 13
            http, ftp, _, _, payload, uri, _, encoded, punctuation, _, _, reply = self.packet[position]
            state[2] += 1
            state[3] += sender != state[1]
            state[4] += payload > 0
            state[5] += payload
            state[6] += bool(flags & 2)
            state[7] += bool(flags & 4)
            state[8] += http
            state[9] += ftp
            state[10] += reply >= 4
            state[11] += uri > 0
            state[12] += uri
            state[13] += encoded
            state[14] += punctuation
            sample = selected.get(int(position))
            if sample is None:
                continue
            count = state[2]
            requests = max(1, state[11])
            history[sample] = (count, *(value / count for value in state[3:11]),
                               state[11], *(value / requests for value in state[12:15]), timestamp - state[0])
        return np.column_stack((self.packet[chosen], history))


def extract(args):
    archive_path, capture, record, chosen, vocab = args
    if capture["file"] != record["file"]:
        raise ValueError("Capture order differs from the frozen benchmark")
    with ZipFile(archive_path) as archive:
        _, context, split, _ = extract_capture(
            archive, capture, chosen, [mapping.copy() for mapping in vocab],
            whole_capture_split=2 if record["whole_csv_test"] else None,
            feature_builder=ApplicationFeatures(capture["rows"]),
        )
    keep = split != 2 if not record["whole_csv_test"] and record["samples_by_split"][2] == 0 else slice(None)
    return split[keep], context[keep, len(CONTEXT):]


def extract_frozen(archive, frozen, metadata, workers):
    with archive.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != ARCHIVE_SHA256:
            raise ValueError("The input must be the original LSNM2024 v2 archive")
    captures = json.loads((DATA / "audit.json").read_text(encoding="utf-8"))["captures"]
    rng = np.random.default_rng(SEED)
    tasks = []
    for capture, record in zip(captures, metadata["captures"], strict=True):
        chosen = np.sort(rng.choice(capture["rows"], min(metadata["sample_cap"], capture["rows"]), replace=False))
        tasks.append((archive, capture, record, chosen, metadata["vocab"]))
    partitions, features = [], []
    with ProcessPoolExecutor(max_workers=workers) as pool:
        for (_, _, record, _, _), (partition, extra) in zip(tasks, pool.map(extract, tasks), strict=True):
            if list(np.bincount(partition, minlength=3)) != record["samples_by_split"]:
                raise ValueError(f"Split reconstruction failed for {record['file']}")
            print(f"Prepared {record['class']}: {record['samples_by_split']}", flush=True)
            partitions.append(partition)
            features.append(extra)
    if not np.array_equal(np.concatenate(partitions), frozen["split"]):
        raise ValueError("Sample order no longer matches the frozen split")
    return np.concatenate(features)


def train(frozen, extra, threads, rounds, output):
    base, context, labels, split = (frozen[key] for key in ("base", "context", "labels", "split"))
    train, validation, test = (split == n for n in range(3))
    flow, _, _, _, _, reverse, _, _, _, _, _, src, src_bytes, _, _, dst, dst_bytes, _, _, total, _, _ = context.T
    ratios = np.column_stack((src / total, dst / total, reverse / flow, src_bytes / src, dst_bytes / dst))
    full_names = tuple(name.replace(" ", "_") for name in FEATURES + CONTEXT + APPLICATION + HISTORY)
    features = np.column_stack((base, context, extra, ratios))
    categories = list(range(len(NUMERIC), len(FEATURES)))
    for column in categories:
        known = np.unique(features[train, column])
        features[~np.isin(features[:, column], known), column] = np.nan

    names = list(CLASS_NAMES.values())
    weights = compute_sample_weight("balanced", labels[train])
    # Exclude exact site characteristics in one candidate and let validation choose.
    fragile = {"IP_TTL", "TCP_Window_Size", "service_port", "window_bytes", "window_packets"}
    all_columns = np.arange(len(full_names))
    robust_columns = np.array([i for i, name in enumerate(full_names) if name not in fragile])
    val_labels = labels[validation]
    held_capture_labels = np.array([names.index(name) for name in ("FTP Exploitation", "SQL Injection", "XSS")])
    focus = np.isin(val_labels, held_capture_labels)
    best = None
    trials = []
    candidates = (("full", all_columns, 63), ("robust", robust_columns, 31), ("robust_wide", robust_columns, 63))
    for variant, cols, leaves in candidates:
        columns = [full_names[i] for i in cols]
        train_set = lgb.Dataset(features[train][:, cols], label=labels[train], weight=weights,
                                feature_name=columns, categorical_feature=[full_names[i] for i in categories])
        val_set = lgb.Dataset(features[validation][:, cols], label=val_labels, reference=train_set)
        started = lgb.train(
            {"objective": "multiclass", "num_class": len(names), "num_leaves": leaves, "min_data_in_leaf": 36,
             "learning_rate": 0.12, "feature_fraction": 0.9, "bagging_fraction": 0.9, "bagging_freq": 1,
             "num_threads": threads, "verbosity": -1, "seed": SEED, "metric": "multi_logloss"},
            train_set, num_boost_round=rounds, valid_sets=[val_set],
            callbacks=[lgb.early_stopping(15, verbose=False), lgb.log_evaluation(25)],
        )
        prediction = started.predict(features[validation][:, cols], num_threads=threads).argmax(axis=1)
        balanced = balanced_accuracy_score(val_labels, prediction)
        focused = float(np.mean([(prediction[focus][val_labels[focus] == label] == label).mean()
                                 for label in held_capture_labels]))
        row = {"variant": variant, "rounds": started.best_iteration, "balanced_accuracy": balanced,
               "held_capture_class_recall": focused, "selection_score": (balanced + focused) / 2}
        trials.append(row)
        print(json.dumps(row), flush=True)
        if best is None or row["selection_score"] > best[0]["selection_score"]:
            best = row, started, cols

    selection, model, cols = best
    output.mkdir(parents=True, exist_ok=True)
    model_path = output / "lightgbm.txt"
    model.save_model(str(model_path))
    print(f"Selected {selection['variant']} on validation; opening the fixed test split.", flush=True)
    # Score only the serialized winner and never use test metrics for model selection.
    probabilities = lgb.Booster(model_file=str(model_path)).predict(features[test][:, cols], num_threads=threads)
    result = evaluate(labels[test], probabilities, names)
    metadata = json.loads(str(frozen["metadata"]))
    whole = np.concatenate([np.full(record["samples_by_split"][2], record["whole_csv_test"], dtype=bool)
                            for record in metadata["captures"]])
    result["unseen_csv_accuracy"] = float((probabilities.argmax(axis=1)[whole] == labels[test][whole]).mean())
    result["unseen_csv_test_count"] = int(whole.sum())
    report = {
        "benchmark": "mixed CSV and time holdout, original frozen sample",
        "model": "LightGBM", "classes": names, "features": [full_names[i] for i in cols],
        "counts": {name: np.bincount(labels[mask], minlength=len(names)).tolist()
                   for name, mask in zip(("train", "validation", "test"), (train, validation, test))},
        "capture_partitions": metadata["captures"], "selection": selection, "validation_trials": trials,
        "test": result,
    }
    (output / "metrics.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Test accuracy {result['accuracy']:.2%}; unseen CSV accuracy {result['unseen_csv_accuracy']:.2%}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, default=DATA / "dataset.zip")
    parser.add_argument("--frozen", type=Path, default=DATA / "context_sample.npz")
    parser.add_argument("--cache", type=Path, default=ROOT / ".aegis-local/holdout-features.npz")
    parser.add_argument("--output", type=Path, default=ROOT / "outputs/lsnm2024_holdout_lightgbm")
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--rounds", type=int, default=100)
    args = parser.parse_args()
    with args.frozen.open("rb") as stream:
        fingerprint = hashlib.file_digest(stream, "sha256").hexdigest()
    with np.load(args.frozen, allow_pickle=False) as frozen:
        metadata = json.loads(str(frozen["metadata"]))
        if metadata["archive_sha256"] != ARCHIVE_SHA256 or metadata.get("original_test"):
            raise ValueError("Expected the frozen mixed holdout cache")
        if args.cache.exists():
            with np.load(args.cache, allow_pickle=False) as cache:
                if str(cache["frozen_sha256"]) != fingerprint:
                    raise ValueError("The extra features belong to a different frozen benchmark")
                extra = cache["extra"]
        else:
            extra = extract_frozen(args.archive, frozen, metadata, args.threads)
            args.cache.parent.mkdir(parents=True, exist_ok=True)
            np.savez_compressed(args.cache, extra=extra, frozen_sha256=fingerprint)
        train(frozen, extra, args.threads, args.rounds, args.output)


if __name__ == "__main__":
    main()
