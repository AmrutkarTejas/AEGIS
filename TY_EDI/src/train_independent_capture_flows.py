"""Train a four-class LightGBM benchmark with independent recording groups."""

import argparse
from collections import Counter, defaultdict
import csv
from datetime import datetime, timezone
import gzip
import hashlib
import json
from pathlib import Path
import re
import subprocess

import lightgbm as lgb
import numpy as np
from sklearn.metrics import accuracy_score, balanced_accuracy_score, classification_report, confusion_matrix, f1_score
from sklearn.utils.class_weight import compute_sample_weight


ROOT = Path(__file__).resolve().parents[1]
CLASSES = ("Benign", "FTP Exploitation", "SQL Injection", "XSS")
WEB_PORTS = {80, 443, 8000, 8080, 8443}
FTP_PORTS = {20, 21, 2100}
FEATURES = ("duration_s", "forward_packets", "reverse_packets", "reverse_fraction",
            "packets_per_second", "ftp_service", "web_service")
SOURCES = {
    "train": ["UNSW-NB15 February recording"],
    "validation": ["DARPA IDEVAL 1998 week 3 Wednesday", "Berkat Enriched CICIDS2017 Web Attacks"],
    "test": ["UNSW-NB15 January recording"],
}


def port(value):
    value = value.strip()
    return int(value, 16 if value.lower().startswith("0x") else 10)


def route(source, target, sport, dport, protocol="tcp"):
    return protocol, tuple(sorted(((source, port(sport)), (target, port(dport)))))


def unsw_label(row):
    category = row["Attack category"].strip().lower()
    family = row["Attack subcategory"].strip().lower()
    name = row["Attack Name"].strip().lower()
    if (category, family) == ("exploits", "ftp"):
        return "FTP Exploitation"
    if re.search(r"\bsql injection\b|\bsqli\b", name):
        return "SQL Injection"
    if re.search(r"\bxss\b|cross[ -]site scripting", name):
        return "XSS"
    return None


def flow_features(duration, forward, reverse, ports):
    total = forward + reverse
    return (duration, forward, reverse, reverse / max(total, 1), total / max(duration, 0.001),
            bool(ports & FTP_PORTS), bool(ports & WEB_PORTS))


def load_unsw(folder, extra_features=None):
    identified = defaultdict(set)
    with (folder / "unsw-gt.csv").open(encoding="utf-8-sig", errors="replace", newline="") as source:
        for row in csv.DictReader(source):
            label = unsw_label(row)
            if label is None or row["Protocol"].strip().lower() != "tcp":
                continue
            try:
                key = route(row["Source IP"], row["Destination IP"], row["Source Port"], row["Destination Port"])
                identified[key].add((int(row["Start time"]), int(row["Last time"]), label))
            except (AttributeError, ValueError):
                continue

    captures = {1: {"attack": {}, "benign": {}}, 2: {"attack": {}, "benign": {}}}
    for index in range(1, 5):
        with (folder / f"UNSW-NB15_{index}.csv").open(encoding="utf-8-sig", newline="") as source:
            for row in csv.reader(source):
                if len(row) != 49 or row[4] != "tcp":
                    continue
                start, end = int(row[28]), int(row[29])
                run = datetime.fromtimestamp(start, timezone.utc).month
                if run not in captures:
                    raise ValueError("Unexpected UNSW recording date")
                try:
                    key = route(row[0], row[2], row[1], row[3])
                except ValueError:
                    continue
                ports = {endpoint[1] for endpoint in key[1]}
                exact = (key, start, end)
                value = flow_features(float(row[6]), int(row[16]), int(row[17]), ports)
                target = captures[run]
                if row[48] == "0" and ports & (WEB_PORTS | FTP_PORTS):
                    if extra_features is not None:
                        value += extra_features(row, value)
                    target["benign"][exact] = (value, "Benign")
                elif key in identified:
                    labels = {label for event_start, event_end, label in identified[key]
                              if start <= event_end and event_start <= end}
                    if len(labels) == 1:
                        if extra_features is not None:
                            value += extra_features(row, value)
                        target["attack"][exact] = (value, labels.pop())
    rng = np.random.default_rng(42)
    splits = {}
    for run, name in ((2, "train"), (1, "test")):
        attack = list(captures[run]["attack"].values())
        benign = list(captures[run]["benign"].values())
        # Sample controls from the same recording and the relevant services.
        ids = rng.choice(len(benign), min(len(benign), len(attack)), replace=False)
        splits[name] = attack + [benign[int(i)] for i in ids]
    return splits


def load_berkat(folder, extra_features=None):
    rng = np.random.default_rng(42)
    output = []
    for name, label in (("capture_sqli_cleaned.csv", "SQL Injection"), ("capture_xss_cleaned.csv", "XSS")):
        data = {"attack": [], "benign": []}
        with (folder / name).open(encoding="utf-8-sig", newline="") as source:
            for row in csv.DictReader(source):
                target = "benign" if row["Label"].strip().upper() == "BENIGN" else "attack"
                if target == "attack" and ("sql injection" if label == "SQL Injection" else "xss") not in row["Label"].lower():
                    raise ValueError(f"Unexpected label in {name}")
                sequence = flow_features(float(row["Flow Duration"]) / 1e6,
                                         int(row["Total Fwd Packets"]), int(row["Total Backward Packets"]),
                                         {int(row["Destination Port"])})
                if extra_features is not None:
                    sequence += extra_features(row, sequence)
                data[target].append((sequence, "Benign" if target == "benign" else label))
        output.extend(data["attack"])
        control = [item for item in data["benign"] if item[0][FEATURES.index("web_service")]]
        indices = rng.choice(len(control), min(len(control), len(data["attack"])), replace=False)
        output.extend(control[int(i)] for i in indices)
    return output


def load_darpa(folder, tshark, stem="darpa-w3wed"):
    keys = defaultdict(set)
    with gzip.open(folder / f"{stem}.list.gz", "rt", encoding="ascii", errors="replace") as source:
        for line in source:
            fields = line.split()
            if len(fields) < 11 or fields[4] not in ("ftp", "ftp-data"):
                continue
            _, _, _, _, _, sport, dport, src, dst, flag, name = fields[:11]
            if flag != "0" and name != "ftp-write":
                continue
            try:
                src = ".".join(str(int(octet)) for octet in src.split("."))
                dst = ".".join(str(int(octet)) for octet in dst.split("."))
                key = route(src, dst, sport, dport)
                keys[key].add("FTP Exploitation" if name == "ftp-write" else "Benign")
            except ValueError:
                continue
    fields = ("frame.time_epoch", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport", "tcp.stream")
    command = [str(tshark), "-n", "-r", str(folder / f"{stem}.pcap.gz"),
               "-Y", "tcp && (tcp.port == 21 || tcp.port == 20)", "-T", "fields"]
    for field in fields:
        command.extend(("-e", field))
    decoded = subprocess.run(command, capture_output=True, text=True, encoding="utf-8")
    truncated = decoded.returncode == 14 and "cut short in the middle of a packet" in decoded.stderr
    if truncated:
        # Ensure the published gzip stream itself is complete before accepting
        # the packet records that Wireshark decoded before the last partial packet.
        with gzip.open(folder / f"{stem}.pcap.gz", "rb") as source:
            while source.read(1024 * 1024):
                pass
        print("DARPA capture ends with a partial packet; using the complete records.", flush=True)
    else:
        decoded.check_returncode()
    flows = {}
    for line in decoded.stdout.splitlines():
        stamp, src, dst, sport, dport, stream = line.split("\t")
        key = route(src, dst, sport, dport)
        if len(keys.get(key, ())) != 1:
            continue
        state = flows.setdefault(stream, [float(stamp), float(stamp), (src, sport), 0, 0, key])
        state[1] = float(stamp)
        state[3 if state[2] == (src, sport) else 4] += 1
    streams_by_key = Counter(state[5] for state in flows.values())
    rows = [(flow_features(end - start, forward, reverse, {int(port) for _, port in endpoints}), next(iter(keys[key])))
            for start, end, _, forward, reverse, key in flows.values()
            for _, endpoints in (key,) if streams_by_key[key] == 1]
    return rows, truncated


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=ROOT / ".aegis-local/capture-research")
    parser.add_argument("--tshark", type=Path, default=Path("C:/Program Files/Wireshark/tshark.exe"))
    parser.add_argument("--output", type=Path, default=ROOT / "outputs/independent_capture_lightgbm")
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Choose an unused output directory")
    rows = load_unsw(args.data)
    darpa, truncated = load_darpa(args.data, args.tshark)
    rows["validation"] = load_berkat(args.data) + darpa
    counts = {key: dict(Counter(label for _, label in value)) for key, value in rows.items()}
    print("Flow counts by recording split:", counts, flush=True)
    print("DARPA validation labels:", dict(Counter(label for _, label in darpa)), flush=True)
    for key, distribution in counts.items():
        if set(distribution) != set(CLASSES):
            raise ValueError(f"{key} lacks independently labelled flows for all four classes")

    def array(split):
        return np.array([features for features, _ in rows[split]]), np.array([CLASSES.index(label) for _, label in rows[split]])

    train, y = array("train")
    validation, valid_y = array("validation")
    choices = [(8, 0.8), (16, 1.0), (31, 1.0), (63, 1.0)]
    trials, best = [], None
    for leaves, fraction in choices:
        dataset = lgb.Dataset(train, label=y, feature_name=list(FEATURES),
                              weight=compute_sample_weight("balanced", y))
        val_set = lgb.Dataset(validation, label=valid_y, reference=dataset,
                              weight=compute_sample_weight("balanced", valid_y))
        model = lgb.train(
            {"objective": "multiclass", "num_class": len(CLASSES), "metric": "multi_logloss",
             "num_leaves": leaves, "learning_rate": 0.06, "min_data_in_leaf": 12,
             "feature_fraction": fraction, "verbosity": -1, "num_threads": 2, "seed": 42},
            dataset, num_boost_round=150, valid_sets=[val_set], callbacks=[lgb.early_stopping(20, verbose=False)],
        )
        prediction = model.predict(validation, num_threads=2).argmax(axis=1)
        score = balanced_accuracy_score(valid_y, prediction)
        trial = {"num_leaves": leaves, "feature_fraction": fraction, "rounds": model.best_iteration,
                 "validation_balanced_accuracy": score}
        trials.append(trial)
        print("Validation", trial, flush=True)
        if best is None or score > best[0]:
            best = score, model, trial

    args.output.mkdir(parents=True, exist_ok=False)
    artifact = args.output / "lightgbm.txt"
    best[1].save_model(str(artifact))
    test, test_y = array("test")
    predicted = lgb.Booster(model_file=str(artifact)).predict(test, num_threads=2).argmax(axis=1)
    cm = confusion_matrix(test_y, predicted)
    report = {
        "model": "LightGBM", "classes": CLASSES, "features": FEATURES, "recording_groups": SOURCES,
        "counts": counts, "darpa_validation_counts": dict(Counter(label for _, label in darpa)),
        "darpa_capture_ends_with_partial_packet": truncated,
        "validation_trials": trials, "selected": best[2],
        "test": {
            "accuracy": accuracy_score(test_y, predicted),
            "balanced_accuracy": balanced_accuracy_score(test_y, predicted),
            "macro_f1": f1_score(test_y, predicted, average="macro"),
            "benign_false_positive_rate": 1 - cm[0, 0] / cm[0].sum(),
            "confusion_matrix": cm.tolist(),
            "per_class": classification_report(test_y, predicted, target_names=CLASSES, output_dict=True, zero_division=0),
        },
    }
    with artifact.open("rb") as weights:
        report["model_sha256"] = hashlib.file_digest(weights, "sha256").hexdigest()
    (args.output / "metrics.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("Unseen capture accuracy:", f"{report['test']['accuracy']:.2%}", flush=True)


if __name__ == "__main__":
    main()
