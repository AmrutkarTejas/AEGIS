"""Train a defensive HTTP classifier with disjoint request-recording sources."""

import argparse
from collections import Counter, defaultdict
import csv
from datetime import datetime, timezone
import hashlib
from html import unescape
import io
import json
from pathlib import Path
import re
import sqlite3
import subprocess
from urllib.parse import unquote_plus
from zipfile import ZipFile

import lightgbm as lgb
import numpy as np
from sklearn.metrics import balanced_accuracy_score, classification_report, confusion_matrix, f1_score


ROOT = Path(__file__).resolve().parents[1]
CLASSES = ("Benign", "SQL Injection", "XSS")
CLASS_IDS = {
    "000 - Normal": 0, "66 - SQL Injection": 1, "79 - Cross-Site Scripting": 2,
    "Valid": 0, "SqlInjection": 1, "XSS": 2,
}
SQL_WORDS = frozenset(("select", "insert", "update", "delete", "union", "where", "from", "table",
                       "database", "exists", "null", "having", "count", "and", "or"))
WEB_WORDS = frozenset(("html", "script", "javascript", "document", "window", "iframe", "svg",
                       "onload", "onerror", "onclick", "eval", "alert", "cookie", "fetch"))
REQUEST_LINE = re.compile(r"^([A-Z]+)\s+(\S+)\s+HTTP/[\d.]+", re.MULTILINE)
WORDS = re.compile(r"[a-z][a-z0-9_]*")
SEPARATORS = ("'", '"', "<", ">", "=", "(", ")", ";", "/", "\\", "%", ":")
STRUCTURE = ("request_target_length", "parameter_count", "body_length", "is_post", "argument_length",
             "digit_fraction") + tuple(f"punctuation_{ord(char)}" for char in SEPARATORS)
FEATURES = STRUCTURE + ("sql_vocabulary_count", "web_vocabulary_count", "markup_token_count",
                        "expression_operator_count", "quoted_value_count", "header_sql_vocabulary_max",
                        "header_web_vocabulary_max", "header_markup_max", "header_expression_operator_max")
HEADER = re.compile(r"^([a-zA-Z0-9-]+):[ \t]*(.*)")
IGNORED_HEADERS = {"host", "origin", "content-type", "authorization", "proxy-authorization", "x-forwarded-for"}
OPERATORS = re.compile(r"[<>=!]=|\b(?:and|or)\b")
MARKUP = re.compile(r"<\s*/?\s*[a-z]")
GROUPS = {
    "train": "WAMM DS-Augmented-v2 request archive",
    "validation": "CICIDS2017 Thursday recording, corrected flow annotations",
    "test": "ECML/PKDD web traffic challenge request collection",
}


def decode(value):
    value = value[:16_384]
    for _ in range(2):
        value = unescape(unquote_plus(value))
    return value.casefold()


def signal_counts(content):
    tokens = WORDS.findall(content)
    return (sum(token in SQL_WORDS for token in tokens), sum(token in WEB_WORDS for token in tokens),
            len(MARKUP.findall(content)), len(OPERATORS.findall(content)))


def request_features(method, target, body, headers=()):
    query = target.partition("?")[2]
    arguments = "&".join(part for part in (query, body) if part).split("&") if query or body else []
    # Host, endpoint name, and capture metadata are omitted from the feature vector.
    content = decode(" ".join(term.partition("=")[2] if "=" in term else term for term in arguments))
    header_signals = []
    for line in headers:
        match = HEADER.match(line)
        if match and match[1].casefold() not in IGNORED_HEADERS:
            header_signals.append(signal_counts(decode(match[2])))
    result = (
        len(target), len(arguments), len(body), method == "POST", len(content),
        sum(char.isdecimal() for char in content) / max(1, len(content)),
        *(content.count(char) for char in SEPARATORS),
        *signal_counts(content),
        len(re.findall(r"['\"][^'\"]{1,80}['\"]", content)),
        *(tuple(map(max, zip(*header_signals))) if header_signals else (0, 0, 0, 0)),
    )
    identity = hashlib.sha256(content.encode()).hexdigest() if len(content.strip()) >= 16 else None
    return result, identity


def parse_request(request, empty_body_marker=None):
    # Some published archives use literal backslash-n separators.
    if "\n" not in request and "\\n" in request:
        request = request.replace("\\r\\n", "\n").replace("\\n", "\n")
    request = request.replace("\r\n", "\n")
    match = REQUEST_LINE.search(request)
    if match is None:
        return None
    head, _, raw_body = request[match.start():].partition("\n\n")
    body = raw_body.strip()
    if body == empty_body_marker:
        body = ""
    return request_features(match[1], match[2], body, head.splitlines()[1:])


def training_requests(database):
    rng = np.random.default_rng(42)
    with sqlite3.connect(database.resolve().as_uri() + "?mode=ro&immutable=1", uri=True) as db:
        for label in ("000 - Normal", "66 - SQL Injection", "79 - Cross-Site Scripting"):
            ids = [r[0] for r in db.execute("SELECT rowid FROM combined_data WHERE col2=?", (label,))]
            chosen = sorted(int(i) for i in rng.choice(ids, min(24_000, len(ids)), replace=False))
            for start in range(0, len(chosen), 500):
                batch = chosen[start:start + 500]
                marks = ",".join("?" for _ in batch)
                for (raw,) in db.execute(f"SELECT col1 FROM combined_data WHERE rowid IN ({marks})", batch):
                    sample = parse_request(raw)
                    if sample is not None:
                        yield (*sample, CLASS_IDS[label])


def challenge_requests(path):
    label, parts = None, []
    with path.open(encoding="utf-8-sig", errors="replace") as stream:
        for line in stream:
            if line[:11].casefold() == "start - id:":
                label, parts = None, []
            elif label is None and line.startswith("class:"):
                label = line.partition(":")[2].strip()
            elif line[:9].casefold() == "end - id:":
                if label in ("Valid", "SqlInjection", "XSS"):
                    sample = parse_request("".join(parts), empty_body_marker="null")
                    if sample is not None:
                        yield (*sample, CLASS_IDS[label])
            else:
                parts.append(line)


def load_annotations(path):
    by_connection = defaultdict(list)
    with ZipFile(path) as archive, archive.open("thursday.csv") as raw:
        for row in csv.DictReader(io.TextIOWrapper(raw, encoding="utf-8-sig")):
            category = row["Label"].strip().casefold()
            if row["Protocol"] != "6" or row["Attempted Category"] != "-1":
                continue
            label = 0 if category == "benign" else 1 if "sql injection" in category else 2 if "xss" in category else None
            if label is None:
                continue
            start = datetime.fromisoformat(row["Timestamp"]).replace(tzinfo=timezone.utc).timestamp()
            end = start + float(row["Flow Duration"]) / 1e6
            key = (row["Src IP"], row["Dst IP"], row["Src Port"], row["Dst Port"])
            by_connection[key].append((start, end, label))
    return by_connection


def validation_flows(capture, annotations, tshark):
    labels = load_annotations(annotations)
    fields = ("frame.time_epoch", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport",
              "http.request.method", "http.request.uri", "http.file_data", "http.request.line")
    command = [str(tshark), "-n", "-r", str(capture), "-Y", "http.request",
               "-T", "fields", "-E", "separator=/t", "-E", "quote=d", "-E", "aggregator=\x1f"]
    for field in fields:
        command.extend(("-e", field))
    decoded = subprocess.run(command, check=True, capture_output=True, text=True, encoding="utf-8", errors="replace")
    mapped, unassigned = defaultdict(list), 0
    for row in csv.reader(io.StringIO(decoded.stdout, newline=""), delimiter="\t"):
        if len(row) != len(fields):
            continue
        stamp, src, dst, sport, dport, method, target, body = (value.split("\x1f", 1)[0] for value in row[:-1])
        key = (src, dst, sport, dport)
        time = float(stamp)
        matches = [(key, start, end, label) for start, end, label in labels.get(key, ())
                   if start - .001 <= time <= end + .001]
        if len(matches) != 1:
            unassigned += 1
            continue
        if re.fullmatch(r"(?:[a-fA-F0-9]{2}:?)+", body):
            body = bytes.fromhex(body.replace(":", "")).decode("utf-8", errors="replace")
        mapped[matches[0]].append(request_features(method, target, body, row[-1].split("\x1f")))
    control, attacks = [], []
    for (_, _, _, label), entries in mapped.items():
        (attacks if label else control).append((entries, label))
    rng = np.random.default_rng(42)
    chosen = rng.choice(len(control), min(2 * len(attacks), len(control)), replace=False)
    print(f"CIC validation join: {len(mapped)} labeled flows, {unassigned} unassigned requests", flush=True)
    return attacks + [control[int(i)] for i in chosen], {
        "matched_flows": len(mapped), "unassigned_requests": unassigned,
    }


def predict_flows(model, flows, indices):
    predictions = []
    for entries, _ in flows:
        features = np.asarray([row[0] for row in entries], dtype=np.float32)[:, indices]
        probabilities = model.predict(features, num_threads=1)
        # Score one prediction per flow while retaining the strongest evidence in any request.
        predictions.append(int(probabilities[np.argmax(probabilities[:, 1:].max(axis=1))].argmax()))
    return predictions


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--http-data", type=Path, default=ROOT / ".aegis-local/http-research")
    parser.add_argument("--cic-annotations", type=Path,
                        default=ROOT / ".aegis-local/capture-research/cic2017-corrected.zip")
    parser.add_argument("--tshark", type=Path, default=Path("C:/Program Files/Wireshark/tshark.exe"))
    parser.add_argument("--output", type=Path, default=ROOT / "outputs/http_request_lightgbm")
    args = parser.parse_args()
    if args.output.exists():
        parser.error("Choose an unused output directory")
    folder = args.http_data
    train = list(training_requests(folder / "wamm.db"))
    val, join = validation_flows(folder / "cic17-web-window.pcapng", args.cic_annotations, args.tshark)
    val_ids = {identity for entries, _ in val for _, identity in entries if identity}
    original_train_size = len(train)
    train = [row for row in train if row[1] not in val_ids]
    counts = {"train": dict(Counter(CLASSES[row[2]] for row in train)),
              "validation": dict(Counter(CLASSES[label] for _, label in val))}
    print("Training request and validation flow counts", counts, flush=True)
    if any(set(c) != set(CLASSES) for c in counts.values()):
        raise ValueError("At least one recording split lacks verified labels for all classes")

    def array(samples):
        return np.asarray([r[0] for r in samples], dtype=np.float32), np.asarray([r[2] for r in samples])

    train_x, train_y = array(train)
    val_y = [label for _, label in val]
    weights = np.sqrt(len(train_y) / np.bincount(train_y)[train_y])
    candidates, best = [], None
    content_features = FEATURES[6:]
    for features, leaves in ((STRUCTURE, 15), (FEATURES, 15), (FEATURES, 31), (content_features, 15)):
        indices = [FEATURES.index(name) for name in features]
        fit = lgb.Dataset(train_x[:, indices], label=train_y, weight=weights, feature_name=list(features))
        model = lgb.train(
            {"objective": "multiclass", "num_class": len(CLASSES), "num_leaves": leaves,
             "learning_rate": .07, "min_data_in_leaf": 20, "metric": "multi_logloss",
             "num_threads": 3, "seed": 42, "verbosity": -1}, fit, num_boost_round=85,
        )
        score = f1_score(val_y, predict_flows(model, val, indices), average="macro")
        result = {"features": features, "leaves": leaves, "rounds": model.current_iteration(), "validation_macro_f1": score}
        candidates.append(result)
        print(f"Validation macro-F1: {score:.2%} with {len(features)} features and {leaves} leaves", flush=True)
        if best is None or score > best[0]:
            best = score, model, result

    args.output.mkdir(parents=True, exist_ok=False)
    artifact = args.output / "lightgbm.txt"
    best[1].save_model(str(artifact))
    # Read the request-labeled test collection only after model selection and checkpointing.
    seen_ids = val_ids | {identity for _, identity, _ in train if identity}
    all_test = list(challenge_requests(folder / "ecml-validation.txt"))
    test = [row for row in all_test if row[1] not in seen_ids]
    counts["test"] = dict(Counter(CLASSES[row[2]] for row in test))
    if set(counts["test"]) != set(CLASSES):
        raise ValueError("Test collection lacks parsed requests for all classes")
    test_x, test_y = array(test)
    decoded = lgb.Booster(model_file=str(artifact))
    columns = [FEATURES.index(name) for name in best[2]["features"]]
    result = decoded.predict(test_x[:, columns], num_threads=3).argmax(axis=1)
    report = {
        "model": "LightGBM", "classes": CLASSES, "groups": GROUPS, "counts": counts,
        "validation_label_join": join, "cross_source_duplicate_rows_removed": {
            "train": original_train_size - len(train), "test": len(all_test) - len(test),
        }, "selection": best[2], "validation_trials": candidates,
        "test": {"accuracy": float(np.mean(test_y == result)), "balanced_accuracy": balanced_accuracy_score(test_y, result),
                 "macro_f1": f1_score(test_y, result, average="macro"), "confusion_matrix": confusion_matrix(test_y, result).tolist(),
                 "per_class": classification_report(test_y, result, target_names=CLASSES, output_dict=True, zero_division=0)},
        "model_sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
    }
    (args.output / "metrics.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Held-out HTTP request accuracy: {report['test']['accuracy']:.2%}", flush=True)


if __name__ == "__main__":
    main()
