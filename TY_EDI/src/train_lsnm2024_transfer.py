"""Evaluate SCADANet packet supplementation on the frozen LSNM2024 split."""

import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
from zipfile import ZipFile

import lightgbm as lgb
import numpy as np
from sklearn.metrics import balanced_accuracy_score
from sklearn.utils.class_weight import compute_sample_weight

from train_lsnm2024_context import CLASS_NAMES, CONTEXT, DATA, FEATURES, ROOT, SEED, evaluate, number
from train_lsnm2024_holdout import APPLICATION, HISTORY


SOURCE = "https://www.kaggle.com/datasets/ealgul/scada-dataset-v01"
SOURCE_LABELS = {"sql_injection": "SQL Injection", "normal_traffic": "Benign"}
NUMERIC_FIELDS = {
    "Length": "Length",
    "IP_Length": "ip_len",
    "IP_TTL": "ip_ttl",
    "TCP_Length": "Tcp_len",
    "TCP_Window_Size": "Tcp_window_size",
    "HTTP_Response_Code": "Http_response_code",
    "HTTP_Content-Length": "Http_content_length",
}
SHARED = tuple(NUMERIC_FIELDS) + (
    "IP_Protocol", "HTTP_Request_Method", "dissected_http", "tcp_payload_length", "http_uri_length",
    "http_parameter_count", "http_encoded_character_count", "http_punctuation_count", "http_status_family",
)


def common_packet(row, vocab):
    fields = {name: number(row[column]) for name, column in NUMERIC_FIELDS.items()}
    uri = row["Http_request_uri"]
    status = fields["HTTP_Response_Code"]
    fields.update({
        "IP_Protocol": vocab["IP Protocol"]["TCP"],
        "HTTP_Request_Method": vocab["HTTP Request Method"].get(row["Http_request_method"], np.nan),
        "dissected_http": row["Protocol"].startswith("HTTP"),
        "tcp_payload_length": np.nan_to_num(fields["TCP_Length"]),
        "http_uri_length": len(uri),
        "http_parameter_count": int("?" in uri) + uri.count("&"),
        "http_encoded_character_count": uri.count("%"),
        "http_punctuation_count": sum(uri.count(character) for character in "<>'\"()"),
        "http_status_family": int(status // 100) if np.isfinite(status) else 0,
    })
    return [fields[name] for name in SHARED]


def load_scadanet(path, vocab, names, columns):
    features, labels = [], []
    with ZipFile(path) as archive, archive.open("scada_dataset_V01.csv") as member:
        rows = csv.DictReader(io.TextIOWrapper(member, encoding="utf-8-sig"))
        for row in rows:
            label = SOURCE_LABELS.get(row["Attack_Type"])
            # Restrict the transfer to the two publishers' comparable HTTP packet observations.
            if label is None or row["Protocol"] != "HTTP":
                continue
            features.append(common_packet(row, vocab))
            labels.append(names.index(label))
    data = np.full((len(features), len(columns)), np.nan, dtype=np.float32)
    data[:, [columns.index(name) for name in SHARED]] = features
    return data, np.asarray(labels)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scadanet", type=Path, default=ROOT / ".aegis-local/scadanet.zip")
    parser.add_argument("--frozen", type=Path, default=DATA / "context_sample.npz")
    parser.add_argument("--features", type=Path, default=ROOT / ".aegis-local/holdout-features.npz")
    parser.add_argument("--output", type=Path, default=ROOT / "outputs/lsnm2024_scadanet_transfer")
    parser.add_argument("--threads", type=int, default=4)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    if (args.output / "metrics.json").exists() or (args.output / "lightgbm.txt").exists():
        parser.error("Choose an unused output directory")

    with args.frozen.open("rb") as source:
        frozen_sha256 = hashlib.file_digest(source, "sha256").hexdigest()
    with args.scadanet.open("rb") as source:
        scadanet_sha256 = hashlib.file_digest(source, "sha256").hexdigest()
    with np.load(args.frozen, allow_pickle=False) as frozen, np.load(args.features, allow_pickle=False) as cache:
        if str(cache["frozen_sha256"]) != frozen_sha256:
            raise ValueError("Feature cache belongs to a different split")
        base, context, labels, split = (frozen[key] for key in ("base", "context", "labels", "split"))
        metadata = json.loads(str(frozen["metadata"]))
        extra = cache["extra"]

    train, validation, test = (split == n for n in range(3))
    names = list(CLASS_NAMES.values())
    columns = [name.replace(" ", "_") for name in FEATURES + CONTEXT + APPLICATION + HISTORY[:-5]]
    features = np.column_stack((base, context, extra))
    vocab = dict(zip(("Ethernet Type", "IP Protocol", "HTTP Request Method"), metadata["vocab"], strict=True))
    supplemental, supplemental_labels = load_scadanet(args.scadanet, vocab, names, columns)
    added_class_counts = {names[i]: int(n) for i, n in enumerate(np.bincount(supplemental_labels, minlength=len(names))) if n}
    if set(added_class_counts) != set(SOURCE_LABELS.values()):
        raise ValueError("SCADANet must contribute both matching classes")
    print(f"Adding independent SCADANet training packets: {added_class_counts}", flush=True)

    categories = ["Ethernet_Type", "IP_Protocol", "HTTP_Request_Method"]
    for name in categories:
        idx = columns.index(name)
        known = np.unique(features[train, idx])
        features[~np.isin(features[:, idx], known), idx] = np.nan
        supplemental[~np.isin(supplemental[:, idx], known), idx] = np.nan

    base_train = features[train]
    base_labels = labels[train]
    weights = compute_sample_weight("balanced", base_labels)
    # Hide unavailable fields in some LSNM training examples as well, so that missing
    # fields alone cannot identify an external training packet as one of the two labels.
    rng = np.random.default_rng(SEED)
    mask_indices = rng.choice(len(base_labels), len(base_labels) // 5, replace=False)
    masked = np.full_like(base_train[mask_indices], np.nan)
    shared_idx = [columns.index(name) for name in SHARED]
    masked[:, shared_idx] = base_train[mask_indices][:, shared_idx]
    fit_data = np.concatenate((base_train, masked, supplemental))
    fit_labels = np.concatenate((base_labels, base_labels[mask_indices], supplemental_labels))
    non_transfer_weights = np.concatenate((weights, weights[mask_indices] * 0.35))

    validation_data, validation_labels = features[validation], labels[validation]
    sql = validation_labels == names.index("SQL Injection")
    best, trials = None, []
    for transfer_weight in (1.0, 5.0, 10.0):
        training = lgb.Dataset(fit_data, label=fit_labels, feature_name=columns, categorical_feature=categories,
                               weight=np.concatenate((non_transfer_weights, np.full(len(supplemental), transfer_weight))))
        check = lgb.Dataset(validation_data, label=validation_labels, reference=training)
        model = lgb.train(
            {"objective": "multiclass", "num_class": len(names), "metric": "multi_logloss", "num_leaves": 63,
             "min_data_in_leaf": 36, "learning_rate": 0.12, "feature_fraction": 0.9, "bagging_fraction": 0.9,
             "bagging_freq": 1, "seed": SEED, "num_threads": args.threads, "verbosity": -1},
            training, num_boost_round=75, valid_sets=[check], callbacks=[lgb.early_stopping(12, verbose=False)],
        )
        forecast = model.predict(validation_data, num_threads=args.threads).argmax(axis=1)
        balanced = balanced_accuracy_score(validation_labels, forecast)
        sql_recall = float(np.mean(forecast[sql] == validation_labels[sql]))
        score = 0.8 * balanced + 0.2 * sql_recall
        trial = {"transfer_weight": transfer_weight, "balanced_accuracy": balanced, "sql_recall": sql_recall,
                 "selection_score": score, "rounds": model.best_iteration}
        print(json.dumps(trial), flush=True)
        trials.append(trial)
        if best is None or score > best[0]["selection_score"]:
            best = trial, model

    winner, model = best
    artifact = args.output / "lightgbm.txt"
    model.save_model(str(artifact))
    print("Selected the candidate on validation. Scoring the saved model once on the fixed test split.", flush=True)
    probabilities = lgb.Booster(model_file=str(artifact)).predict(features[test], num_threads=args.threads)
    result = evaluate(labels[test], probabilities, names)
    whole = np.concatenate([np.full(cap["samples_by_split"][2], cap["whole_csv_test"], dtype=bool)
                            for cap in metadata["captures"]])
    result["unseen_csv_accuracy"] = float((probabilities.argmax(axis=1)[whole] == labels[test][whole]).mean())
    result["unseen_csv_test_count"] = int(whole.sum())
    report = {
        "model": "LightGBM", "classes": names, "features": columns,
        "source": {"url": SOURCE, "sha256": scadanet_sha256, "partition": "train", "counts": added_class_counts},
        "frozen_split_sha256": frozen_sha256,
        "lsnm_counts": {name: int(mask.sum()) for name, mask in zip(("train", "validation", "test"), (train, validation, test))},
        "capture_partitions": metadata["captures"], "selection": winner, "validation_trials": trials, "test": result,
    }
    (args.output / "metrics.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Fixed mixed test: {result['accuracy']:.2%}. Whole unseen CSVs: {result['unseen_csv_accuracy']:.2%}.", flush=True)


if __name__ == "__main__":
    main()
