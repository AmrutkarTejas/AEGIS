"""
Phase 4 - MITRE ATT&CK Lookup
==============================
Provides a lookup function that maps a predicted attack label to its
MITRE ATT&CK technique, tactic, severity, and recommended action.

Usage
-----
    from mitre_lookup import lookup, lookup_batch, demo_predictions
    result = lookup("DoS")
    print(result)

Also runnable as a standalone script to demo on live model predictions.
"""

import os
import json
import pickle
import numpy as np
import pandas as pd

# ── Paths ─────────────────────────────────────────────────
BASE_DIR   = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC_DIR    = os.path.join(BASE_DIR, "src")
DATA_DIR   = os.path.join(BASE_DIR, "data")
MODEL_DIR  = os.path.join(BASE_DIR, "models")
MAP_FILE   = os.path.join(SRC_DIR, "mitre_mapping.json")

LABEL_COL  = " Label"
ENC_COL    = "Label_Encoded"

# ── Load mapping once at import time ─────────────────────
with open(MAP_FILE, "r", encoding="utf-8-sig") as _f:
    _MITRE_MAP = json.load(_f)

# Severity colour codes for terminal display
_SEV_COLOR = {
    "none"    : "\033[92m",   # green
    "medium"  : "\033[93m",   # yellow
    "high"    : "\033[91m",   # red
    "critical": "\033[95m",   # magenta
    "N/A"     : "\033[0m",
}
_RESET = "\033[0m"


# ─────────────────────────────────────────────────────────
# Core lookup function
# ─────────────────────────────────────────────────────────
def lookup(predicted_label: str) -> dict:
    """
    Given a predicted attack label, return its MITRE ATT&CK mapping.

    Parameters
    ----------
    predicted_label : str
        One of: BENIGN, DoS, DDoS, PortScan, BruteForce, Bot,
                WebAttack, Infiltration, Heartbleed

    Returns
    -------
    dict with keys:
        predicted_label, technique_id, technique_name, subtechnique_id,
        subtechnique_name, tactic, tactic_id, severity,
        recommended_action, description, traffic_signature
    """
    label = predicted_label.strip()
    entry = _MITRE_MAP.get(label)

    if entry is None:
        return {
            "predicted_label"  : label,
            "technique_id"     : "UNKNOWN",
            "technique_name"   : "Unknown Attack Type",
            "subtechnique_id"  : None,
            "subtechnique_name": None,
            "tactic"           : "Unknown",
            "tactic_id"        : None,
            "severity"         : "unknown",
            "recommended_action": "Investigate manually.",
            "description"      : f"No MITRE mapping found for label: {label!r}",
            "traffic_signature": "N/A",
        }

    return {
        "predicted_label"  : label,
        "technique_id"     : entry.get("technique_id"),
        "technique_name"   : entry.get("technique_name"),
        "subtechnique_id"  : entry.get("subtechnique_id"),
        "subtechnique_name": entry.get("subtechnique_name"),
        "tactic"           : entry.get("tactic"),
        "tactic_id"        : entry.get("tactic_id"),
        "severity"         : entry.get("severity"),
        "recommended_action": entry.get("recommended_action"),
        "description"      : entry.get("description"),
        "traffic_signature": entry.get("traffic_signature"),
    }


def lookup_batch(labels: list) -> list:
    """Run lookup() on a list of predicted labels. Returns list of dicts."""
    return [lookup(lbl) for lbl in labels]


# ─────────────────────────────────────────────────────────
# Pretty-print helper
# ─────────────────────────────────────────────────────────
def _print_result(result: dict, sample_idx: int = None, confidence: float = None):
    sev   = result.get("severity", "N/A")
    color = _SEV_COLOR.get(sev, "")
    sep   = "=" * 62

    header = f"Sample #{sample_idx}" if sample_idx is not None else "Result"
    print(f"\n{sep}")
    print(f"  {header}")
    print(sep)
    print(f"  Predicted Label   : {color}{result['predicted_label']}{_RESET}")
    if confidence is not None:
        print(f"  Confidence        : {confidence:.2%}")
    print(f"  Severity          : {color}{sev.upper()}{_RESET}")
    print()

    tid  = result["technique_id"]  or "N/A"
    tnam = result["technique_name"]
    sub  = result["subtechnique_id"]
    tact = f"{result['tactic']} ({result['tactic_id']})" if result["tactic_id"] else result["tactic"]

    print(f"  MITRE Technique   : {tid} — {tnam}")
    if sub:
        print(f"  Sub-technique     : {sub} — {result['subtechnique_name']}")
    print(f"  Tactic            : {tact}")
    print()
    print(f"  Description:")
    # Word-wrap at 70 chars
    words = result["description"].split()
    line  = "    "
    for w in words:
        if len(line) + len(w) + 1 > 72:
            print(line); line = "    " + w + " "
        else:
            line += w + " "
    if line.strip(): print(line)
    print()
    print(f"  Traffic Signature:")
    words = result["traffic_signature"].split()
    line  = "    "
    for w in words:
        if len(line) + len(w) + 1 > 72:
            print(line); line = "    " + w + " "
        else:
            line += w + " "
    if line.strip(): print(line)
    print()
    print(f"  Recommended Action:")
    words = result["recommended_action"].split()
    line  = "    "
    for w in words:
        if len(line) + len(w) + 1 > 72:
            print(line); line = "    " + w + " "
        else:
            line += w + " "
    if line.strip(): print(line)
    print(sep)


# ─────────────────────────────────────────────────────────
# Demo: run on live model predictions from the test set
# ─────────────────────────────────────────────────────────
def demo_predictions(n_samples: int = 5):
    """
    Loads the XGBoost model + processed data, picks n_samples representative
    predictions (one per class where possible), runs lookup(), and prints results.
    """
    print("\n" + "=" * 62)
    print("  MITRE ATT&CK Lookup Demo — Live Model Predictions")
    print("=" * 62)

    # Load model
    with open(os.path.join(MODEL_DIR, "xgb_model.pkl"), "rb") as f:
        model = pickle.load(f)

    # Load data
    df = pd.read_csv(os.path.join(DATA_DIR, "processed_data.csv"), low_memory=False)
    feat_cols  = [c for c in df.columns if c not in (LABEL_COL, ENC_COL)]
    le_classes = sorted(df[LABEL_COL].unique())

    # Pick one representative sample per class (correctly predicted if possible)
    rng       = np.random.default_rng(99)
    demo_rows = []
    for cls in le_classes:
        subset = df[df[LABEL_COL] == cls]
        if len(subset) == 0:
            continue
        row = subset.sample(1, random_state=int(rng.integers(0, 9999)))
        demo_rows.append(row)

    demo_df  = pd.concat(demo_rows).reset_index(drop=True)
    X_demo   = demo_df[feat_cols].values
    y_true   = demo_df[LABEL_COL].values
    y_enc    = model.predict(X_demo)
    y_proba  = model.predict_proba(X_demo)

    # Map encoded predictions back to class names
    y_pred_labels = [le_classes[enc] for enc in y_enc]
    confidences   = y_proba[np.arange(len(y_enc)), y_enc]

    print(f"\n  Demonstrating on {len(demo_df)} samples (one per class)\n")

    summary_rows = []
    for i, (true_lbl, pred_lbl, conf) in enumerate(zip(y_true, y_pred_labels, confidences)):
        result = lookup(pred_lbl)
        correct = "CORRECT" if true_lbl == pred_lbl else f"WRONG (true={true_lbl})"
        _print_result(result, sample_idx=i+1, confidence=conf)
        print(f"  Prediction status : {correct}")
        summary_rows.append({
            "Sample": i+1,
            "True Label"      : true_lbl,
            "Predicted Label" : pred_lbl,
            "Confidence"      : f"{conf:.2%}",
            "MITRE ID"        : result["technique_id"] or "N/A",
            "Tactic"          : result["tactic"],
            "Severity"        : result["severity"].upper(),
        })

    # Summary table
    print("\n\n" + "=" * 62)
    print("  SUMMARY TABLE")
    print("=" * 62)
    header = f"  {'#':<4} {'True':<14} {'Predicted':<14} {'Conf':>7}  {'MITRE ID':<10} {'Tactic':<20} {'Severity'}"
    print(header)
    print("  " + "-" * 78)
    for row in summary_rows:
        print(f"  {row['Sample']:<4} {row['True Label']:<14} {row['Predicted Label']:<14} "
              f"{row['Confidence']:>7}  {row['MITRE ID']:<10} {row['Tactic']:<20} {row['Severity']}")
    print("=" * 62)


# ─────────────────────────────────────────────────────────
# Standalone demo
# ─────────────────────────────────────────────────────────
if __name__ == "__main__":
    # Quick unit test of lookup()
    print("\n[Unit Test] lookup() on known labels:")
    for lbl in ["DoS", "DDoS", "PortScan", "BruteForce", "Bot", "BENIGN"]:
        r = lookup(lbl)
        tid = r["technique_id"] or "N/A"
        print(f"  {lbl:<14} -> {tid:<12} {r['tactic']:<22} severity={r['severity'].upper()}")

    # Full demo on live predictions
    demo_predictions(n_samples=6)
