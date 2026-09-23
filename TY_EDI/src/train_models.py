"""
Phase 2 - Ensemble Machine Learning Model
==========================================
1. Loads data/processed_data.csv
2. Splits 80/20 stratified by class
3. Trains: Random Forest, XGBoost, LightGBM
4. Builds a soft-voting ensemble (average predicted probabilities)
5. Evaluates all 4 models: accuracy, precision, recall, F1
6. Saves confusion matrices -> outputs/model_eval/
7. Saves ensemble -> models/ensemble_model.pkl
8. Prints comparison table
"""

import os, sys, time, warnings, pickle
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns

from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier, VotingClassifier
from sklearn.metrics import (accuracy_score, precision_score, recall_score,
                              f1_score, confusion_matrix, classification_report)
from sklearn.preprocessing import LabelEncoder
import xgboost as xgb
import lightgbm as lgb

warnings.filterwarnings("ignore")

BASE_DIR    = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR    = os.path.join(BASE_DIR, "data")
MODEL_DIR   = os.path.join(BASE_DIR, "models")
EVAL_DIR    = os.path.join(BASE_DIR, "outputs", "model_eval")
os.makedirs(MODEL_DIR, exist_ok=True)
os.makedirs(EVAL_DIR,  exist_ok=True)

LABEL_COL   = " Label"
ENC_COL     = "Label_Encoded"

# ── Helpers ──────────────────────────────────────────────

def load_data():
    csv = os.path.join(DATA_DIR, "processed_data.csv")
    print(f"  Loading {csv} ...")
    df  = pd.read_csv(csv, low_memory=False)
    feat_cols = [c for c in df.columns if c not in (LABEL_COL, ENC_COL)]
    X = df[feat_cols].values
    y = df[ENC_COL].values.astype(int)
    classes = sorted(df[LABEL_COL].unique())
    print(f"  Shape X={X.shape}  y={y.shape}  classes={len(classes)}")
    return X, y, classes, feat_cols

def evaluate_model(name, model, X_test, y_test, classes, fit_time=None):
    t0   = time.time()
    y_pred = model.predict(X_test)
    inf_time = time.time() - t0

    acc  = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred, average="weighted", zero_division=0)
    rec  = recall_score(y_test, y_pred, average="weighted", zero_division=0)
    f1   = f1_score(y_test, y_pred, average="weighted", zero_division=0)
    cm   = confusion_matrix(y_test, y_pred)

    print(f"\n  [{name}]")
    print(f"    Accuracy  : {acc:.4f}")
    print(f"    Precision : {prec:.4f}")
    print(f"    Recall    : {rec:.4f}")
    print(f"    F1-score  : {f1:.4f}")
    if fit_time:
        print(f"    Train time: {fit_time:.1f}s   Infer time: {inf_time:.2f}s")

    # Classification report
    print(f"\n    Classification Report:\n")
    print(classification_report(y_test, y_pred, target_names=classes, zero_division=0))

    return {"model": name, "accuracy": acc, "precision": prec,
            "recall": rec, "f1": f1, "cm": cm}

def plot_confusion_matrix(cm, classes, name, filename):
    fig, ax = plt.subplots(figsize=(9, 7))
    cm_pct  = cm.astype(float) / cm.sum(axis=1, keepdims=True) * 100
    sns.heatmap(cm_pct, annot=True, fmt=".1f", cmap="Blues",
                xticklabels=classes, yticklabels=classes,
                linewidths=0.5, ax=ax, cbar_kws={"label": "% of True Class"})
    ax.set_xlabel("Predicted Label", fontsize=11)
    ax.set_ylabel("True Label",      fontsize=11)
    ax.set_title(f"Confusion Matrix — {name}", fontsize=13, fontweight="bold")
    plt.xticks(rotation=30, ha="right", fontsize=9)
    plt.yticks(rotation=0,  fontsize=9)
    plt.tight_layout()
    plt.savefig(filename, dpi=150, bbox_inches="tight")
    plt.close()
    print(f"    Saved confusion matrix: {filename}")

def plot_comparison_table(results):
    """Bar chart comparing all models across all metrics."""
    metrics = ["accuracy", "precision", "recall", "f1"]
    names   = [r["model"] for r in results]
    x       = np.arange(len(metrics))
    width   = 0.18

    fig, ax = plt.subplots(figsize=(14, 6))
    colors  = ["#4C72B0", "#DD8452", "#55A868", "#C44E52"]
    for i, (res, col) in enumerate(zip(results, colors)):
        vals = [res[m] for m in metrics]
        bars = ax.bar(x + i*width, vals, width, label=res["model"], color=col, alpha=0.85)
        for bar, val in zip(bars, vals):
            ax.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.002,
                    f"{val:.3f}", ha="center", va="bottom", fontsize=8)

    ax.set_ylim(0, 1.08)
    ax.set_xticks(x + width * 1.5)
    ax.set_xticklabels([m.capitalize() for m in metrics], fontsize=11)
    ax.set_ylabel("Score", fontsize=11)
    ax.set_title("Model Comparison — Accuracy / Precision / Recall / F1",
                 fontsize=13, fontweight="bold")
    ax.legend(fontsize=10)
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    plt.tight_layout()
    out = os.path.join(EVAL_DIR, "model_comparison.png")
    plt.savefig(out, dpi=150, bbox_inches="tight")
    plt.close()
    print(f"  Saved comparison chart: {out}")

def soft_vote_predict(models, X):
    """Average predicted probabilities across all base models."""
    probs = np.mean([m.predict_proba(X) for m in models], axis=0)
    return np.argmax(probs, axis=1)

def soft_vote_predict_proba(models, X):
    return np.mean([m.predict_proba(X) for m in models], axis=0)

# ── Main ─────────────────────────────────────────────────

def main():
    print("=" * 60)
    print("  Phase 2 - Ensemble Machine Learning Model")
    print("=" * 60)

    # 1. Load data
    print("\n[1] Loading processed data ...")
    X, y, classes, feat_cols = load_data()

    # 2. Train / test split (80/20 stratified)
    print("\n[2] Splitting 80/20 stratified ...")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )
    print(f"  Train: {X_train.shape}  Test: {X_test.shape}")

    results = []

    # ── 3a. Random Forest ────────────────────────────────
    print("\n[3a] Training Random Forest ...")
    t0 = time.time()
    rf = RandomForestClassifier(
        n_estimators=200,
        max_depth=20,
        min_samples_split=5,
        n_jobs=-1,
        random_state=42,
        class_weight="balanced"
    )
    rf.fit(X_train, y_train)
    rf_time = time.time() - t0
    res_rf = evaluate_model("Random Forest", rf, X_test, y_test, classes, rf_time)
    results.append(res_rf)
    plot_confusion_matrix(res_rf["cm"], classes, "Random Forest",
                          os.path.join(EVAL_DIR, "cm_random_forest.png"))

    # ── 3b. XGBoost ──────────────────────────────────────
    print("\n[3b] Training XGBoost ...")
    t0 = time.time()
    xgb_clf = xgb.XGBClassifier(
        n_estimators=200,
        max_depth=7,
        learning_rate=0.1,
        subsample=0.8,
        colsample_bytree=0.8,
        use_label_encoder=False,
        eval_metric="mlogloss",
        tree_method="hist",
        n_jobs=-1,
        random_state=42,
        verbosity=0
    )
    xgb_clf.fit(X_train, y_train)
    xgb_time = time.time() - t0
    res_xgb = evaluate_model("XGBoost", xgb_clf, X_test, y_test, classes, xgb_time)
    results.append(res_xgb)
    plot_confusion_matrix(res_xgb["cm"], classes, "XGBoost",
                          os.path.join(EVAL_DIR, "cm_xgboost.png"))

    # ── 3c. LightGBM ──────────────────────────────────────
    print("\n[3c] Training LightGBM ...")
    t0 = time.time()
    lgb_clf = lgb.LGBMClassifier(
        n_estimators=200,
        max_depth=7,
        learning_rate=0.1,
        subsample=0.8,
        colsample_bytree=0.8,
        class_weight="balanced",
        n_jobs=-1,
        random_state=42,
        verbose=-1
    )
    lgb_clf.fit(X_train, y_train)
    lgb_time = time.time() - t0
    res_lgb = evaluate_model("LightGBM", lgb_clf, X_test, y_test, classes, lgb_time)
    results.append(res_lgb)
    plot_confusion_matrix(res_lgb["cm"], classes, "LightGBM",
                          os.path.join(EVAL_DIR, "cm_lightgbm.png"))

    # ── 3d. Soft-Voting Ensemble ──────────────────────────
    print("\n[3d] Evaluating Soft-Voting Ensemble ...")
    base_models = [rf, xgb_clf, lgb_clf]
    t0 = time.time()
    y_pred_ens = soft_vote_predict(base_models, X_test)
    ens_time   = time.time() - t0

    acc  = accuracy_score(y_test, y_pred_ens)
    prec = precision_score(y_test, y_pred_ens, average="weighted", zero_division=0)
    rec  = recall_score(y_test, y_pred_ens, average="weighted", zero_division=0)
    f1   = f1_score(y_test, y_pred_ens, average="weighted", zero_division=0)
    cm_ens = confusion_matrix(y_test, y_pred_ens)

    print(f"\n  [Soft-Voting Ensemble]")
    print(f"    Accuracy  : {acc:.4f}")
    print(f"    Precision : {prec:.4f}")
    print(f"    Recall    : {rec:.4f}")
    print(f"    F1-score  : {f1:.4f}")
    print(f"    Infer time: {ens_time:.2f}s")
    print(f"\n    Classification Report:\n")
    print(classification_report(y_test, y_pred_ens, target_names=classes, zero_division=0))

    res_ens = {"model": "Ensemble (Soft Vote)", "accuracy": acc,
               "precision": prec, "recall": rec, "f1": f1, "cm": cm_ens}
    results.append(res_ens)
    plot_confusion_matrix(cm_ens, classes, "Soft-Voting Ensemble",
                          os.path.join(EVAL_DIR, "cm_ensemble.png"))

    # 4. Comparison chart
    print("\n[4] Generating comparison chart ...")
    plot_comparison_table(results)

    # 5. Save ensemble (as dict with components)
    print("\n[5] Saving ensemble model ...")
    ensemble_payload = {
        "models"     : base_models,
        "model_names": ["RandomForest", "XGBoost", "LightGBM"],
        "classes"    : classes,
        "feat_cols"  : feat_cols,
        "predict"    : soft_vote_predict,
        "predict_proba": soft_vote_predict_proba,
    }
    pkl_path = os.path.join(MODEL_DIR, "ensemble_model.pkl")
    with open(pkl_path, "wb") as f:
        pickle.dump(ensemble_payload, f)
    print(f"  Saved: {pkl_path}")

    # Also save individual models for Phase 3 (SHAP needs single model)
    for mdl, mname in zip(base_models, ["rf", "xgb", "lgb"]):
        p = os.path.join(MODEL_DIR, f"{mname}_model.pkl")
        with open(p, "wb") as f:
            pickle.dump(mdl, f)

    # 6. Print comparison table
    print("\n" + "=" * 60)
    print("  Model Comparison Table")
    print("=" * 60)
    header = f"  {'Model':<26} {'Accuracy':>9} {'Precision':>10} {'Recall':>8} {'F1':>8}"
    print(header)
    print("  " + "-"*62)
    for r in results:
        print(f"  {r['model']:<26} {r['accuracy']:>9.4f} {r['precision']:>10.4f} "
              f"{r['recall']:>8.4f} {r['f1']:>8.4f}")
    print("=" * 60)
    print("  Phase 2 Complete!")
    print("=" * 60)

    return results, classes, feat_cols

if __name__ == "__main__":
    main()
