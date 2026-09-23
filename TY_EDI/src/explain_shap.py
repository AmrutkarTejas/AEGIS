"""
Phase 3 - SHAP Explainability
==============================
Assumption: Using XGBoost (best individual model, F1=0.8626) for SHAP.
TreeExplainer with feature_perturbation="tree_path_dependent" is used
because it: (a) avoids the categorical-split limitation, (b) requires no
background dataset, (c) is the fastest exact tree-path SHAP approach.
SHAP values are in raw log-odds space — valid for feature importance ranking
and local explanations (sign = pushes toward / away from that class).
"""

import os, sys, pickle, warnings
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import seaborn as sns
import shap

warnings.filterwarnings("ignore")

BASE_DIR  = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR  = os.path.join(BASE_DIR, "data")
MODEL_DIR = os.path.join(BASE_DIR, "models")
SHAP_DIR  = os.path.join(BASE_DIR, "outputs", "shap")
os.makedirs(SHAP_DIR, exist_ok=True)

LABEL_COL = " Label"
ENC_COL   = "Label_Encoded"
N_EXPLAIN = 500   # samples to compute SHAP values on

# ── 1. Load ───────────────────────────────────────────────
def load_artifacts():
    print("  Loading XGBoost model ...")
    with open(os.path.join(MODEL_DIR, "xgb_model.pkl"), "rb") as f:
        model = pickle.load(f)
    print("  Loading processed data ...")
    df = pd.read_csv(os.path.join(DATA_DIR, "processed_data.csv"), low_memory=False)
    feat_cols  = [c for c in df.columns if c not in (LABEL_COL, ENC_COL)]
    X          = df[feat_cols].values
    y          = df[ENC_COL].values.astype(int)
    labels     = df[LABEL_COL].values
    le_classes = sorted(df[LABEL_COL].unique())
    return model, X, y, labels, feat_cols, le_classes

# ── 2. Build explainer & compute SHAP values ─────────────
def build_explainer(model, X, feat_cols):
    print("  Building TreeExplainer (tree_path_dependent, no background needed) ...")
    explainer = shap.TreeExplainer(
        model,
        feature_perturbation="tree_path_dependent",   # avoids categorical-split issue
        model_output="raw",                            # log-odds output
    )

    rng = np.random.default_rng(42)
    idx = rng.choice(len(X), size=N_EXPLAIN, replace=False)
    X_sub = X[idx]

    print(f"  Computing SHAP values on {N_EXPLAIN} samples ...")
    sv_raw = explainer.shap_values(X_sub)  # list of arrays [cls0, cls1, ...], each (N, F)
    if isinstance(sv_raw, np.ndarray) and sv_raw.ndim == 3:
        sv_raw = [sv_raw[:, :, c] for c in range(sv_raw.shape[2])]
    print(f"  Done. {len(sv_raw)} classes, each shape={sv_raw[0].shape}")
    return explainer, sv_raw, X_sub, idx

# ── 3. Global bar summary ────────────────────────────────
def plot_summary_bar(sv_raw, feat_cols, le_classes):
    sv_stack = np.stack(sv_raw, axis=2)           # (N, F, C)
    mean_abs = np.abs(sv_stack).mean(axis=(0,2))  # (F,)
    order    = np.argsort(mean_abs)[::-1][:20]

    fig, ax = plt.subplots(figsize=(11, 8))
    colors  = plt.cm.viridis(np.linspace(0.15, 0.85, len(order)))
    feats_ordered = [feat_cols[i] for i in order[::-1]]
    vals_ordered  = mean_abs[order[::-1]]
    bars = ax.barh(feats_ordered, vals_ordered, color=colors)
    ax.set_xlabel("Mean |SHAP value| (log-odds) — average impact on model output", fontsize=10)
    ax.set_title("Global Feature Importance — Top 20 Features\n"
                 "(Mean Absolute SHAP Value averaged across all classes & samples)",
                 fontsize=12, fontweight="bold")
    for bar, val in zip(bars, vals_ordered):
        ax.text(val + max(vals_ordered)*0.005, bar.get_y() + bar.get_height()/2,
                f"{val:.4f}", va="center", fontsize=8)
    ax.grid(axis="x", linestyle="--", alpha=0.4)
    plt.tight_layout()
    out = os.path.join(SHAP_DIR, "shap_summary_bar.png")
    plt.savefig(out, dpi=150, bbox_inches="tight"); plt.close()
    print(f"  Saved: {out}")
    top5 = [feat_cols[i] for i in order[:5]]
    print(f"  Top 5 features: {top5}")
    return top5

# ── 4. Per-class beeswarm (summary_plot dot) ─────────────
def plot_beeswarm_per_class(sv_raw, X_sub, feat_cols, le_classes):
    for c_idx, cls_name in enumerate(le_classes):
        fig = plt.figure(figsize=(10, 6))
        shap.summary_plot(sv_raw[c_idx], X_sub,
                          feature_names=feat_cols,
                          max_display=15, show=False,
                          plot_type="dot", plot_size=None)
        plt.title(f"SHAP Beeswarm — Class: {cls_name}",
                  fontsize=12, fontweight="bold")
        plt.tight_layout()
        fname = f"shap_beeswarm_{cls_name.replace(' ','_')}.png"
        out   = os.path.join(SHAP_DIR, fname)
        plt.savefig(out, dpi=120, bbox_inches="tight"); plt.close()
        print(f"  Saved: {out}")

# ── 5. Local waterfall (custom matplotlib) ───────────────
def find_sample(y_true, y_pred, target_class, correct=True):
    for i in range(len(y_true)):
        if correct and y_pred[i] == target_class and y_true[i] == target_class:
            return i
    return None

def plot_waterfall_local(sv_row, x_row, base_val, feat_cols,
                         title, filename, top_n=15):
    order  = np.argsort(np.abs(sv_row))[::-1][:top_n]
    feats  = [feat_cols[i] for i in order]
    vals   = sv_row[order]
    starts = np.concatenate([[base_val], base_val + np.cumsum(vals[:-1])])
    colors = ["#d73027" if v > 0 else "#4575b4" for v in vals]

    fig, ax = plt.subplots(figsize=(12, 7))
    bars = ax.barh(range(top_n), vals, left=starts, color=colors,
                   edgecolor="white", linewidth=0.5, height=0.72)
    ax.axvline(base_val, color="grey", linestyle="--", linewidth=1, alpha=0.6,
               label=f"Base value = {base_val:.3f}")
    ax.set_yticks(range(top_n))
    ax.set_yticklabels(
        [f"{f}  [val={x_row[order[i]]:.2f}]" for i, f in enumerate(feats)],
        fontsize=8)
    ax.invert_yaxis()
    ax.set_xlabel("SHAP contribution (log-odds)", fontsize=10)
    ax.set_title(title, fontsize=11, fontweight="bold", pad=10)
    for bar, v in zip(bars, vals):
        ha = "left" if v >= 0 else "right"
        offset = max(abs(vals))*0.01
        ax.text(bar.get_x() + bar.get_width() + (offset if v>=0 else -offset),
                bar.get_y() + bar.get_height()/2,
                f"{v:+.3f}", va="center", ha=ha, fontsize=8)
    red_p  = mpatches.Patch(color="#d73027", label="Increases class probability")
    blue_p = mpatches.Patch(color="#4575b4", label="Decreases class probability")
    ax.legend(handles=[red_p, blue_p], fontsize=9, loc="lower right")
    ax.grid(axis="x", linestyle="--", alpha=0.3)
    plt.tight_layout()
    plt.savefig(filename, dpi=150, bbox_inches="tight"); plt.close()
    print(f"  Saved: {filename}")

# ── 6. Per-class feature heatmap ─────────────────────────
def plot_class_heatmap(sv_raw, feat_cols, le_classes, top_n=15):
    sv_stack = np.stack(sv_raw, axis=2)        # (N, F, C)
    mean_abs = np.abs(sv_stack).mean(axis=0)   # (F, C)
    top_idx  = np.argsort(mean_abs.max(axis=1))[::-1][:top_n]
    data = pd.DataFrame(mean_abs[top_idx, :],
                        index=[feat_cols[i] for i in top_idx],
                        columns=le_classes)
    fig, ax = plt.subplots(figsize=(10, 8))
    sns.heatmap(data, cmap="YlOrRd", ax=ax, annot=True, fmt=".3f",
                linewidths=0.3, cbar_kws={"label": "Mean |SHAP| (log-odds)"})
    ax.set_title(f"SHAP Feature Impact — Top {top_n} Features x Classes",
                 fontsize=12, fontweight="bold")
    ax.set_xlabel("Class", fontsize=10); ax.set_ylabel("Feature", fontsize=10)
    plt.xticks(rotation=30, ha="right", fontsize=9); plt.yticks(fontsize=8)
    plt.tight_layout()
    out = os.path.join(SHAP_DIR, "shap_class_heatmap.png")
    plt.savefig(out, dpi=150, bbox_inches="tight"); plt.close()
    print(f"  Saved: {out}")

# ── Main ─────────────────────────────────────────────────
def main():
    print("=" * 60)
    print("  Phase 3 - SHAP Explainability")
    print("=" * 60)
    print("\n[Assumption] XGBoost + TreeExplainer (tree_path_dependent, raw).\n")

    # 1. Load
    print("[1] Loading artifacts ...")
    model, X, y, labels, feat_cols, le_classes = load_artifacts()
    print(f"  Classes: {le_classes}")

    # 2. SHAP values
    print("\n[2] Building SHAP explainer & computing values ...")
    explainer, sv_raw, X_sub, sub_idx = build_explainer(model, X, feat_cols)
    y_sub   = y[sub_idx]
    lbl_sub = labels[sub_idx]
    y_pred  = model.predict(X_sub)

    # 3. Global bar
    print("\n[3] Global SHAP bar summary ...")
    top5 = plot_summary_bar(sv_raw, feat_cols, le_classes)

    # 4. Beeswarm per class
    print("\n[4] Per-class beeswarm plots ...")
    plot_beeswarm_per_class(sv_raw, X_sub, feat_cols, le_classes)

    # 5 & 6. Local waterfall: one attack + one BENIGN
    sv_stack  = np.stack(sv_raw, axis=2)   # (N, F, C)
    base_vals = explainer.expected_value    # list[float] len=n_classes

    dos_cls = le_classes.index("DoS")
    ben_cls = le_classes.index("BENIGN")

    print("\n[5] Local waterfall — DoS attack sample ...")
    atk_idx = find_sample(y_sub, y_pred, dos_cls, correct=True)
    if atk_idx is not None:
        tl = lbl_sub[atk_idx]; pl = le_classes[y_pred[atk_idx]]
        print(f"  Sample idx={atk_idx}  true={tl}  pred={pl}")
        bv = base_vals[dos_cls] if hasattr(base_vals, "__len__") else base_vals
        plot_waterfall_local(
            sv_stack[atk_idx, :, dos_cls], X_sub[atk_idx], bv, feat_cols,
            f"SHAP Waterfall — DoS Attack  (true={tl} | pred={pl})",
            os.path.join(SHAP_DIR, "shap_waterfall_attack.png"))
    else:
        print("  DoS sample not found in subset — skipping.")

    print("\n[6] Local waterfall — BENIGN sample ...")
    ben_idx = find_sample(y_sub, y_pred, ben_cls, correct=True)
    if ben_idx is not None:
        tl = lbl_sub[ben_idx]; pl = le_classes[y_pred[ben_idx]]
        print(f"  Sample idx={ben_idx}  true={tl}  pred={pl}")
        bv = base_vals[ben_cls] if hasattr(base_vals, "__len__") else base_vals
        plot_waterfall_local(
            sv_stack[ben_idx, :, ben_cls], X_sub[ben_idx], bv, feat_cols,
            f"SHAP Waterfall — BENIGN Traffic  (true={tl} | pred={pl})",
            os.path.join(SHAP_DIR, "shap_waterfall_benign.png"))
    else:
        print("  BENIGN sample not found in subset — skipping.")

    # 7. Class heatmap
    print("\n[7] Per-class SHAP heatmap ...")
    plot_class_heatmap(sv_raw, feat_cols, le_classes)

    print("\n" + "=" * 60)
    print("  Phase 3 Complete!")
    print(f"  Plots saved to : {SHAP_DIR}")
    print(f"  Top 5 features : {top5}")
    print("=" * 60)
    return top5

if __name__ == "__main__":
    main()
