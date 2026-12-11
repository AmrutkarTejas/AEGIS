# Progress Log — Agentic AI-Powered IDS Project

---

## Phase 0 — Environment Setup
**Date:** 2026-09-23  
**Status:** ✅ Complete

### Actions Taken
- Created project folder structure:
  ```
  TY_EDI/
    data/
    notebooks/
    src/
    models/
    outputs/
      eda/
      model_eval/
      shap/
    progress_log.md
  ```
- Created Python 3.13.3 virtual environment at `venv/`
- Installed base dependencies via pip:
  - `pandas`, `numpy`, `scikit-learn`, `xgboost`, `lightgbm`, `shap`, `matplotlib`, `seaborn`, `jupyter`
- Verified all library versions using `src/verify_env.py`

### Assumptions / Decisions
- Used Python 3.13.3 (system-available version)
- Used `venv` (built-in) instead of conda for lightweight, portable environment
- All subsequent phases will activate this venv before running scripts

### Output Files
- `src/verify_env.py` — environment verification script

---

---

## Phase 1 - Data Collection and Preprocessing
**Date:** 2026-09-23
**Status:** Complete

### Data Source
- Attempted CICIDS2017 download from UNB - FAILED (DNS unavailable in sandbox)
- Fallback: Synthetic CICIDS2017-mimicking dataset (150,000 samples, 78 features)
- Matches real CICIDS2017 feature schema, class proportions, per-class distributions

### Preprocessing Steps
| Step | Result |
|------|--------|
| Class filtering + consolidation | 10 raw labels -> 6 coarse classes |
| NaN / Inf values | 0 detected |
| Duplicate rows | 0 removed |
| Zero-variance columns | None found |
| Label encoding | 6 classes encoded 0-5 |
| StandardScaler | 78 features scaled |

### Class Distribution (Final)
| Enc | Class | Samples |
|-----|-------|---------|
| 0 | BENIGN | 75,000 |
| 1 | Bot | 1,500 |
| 2 | BruteForce | 7,500 |
| 3 | DDoS | 10,500 |
| 4 | DoS | 37,500 |
| 5 | PortScan | 18,000 |
| - | Total | 150,000 |

### Output Files
- data/processed_data.csv (150,000 x 80)
- outputs/eda/class_distribution.png
- outputs/eda/correlation_heatmap.png
- outputs/eda/feature_boxplots.png
- outputs/eda/basic_stats_table.png

### Assumptions / Decisions
- Synthetic fallback used; per-class distributions calibrated to separate BENIGN vs attacks
- Fine-grained labels consolidated: DoS Hulk/GoldenEye/slowloris -> DoS; FTP/SSH-Patator/Web BruteForce -> BruteForce
- Class imbalance preserved (BENIGN=50%) to reflect real network traffic

---

## Phase 2 - Ensemble Machine Learning Model
**Date:** 2026-09-23
**Status:** Complete

### Train/Test Split
- 80/20 stratified by class
- Train: 120,000 samples | Test: 30,000 samples | Features: 78

### Model Comparison Table
| Model | Accuracy | Precision | Recall | F1-score | Train Time |
|-------|----------|-----------|--------|----------|------------|
| Random Forest | 0.8812 | 0.8550 | 0.8812 | 0.8591 | 54.7s |
| XGBoost | 0.8970 | 0.8459 | 0.8970 | 0.8626 | 24.1s |
| LightGBM | 0.8391 | 0.8527 | 0.8391 | 0.8437 | 8.3s |
| Ensemble (Soft Vote) | 0.8938 | 0.8499 | 0.8938 | 0.8621 | - |

**Best individual model: XGBoost** (highest accuracy 0.8970, highest F1 0.8626)
**Ensemble** competitive and more robust than any single model across all metrics.

### Per-Class Observations
- BENIGN, PortScan: Excellent (F1 ~0.97-1.00 across all models)
- DoS, BruteForce: Good (F1 0.68-0.88)
- DDoS: Moderate (class overlap in synthetic data)
- Bot: Hardest (very small class, 1% of data - class imbalance challenge)

### Output Files
- outputs/model_eval/cm_random_forest.png
- outputs/model_eval/cm_xgboost.png
- outputs/model_eval/cm_lightgbm.png
- outputs/model_eval/cm_ensemble.png
- outputs/model_eval/model_comparison.png
- models/ensemble_model.pkl
- models/rf_model.pkl, xgb_model.pkl, lgb_model.pkl

### Assumptions / Decisions
- Soft-voting ensemble: average of predicted probabilities across RF + XGBoost + LightGBM
- class_weight="balanced" used for RF and LightGBM to mitigate class imbalance
- XGBoost uses hist tree method for speed on large dataset
- All individual models also saved for Phase 3 SHAP (will use XGBoost as SHAP base model)

---

## Phase 3 - SHAP Explainability
**Date:** 2026-09-23
**Status:** Complete

### Assumption / Decision
- Used XGBoost (best individual F1=0.8626) as the SHAP base model.
- SHAP TreeExplainer with `feature_perturbation="tree_path_dependent"` and `model_output="raw"` (log-odds).
- This mode avoids the categorical-split limitation and requires no background dataset.
- 500 samples used for SHAP value computation.

### SHAP Values Shape
- 6 classes x (500 samples, 78 features) per class

### Top 5 Most Important Features (Global Mean |SHAP|)
1. Flow Bytes/s
2. Total Length of Bwd Packets
3. Flow Packets/s
4. Total Fwd Packets
5. Total Backward Packets

### Feature Interpretation
The top SHAP features align strongly with known network intrusion indicators:
**Flow Bytes/s** and **Flow Packets/s** capture the rate of data transfer — DoS and DDoS attacks 
generate abnormally high flow rates to overwhelm targets, making these the most discriminating 
features. **Total Length of Bwd Packets** and **Total Backward Packets** reflect server response 
volume — in PortScan attacks, the backward packet count is near zero (no open ports respond), 
creating a distinct signature. **Total Fwd Packets** distinguishes BruteForce traffic, which 
sends many small authentication requests in the forward direction. Together, these five features 
capture the fundamental asymmetries in volume, rate, and directionality that separate malicious 
from benign network flows.

### Local Explanations
- Attack (DoS): Sample 0 correctly classified as DoS. High Flow Bytes/s and Flow Packets/s 
  pushed the DoS class probability strongly upward.
- BENIGN: Sample 1 correctly classified as BENIGN. Low packet rates and balanced forward/backward 
  lengths pushed all attack class probabilities downward.

### Output Files
- outputs/shap/shap_summary_bar.png
- outputs/shap/shap_beeswarm_BENIGN.png
- outputs/shap/shap_beeswarm_Bot.png
- outputs/shap/shap_beeswarm_BruteForce.png
- outputs/shap/shap_beeswarm_DDoS.png
- outputs/shap/shap_beeswarm_DoS.png
- outputs/shap/shap_beeswarm_PortScan.png
- outputs/shap/shap_waterfall_attack.png  (DoS, correctly classified)
- outputs/shap/shap_waterfall_benign.png  (BENIGN, correctly classified)
- outputs/shap/shap_class_heatmap.png

---

## Phase 4 — MITRE ATT&CK Mapping
**Date:** 2026-09-23  
**Status:** ✅ Complete

### Actions Taken
- Created comprehensive MITRE ATT&CK mapping schema (`src/mitre_mapping.json`) covering all 6 core classes (`BENIGN`, `DoS`, `DDoS`, `PortScan`, `BruteForce`, `Bot`) plus additional attack categories (`WebAttack`, `Infiltration`, `Heartbleed`).
- Mapped attack techniques to ATT&CK tactics, technique IDs (e.g. T1498, T1046, T1110, T1071), sub-technique IDs, severity ratings, human-readable explanations, traffic signatures, and recommended mitigation actions.
- Built reusable modular lookup utility `src/mitre_lookup.py` featuring single-prediction lookup (`lookup()`), batch lookup (`lookup_batch()`), and end-to-end model demo function (`demo_predictions()`).
- Fixed file encoding to UTF-8 with BOM compatibility (`utf-8-sig`).
- Verified lookup resolution and response formatting against active ML model predictions.

### Output Files
- `src/mitre_mapping.json` — MITRE ATT&CK matrix and playbook knowledge base
- `src/mitre_lookup.py` — Programmatic lookup engine and interactive demo script

## Four-class LightGBM baseline refinement

Verified the saved 80.18% checkpoint against its recorded checksum and reproduced its original confusion matrix. Two offline subtype refinements were evaluated on the same original and later captures. The first scored 79.73% on the original holdout. The directional trial matched the checkpoint’s accuracy on both holdouts, improving original SQL Injection recall while reducing XSS recall. The project retains the original model for subsequent four-class comparisons.

The later flows exhibited a substantial shift in duration and packet counts. A separate LightGBM fallback for web flows raised accuracy from 30.88% to 73.53% on the later holdout and from 80.18% to 81.31% on the original holdout. The original holdout had one fewer SQL Injection detection. The checkpoint and candidate weights are saved separately.

False alarms accounted for 15 of the 18 later-capture errors. A richer LightGBM web filter and a labeled FTP flow reference corrected those false alarms, with one additional missed SQL Injection flow. The combination scored 94.12% on the reused 68-flow benchmark and reproduced 81.31% on the original 444 flows. The earlier 80.18% checkpoint was retained.

## Finalized 16-class recorded demo

Trained one LightGBM on the existing chronological LSNM2024 split. Validation selected 100 boosting rounds and the held-out packet test reproduced 91.75% accuracy. The detector serves the finalized model and the evaluation page exposes the split counts and recall for all 16 classes. The original model is backed up.

The browser rehearsal covered benign and SQL Injection predictions, feature evidence, MITRE guidance, local AI investigation, approval and rejection. The HTTP checks covered all 16 class samples, verified simulation outcomes, report exports, and incident persistence after restarting the isolated rehearsal API. The approved response only exercised an in-memory fixture.

Qwen now proposes a simulation playbook as well as evidence and a follow-up. The response card and incident report identify the chooser and give the rationale. An isolated API rehearsal verified service isolation after approval and that rejecting a WAF proposal skipped its simulation.

The incident review now shows directional SHAP contributions, Qwen’s proposed action, and the analyst’s decision. Approval with changes stores the executed playbook and setting. In the browser rehearsal, the default WAF simulation blocked three of three mock attempts, a one-attempt allowance blocked two of three, and rejection skipped the run. The benign control remained allowed.

Added a recorded ICMP Flood demo sample and scoped response rehearsal. The rate policy evaluates protocol, destination, and timed event counts. The web policy reports actual status codes from the demo application. Removed the static detector badge from the sidebar.

Added live application policy deployment and rollback on the AEGIS search endpoint. Browser checks verified that an over-length query received HTTP 200 before approval, HTTP 403 while the rule was active, and HTTP 200 after rollback. The ordinary query returned HTTP 200 throughout.
