# Agentic AI-Powered Intrusion Detection & Autonomous Incident Response System

## Project Structure

```
TY_EDI/
├── data/                   # Raw and processed datasets
├── notebooks/              # Jupyter notebooks for exploration
├── src/                    # Python source modules
│   ├── verify_env.py       # Phase 0: environment check
│   ├── preprocess.py       # Phase 1: data cleaning & EDA
│   ├── train_models.py     # Phase 2: ensemble ML training
│   ├── explain_shap.py     # Phase 3: SHAP explainability
│   ├── mitre_mapping.json  # Phase 4: MITRE ATT&CK map
│   └── mitre_lookup.py     # Phase 4: lookup function
├── models/                 # Saved trained models (.pkl)
├── outputs/
│   ├── eda/                # EDA charts
│   ├── model_eval/         # Confusion matrices & metrics
│   └── shap/               # SHAP plots
├── venv/                   # Python virtual environment
├── progress_log.md         # Phase-by-phase progress log
└── README.md               # This file
```

## Phases (Mid-Semester Scope: 0–4)

| Phase | Description | Status |
|-------|-------------|--------|
| 0 | Environment Setup | ✅ Done |
| 1 | Data Collection & Preprocessing | ✅ Done |
| 2 | Ensemble ML Model | ✅ Done |
| 3 | SHAP Explainability | ✅ Done |
| 4 | MITRE ATT&CK Mapping | ✅ Done |

## Dataset
CICIDS2017 — Canadian Institute for Cybersecurity Intrusion Detection Evaluation Dataset 2017
