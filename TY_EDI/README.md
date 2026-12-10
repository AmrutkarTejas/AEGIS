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

## Dashboard detection

The dashboard serves the LSNM2024 v2 LightGBM packet-and-context classifier. The sampler draws from the 48,003 within-capture test packets in `data/lsnm2024_v2/original_test_context.npz`. Inference uses `models/lsnm2024_original_test/lightgbm.txt` and the feature order and class metadata in `outputs/lsnm2024_original_test/metrics.json`.

On a fresh checkout, create a Python virtual environment and install `lightgbm`, `numpy`, and `psutil`. Run `npm ci` from `frontend` to install the dashboard dependencies.

Start the backend with `.\venv\Scripts\python.exe src/api.py`. In a separate terminal, run `npm run dev` from `frontend`, then open the Vite URL. **Detection** shows model results, feature contributions, and response guidance for recorded test packets. **Model evaluation** shows LightGBM scores on the within-capture benchmark and the separate CSV holdout benchmark.

The prepared feature samples are derived from LSNM2024 v2 by Qasem Abu Al-Haija, Zaid Masoud, Assim Yasin, Karam Alesawi, and Yousef Alkarnawi (2025). The source dataset is available under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) from the [authors’ Mendeley Data release](https://doi.org/10.17632/7pzyfvv9jn.2).

The earlier CICIDS2017-style training and evaluation scripts remain available separately from dashboard inference.
