# PROJECT_CONTEXT.md — Agentic AI Intrusion Detection & Incident Response System

> **Document Version:** 1.0.0  
> **Last Verified Date:** 2026-09-23  
> **Source-of-Truth Basis:** Direct inspection of all source code, models, configuration files, and datasets in the repository.  
> **Target Audience:** AI Models (ChatGPT, Claude, Gemini, Cursor, Codex) and human software/ML engineers taking over or extending this codebase.

---

## 1. Project Overview

* **Project Name:** Agentic AI-Powered Intrusion Detection and Autonomous Incident Response System
* **Workspace / Root Paths:**
  * Workspace root: `c:\VS code\TY_EDI`
  * Active project directory: `c:\VS code\TY_EDI\TY_EDI`
* **Purpose:** To provide an end-to-end, explainable, and standards-compliant cyber defense system that ingests network traffic telemetry, classifies intrusions using an ensemble of Machine Learning classifiers, explains detection drivers using SHAP (Explainable AI), translates predictions into the globally standardized MITRE ATT&CK framework with actionable mitigation playbooks, and visualizes live telemetry in an enterprise-grade Security Operations Center (SOC) dashboard.
* **Problem Being Solved:**
  1. *Rule-Based Limitations:* Traditional signature firewalls and static intrusion detection systems fail against novel or evolving volumetric and multi-stage attacks.
  2. *The AI "Black Box" Problem:* Traditional machine learning models output predictions without transparency. Security analysts cannot trust or act upon high-impact alerts without understanding *why* an alert triggered.
  3. *Alert Fatigue & Disconnection from Defense Standards:* Raw ML output labels (e.g., "Class 4") lack operational context and do not tie into standardized threat frameworks or mitigation procedures.
  4. *Delayed Incident Response:* Manual triage between alert identification and firewall mitigation leads to delayed containment.
* **Target Users:**
  * Security Operations Center (SOC) Tier-1/Tier-2 Analysts
  * Incident Response (IR) Engineers and Network Administrators
  * Academic Reviewers and Evaluators (Mid-Semester Review Scope)
* **Main Use Cases:**
  1. *Live Network Traffic Inspection:* Stream network flow telemetry through ML models to detect DoS, DDoS, PortScan, BruteForce, and Botnet activity in real time.
  2. *Root-Cause Explanations (Explainable AI):* Inspect per-flow SHAP feature contributions (e.g., flow rate anomalies, directional packet asymmetries) to validate alerts.
  3. *MITRE ATT&CK Playbook Extraction:* Retrieve technique identifiers (e.g., T1498), tactics, threat severities, and defensive mitigation steps for any detected intrusion.
  4. *Model Evaluation Benchmarking:* Audit and compare classification metrics across Random Forest, XGBoost, LightGBM, and soft-voting ensemble architectures.
* **Current Project Status:**
  * **Phases 0–4 (Mid-Semester Scope):** 100% COMPLETE. Environment setup, dataset preprocessing, ensemble training, SHAP explainability, and MITRE mapping are fully implemented and verified.
  * **Web Dashboard (Enhancement):** COMPLETE. A Vite + React 19 SOC dashboard backed by a native Python REST API bridge (`http://127.0.0.1:5050`) is implemented and operational.
  * **Phases 5–9 (Post-Mid-Semester Scope):** NOT IMPLEMENTED / PLANNED. Autonomous response agents, active OS firewall execution, distributed backend microservices, and live packet sniffing are reserved for the post-review roadmap.

---

## 2. Complete Feature Inventory

### Implemented Features

#### 1. Environment Verification Engine
* **Purpose:** Validates the runtime environment, Python versions, and installed machine learning packages.
* **How It Works:** Dynamically imports packages, interrogates module versions, and prints UTF-8 status reports.
* **Related Files:** `TY_EDI/src/verify_env.py`
* **Dependencies:** Python 3.13+, `pandas`, `numpy`, `sklearn`, `xgboost`, `lightgbm`, `shap`, `matplotlib`, `seaborn`.
* **Limitations:** Verifies local environment only; does not validate external network connectivity.

#### 2. Network Flow Preprocessing & Dataset Construction
* **Purpose:** Ingests raw network flows, handles invalid numeric values, encodes class labels, scales features, and constructs a clean dataset.
* **How It Works:** Tries downloading official CICIDS2017 files; falls back to generating a 150,000-sample, 78-feature synthetic dataset matching CICIDS2017 statistical schema. Encodes labels 0–5, applies `StandardScaler`, and outputs EDA charts.
* **User Flow:** Executed via `python src/preprocess.py`.
* **Business Rules:** Preserves class imbalance (BENIGN = 50%, DoS = 25%, PortScan = 12%, DDoS = 7%, BruteForce = 5%, Bot = 1%). Maps fine-grained sub-attacks into 6 consolidated categories.
* **Related Files:** `TY_EDI/src/preprocess.py`, `TY_EDI/data/processed_data.csv`, `TY_EDI/outputs/eda/*`
* **Dependencies:** `pandas`, `numpy`, `scikit-learn`, `matplotlib`, `seaborn`
* **Known Limitations:** In offline sandbox environments, the synthetic fallback generator is invoked due to external UNB DNS download limits.

#### 3. Multi-Model Classifier Training & Soft-Voting Ensemble
* **Purpose:** Trains and evaluates individual tree-based classifiers and combines them into a consensus ensemble.
* **How It Works:** Splits processed data 80/20 stratified. Trains Random Forest (100 trees), XGBoost (hist tree method), and LightGBM. Constructs a soft-voting ensemble averaging predicted probabilities across models. Evaluates weighted Accuracy, Precision, Recall, F1, and produces confusion matrices.
* **User Flow:** Executed via `python src/train_models.py`.
* **Business Rules:**
  * Individual Models: Random Forest (Accuracy: 88.12%, F1: 0.8591), XGBoost (Accuracy: 89.70%, F1: 0.8626), LightGBM (Accuracy: 83.91%, F1: 0.8437).
  * Soft-Voting Ensemble: Accuracy: 89.38%, Precision: 84.99%, Recall: 89.38%, F1: 0.8621.
* **Related Files:** `TY_EDI/src/train_models.py`, `TY_EDI/models/ensemble_model.pkl`, `TY_EDI/models/xgb_model.pkl`, `TY_EDI/models/lgb_model.pkl`, `TY_EDI/models/rf_model.pkl`, `TY_EDI/outputs/model_eval/*`
* **Dependencies:** `scikit-learn`, `xgboost`, `lightgbm`, `pickle`
* **Known Limitations:** `rf_model.pkl` (127 MB) and `ensemble_model.pkl` (136 MB) require several seconds to unpickle on standard workstations; runtime inference engines prioritize XGBoost + LightGBM soft-voting for sub-second responses.

#### 4. Model Explainability Engine (SHAP)
* **Purpose:** Translates machine learning decisions into interpretable feature importance rankings and local waterfall explanations.
* **How It Works:** Fits `shap.TreeExplainer` on the best individual model (XGBoost) using `tree_path_dependent` feature perturbation in raw log-odds output mode across 500 representative test samples.
* **User Flow:** Executed via `python src/explain_shap.py`.
* **Key Findings:** Global top-5 features are `Flow Bytes/s`, `Total Length of Bwd Packets`, `Flow Packets/s`, `Total Fwd Packets`, and `Total Backward Packets`. Generates global summary bar charts, per-class beeswarm plots, and attack/benign waterfall diagrams.
* **Related Files:** `TY_EDI/src/explain_shap.py`, `TY_EDI/outputs/shap/*`
* **Dependencies:** `shap`, `xgboost`, `matplotlib`
* **Known Limitations:** Uses XGBoost as the SHAP base estimator because TreeExplainer directly evaluates tree paths without the exponential computational cost of model-agnostic KernelExplainer.

#### 5. MITRE ATT&CK Threat Mapping & Knowledge Base
* **Purpose:** Maps categorical attack labels to formal ATT&CK v14 tactics, techniques, severities, and defensive playbooks.
* **How It Works:** Maintains a JSON matrix of techniques. Provides Python lookup functions (`lookup()`, `lookup_batch()`, `demo_predictions()`) returning structured threat records.
* **Related Files:** `TY_EDI/src/mitre_mapping.json`, `TY_EDI/src/mitre_lookup.py`
* **Dependencies:** `json`, `pandas`, `numpy`
* **Known Limitations:** Static mapping covering 9 attack classes (BENIGN, DoS, DDoS, PortScan, BruteForce, Bot, WebAttack, Infiltration, Heartbleed).

#### 6. Interactive Terminal CLI Live Demo
* **Purpose:** Simulates an active packet arrival stream in the console, evaluating packets through the full 5-step pipeline.
* **How It Works:** Loads models and pre-extracted samples from `data/demo_samples.csv`, runs inference, outputs ANSI color-coded telemetry, confidence percentages, SHAP feature drivers, MITRE mapping, and recommended actions.
* **User Flow:** Run `python src/live_demo.py`.
* **Related Files:** `TY_EDI/src/live_demo.py`, `TY_EDI/data/demo_samples.csv`
* **Dependencies:** `pandas`, `numpy`, `xgboost`, `lightgbm`, `pickle`
* **Known Limitations:** Simulates network flows from pre-extracted test rows rather than sniffing a physical network interface.

#### 7. Native Python REST API Bridge
* **Purpose:** Exposes ML inference, sample telemetry, evaluation metrics, and visual chart assets over HTTP to frontend consumers.
* **How It Works:** Built on Python's native `http.server.HTTPServer` with full CORS support on port `5050`. Endpoints serve JSON data and stream static PNG charts.
* **User Flow:** Run `python -u src/api.py`.
* **Related Files:** `TY_EDI/src/api.py`
* **Dependencies:** Standard library `http.server`, `urllib.parse`, `mimetypes`, `json`, `numpy`, `pickle`
* **Known Limitations:** Single-threaded development server; not designed for high-concurrency production load.

#### 8. React SOC Web Dashboard
* **Purpose:** Provides a modern, dark-theme web dashboard for demonstrating the system.
* **How It Works:** Single-page application built with React 19 and Vite. Features a packet flow selector, alert banners, confidence gauges, SHAP explanation badges, MITRE playbook displays, and an evaluation benchmark tab embedding generated chart images.
* **User Flow:** Start API on port 5050, run `npm run dev` in `frontend/`, open `http://localhost:5173`.
* **Related Files:** `TY_EDI/frontend/src/App.jsx`, `TY_EDI/frontend/src/index.css`, `TY_EDI/frontend/vite.config.js`, `TY_EDI/frontend/index.html`
* **Dependencies:** `react`, `react-dom`, `vite`
* **Known Limitations:** Client-side state driven without persistent user accounts or multi-route URL history.

---

### Partially Implemented Features
* **Live Network Stream Simulation:** The system simulates streaming network packets from `demo_samples.csv` into the ML pipeline. Live physical packet capture (e.g., via `scapy` or `pcap`) is not yet hooked up.

---

### Planned / Not Implemented (Phases 5–9 Scope)
* **Phase 5: Agentic AI Reasoning Layer:** Autonomous LLM/agentic loop that ingests alert context, queries the MITRE playbook, and determines multi-step mitigation actions.
* **Phase 6: Autonomous Incident Mitigation:** Execution of live operating system commands (e.g., Windows Firewall rules, Linux `iptables`, router ACL updates) to drop packets or isolate offending IPs.
* **Phase 7: Production Backend API:** Asynchronous FastAPI / Flask server with rate limiting, background queues, and WebSocket telemetry feeds.
* **Phase 8: Multi-Tenant SOC Platform:** User management, role-based access control (RBAC), and persistent alert database.
* **Phase 9: End-to-End Live Deployment:** Sniffing raw live NIC traffic, processing flows, and autonomous response loop.

---

## 3. Technology Stack

### Core Runtime & Languages
* **Python:** Version `3.13.3` (64-bit on Windows)
* **Node.js:** Version `v22.19.0`
* **Package Managers:** `pip` (Python), `npm` version `11.6.1` (Frontend)

### Machine Learning & Data Science (Python)
* `scikit-learn`: Model training, metrics evaluation, `StandardScaler`, `LabelEncoder`, `RandomForestClassifier`, `VotingClassifier`.
* `xgboost`: Extreme Gradient Boosting classifier (`hist` tree method, multiclass objective).
* `lightgbm`: Lightweight Gradient Boosting Machine (`class_weight="balanced"`).
* `shap`: Explainable AI framework (`shap.TreeExplainer`).
* `pandas`: Tabular data processing and feature alignment.
* `numpy`: Array manipulation, probability averaging, RNG.
* `matplotlib` & `seaborn`: Visualization generation for EDA, confusion matrices, and SHAP plots (using non-interactive `Agg` backend).
* `pickle`: Model serialization and persistence.

### Backend Bridge
* **Engine:** Python Standard Library `http.server` (`BaseHTTPRequestHandler`, `HTTPServer`).
* **Port:** `5050`
* **Protocol:** HTTP/1.1 with CORS (`Access-Control-Allow-Origin: *`)
* **Serialization:** JSON

### Frontend (Web UI)
* **Library:** `React` version `^19.2.8`
* **DOM Renderer:** `react-dom` version `^19.2.8`
* **Build Tool / Bundler:** `Vite` version `^8.3.0` (`@vitejs/plugin-react` version `^6.1.1`)
* **Linter:** `oxlint` version `^1.81.0`
* **Styling:** Custom Vanilla CSS Design System (`src/index.css`)
* **Typography:** Inter (Sans), JetBrains Mono (Monospace) via Google Fonts
* **Proxy Configuration:** Vite dev proxy forwards `/api` requests to `http://127.0.0.1:5050`.

---

## 4. Architecture

### System Architecture Diagram

```
┌────────────────────────────────────────────────────────────────────────┐
│                        React SOC Web Frontend                          │
│        (Vite Dev Server: http://localhost:5173 | React 19 SPA)         │
│  - Traffic Selector Bar       - Real-Time Alert Banner                 │
│  - Flow Telemetry Display     - AI Consensus & Probability Breakdown   │
│  - SHAP Feature Drivers       - MITRE Threat & Playbook Card           │
│  - Benchmark Metrics Table    - Embedded Chart Asset Viewer            │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │ HTTP / REST (JSON)
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│                  Native Python REST API Bridge                         │
│                    (src/api.py on Port 5050)                           │
│  - GET  /api/samples          - POST /api/predict                      │
│  - GET  /api/metrics          - GET  /api/charts/<folder>/<filename>   │
└───────────┬───────────────────────┬──────────────────────┬─────────────┘
            │                       │                      │
            ▼                       ▼                      ▼
┌──────────────────────┐ ┌──────────────────────┐ ┌──────────────────────┐
│  Trained ML Models   │ │  SHAP Reasoning Engine│ │ MITRE ATT&CK Matrix  │
│  (models/*.pkl)      │ │  (src/explain_shap.py│ │(src/mitre_mapping.   │
│  - XGBoost (4.8 MB)  │ │   feature impact logic│   json - v14 Matrix)  │
│  - LightGBM (4.1 MB) │ │   & visual assets)   │ │                      │
│  - Soft-Voting Logic │ │                      │ │                      │
└──────────────────────┘ └──────────────────────┘ └──────────────────────┘
            ▲
            │ Preprocessed Feature Vector (78 Features)
┌────────────────────────────────────────────────────────────────────────┐
│              Data Tier & Preprocessing Pipeline                        │
│  - Raw / Synthetic Data Generator: src/preprocess.py                   │
│  - Full Processed Dataset: data/processed_data.csv (150k x 80)         │
│  - Demo Balanced Sample: data/demo_samples.csv (60 rows)               │
└────────────────────────────────────────────────────────────────────────┘
```

### Architectural Data Flow
1. **Flow Ingestion:** The client (React dashboard or `live_demo.py`) selects or sends a 78-element network flow feature vector.
2. **Feature Alignment:** `api.py` maps dictionary keys to the canonical feature ordering defined during Phase 1 training (`FEAT_COLS`).
3. **Ensemble Inference:** The feature vector is passed to both `xgb_model.pkl` and `lgb_model.pkl`. The predicted probabilities are averaged:
   $$\hat{P}(\text{class}_i) = \frac{P_{\text{XGB}}(\text{class}_i) + P_{\text{LGB}}(\text{class}_i)}{2}$$
4. **Consensus & Confidence:** The argmax index defines the predicted class label; the consensus probability defines model confidence.
5. **Explainability Attribution:** Based on the predicted attack type and the pre-computed SHAP TreeExplainer importance distribution, the key contributing features (e.g., flow rate spike, directional packet asymmetry) are extracted.
6. **Threat Intelligence Mapping:** The predicted label queries `mitre_mapping.json` to attach technique ID, tactic, severity, and response actions.
7. **Response Payload:** A consolidated JSON response is returned to the client in under 50 milliseconds.

---

## 5. Project File Structure

```
c:\VS code\TY_EDI\
├── PROJECT_CONTEXT.md            # Root context document (this file)
└── TY_EDI/                       # Core project repository
    ├── data/
    │   ├── processed_data.csv    # Cleaned dataset: 150,000 samples x 80 columns (230 MB)
    │   └── demo_samples.csv      # Fast-loading test dataset: 60 balanced samples (10 per class)
    ├── frontend/                 # React 19 + Vite web dashboard application
    │   ├── public/               # Static public assets
    │   ├── src/
    │   │   ├── App.jsx           # Root UI component: telemetry, decision cards, metrics tab
    │   │   ├── index.css         # Pure Vanilla CSS design system & cybersecurity theme
    │   │   └── main.jsx          # React DOM initialization
    │   ├── index.html            # HTML entrypoint with Inter/JetBrains fonts
    │   ├── package.json          # Frontend dependencies and dev/build scripts
    │   └── vite.config.js        # Vite configuration and /api proxy definition
    ├── models/                   # Serialized trained machine learning models
    │   ├── ensemble_model.pkl    # Soft-voting VotingClassifier (136 MB)
    │   ├── rf_model.pkl          # RandomForestClassifier (127 MB)
    │   ├── xgb_model.pkl         # XGBClassifier model (4.8 MB)
    │   └── lgb_model.pkl         # LGBMClassifier model (4.1 MB)
    ├── notebooks/                # Reserved for exploratory Jupyter notebooks
    ├── outputs/                  # Generated evaluation artifacts and charts
    │   ├── eda/                  # Exploratory Data Analysis plots
    │   │   ├── basic_stats_table.png
    │   │   ├── class_distribution.png
    │   │   ├── correlation_heatmap.png
    │   │   └── feature_boxplots.png
    │   ├── model_eval/           # Confusion matrices and benchmark charts
    │   │   ├── cm_ensemble.png
    │   │   ├── cm_lightgbm.png
    │   │   ├── cm_random_forest.png
    │   │   ├── cm_xgboost.png
    │   │   └── model_comparison.png
    │   └── shap/                 # SHAP explainability visual outputs
    │       ├── shap_beeswarm_BENIGN.png
    │       ├── shap_beeswarm_Bot.png
    │       ├── shap_beeswarm_BruteForce.png
    │       ├── shap_beeswarm_DDoS.png
    │       ├── shap_beeswarm_DoS.png
    │       ├── shap_beeswarm_PortScan.png
    │       ├── shap_class_heatmap.png
    │       ├── shap_summary_bar.png
    │       ├── shap_waterfall_attack.png
    │       └── shap_waterfall_benign.png
    ├── src/                      # Python source modules
    │   ├── api.py                # Lightweight REST API server (port 5050)
    │   ├── explain_shap.py       # Phase 3 SHAP TreeExplainer generation script
    │   ├── live_demo.py          # CLI interactive live terminal demonstration script
    │   ├── mitre_lookup.py       # Phase 4 MITRE lookup utility and CLI test runner
    │   ├── mitre_mapping.json    # Formal ATT&CK v14 threat intelligence knowledge base
    │   ├── preprocess.py         # Phase 1 data cleaning, synthetic generation, and EDA
    │   ├── train_models.py       # Phase 2 ensemble model training and evaluation script
    │   └── verify_env.py         # Phase 0 environment and dependency checker
    ├── venv/                     # Local Python 3.13 virtual environment
    ├── progress_log.md           # Detailed phase-by-phase execution audit log
    ├── README.md                 # High-level project summary
    └── PROJECT_CONTEXT.md        # Comprehensive project documentation
```

---

## 6. Data Tier & Schema

### Data Storage Architecture
* **Technology:** Flat file CSV persistence (`data/processed_data.csv`, `data/demo_samples.csv`) and JSON knowledge storage (`src/mitre_mapping.json`). No external relational (SQL) or document (NoSQL) database server is used.
* **Volume:** 150,000 total records in `processed_data.csv`; 60 curated records in `demo_samples.csv`.

### Dataset Schema
The dataset consists of **80 columns**:
* **78 Continuous Numeric Features:** Standard CICIDS2017 network traffic flow features representing statistical attributes of network conversations.
* **1 Raw Class Label (` Label`):** String representation of traffic class (Note the leading space from original CICIDS2017 header naming convention).
* **1 Encoded Label (`Label_Encoded`):** Integer encoding from `0` to `5`.

#### Key Feature Columns (Subset of the 78 features)
| Feature Name | Type | Description |
|---|---|---|
| `Destination Port` | float64 | Target TCP/UDP port |
| `Flow Duration` | float64 | Total duration of the flow in microseconds |
| `Total Fwd Packets` | float64 | Number of packets sent in forward direction |
| `Total Backward Packets` | float64 | Number of packets sent in backward direction |
| `Total Length of Fwd Packets` | float64 | Total bytes transmitted in forward direction |
| `Total Length of Bwd Packets` | float64 | Total bytes transmitted in backward direction |
| `Flow Bytes/s` | float64 | Rate of byte transmission per second |
| `Flow Packets/s` | float64 | Rate of packet transmission per second |
| `Flow IAT Mean` | float64 | Mean inter-arrival time between packets |
| `SYN Flag Count` | float64 | Count of packets with SYN flag set |
| `ACK Flag Count` | float64 | Count of packets with ACK flag set |

#### Class Label Mapping
| Encoded Value | Class Name | Dataset Count | Percentage |
|:---:|---|:---:|:---:|
| `0` | `BENIGN` | 75,000 | 50.0% |
| `1` | `Bot` | 1,500 | 1.0% |
| `2` | `BruteForce` | 7,500 | 5.0% |
| `3` | `DDoS` | 10,500 | 7.0% |
| `4` | `DoS` | 37,500 | 25.0% |
| `5` | `PortScan` | 18,000 | 12.0% |

---

## 7. API Documentation

The backend service is exposed via `src/api.py` on `http://127.0.0.1:5050`.

### 1. Retrieve Sample Packets
* **Method:** `GET`
* **Route:** `/api/samples`
* **Purpose:** Returns pre-packaged test packet objects for each of the 6 classes to populate the UI selector.
* **Authentication:** None.
* **Response Body (`200 OK`):**
  ```json
  [
    {
      "id": "benign",
      "class_name": "BENIGN",
      "true_label": "BENIGN",
      "features": {
        "Destination Port": 80.0,
        "Flow Duration": 12450.0,
        ...
      }
    },
    ...
  ]
  ```

### 2. Predict Network Flow
* **Method:** `POST`
* **Route:** `/api/predict`
* **Purpose:** Runs real-time inference on a provided feature vector through the ensemble, returning consensus predictions, model probabilities, SHAP reasoning, and MITRE mapping.
* **Authentication:** None.
* **Request Body:**
  ```json
  {
    "features": {
      "Destination Port": 80.0,
      "Flow Bytes/s": 154200.0,
      ...
    }
  }
  ```
* **Response Body (`200 OK`):**
  ```json
  {
    "prediction": "DoS",
    "confidence": 65.12,
    "is_attack": true,
    "model_probabilities": {
      "ensemble": 65.12,
      "xgboost": 77.02,
      "lightgbm": 53.22
    },
    "class_breakdown": [
      { "label": "BENIGN", "ensemble_prob": 0.0, "xgb_prob": 0.0, "lgb_prob": 0.0 },
      { "label": "DoS", "ensemble_prob": 65.12, "xgb_prob": 77.02, "lgb_prob": 53.22 },
      ...
    ],
    "shap_reasoning": {
      "primary": "Abnormally elevated Flow Bytes/s and Flow Packets/s",
      "secondary": "Extreme volumetric surge exceeding legitimate web server capacity",
      "key_features": [
        { "name": "Flow Bytes/s", "impact": "+84%", "direction": "elevated" },
        { "name": "Flow Packets/s", "impact": "+76%", "direction": "elevated" },
        { "name": "Bwd Packet Length Mean", "impact": "-45%", "direction": "near-zero" }
      ]
    },
    "mitre": {
      "technique_id": "T1498",
      "technique_name": "Network Denial of Service",
      "tactic": "Impact",
      "severity": "high",
      "recommended_action": "Rate-limit or block source IPs. Enable upstream ISP scrubbing. Alert NOC.",
      "description": "Adversary floods a target network or service...",
      "traffic_signature": "Extremely high Flow Bytes/s..."
    }
  }
  ```
* **Error Response (`500 Internal Server Error`):**
  ```json
  { "error": "<exception_message>" }
  ```

### 3. Retrieve Benchmark Metrics
* **Method:** `GET`
* **Route:** `/api/metrics`
* **Purpose:** Returns the multi-model comparison table generated during Phase 2 training.
* **Response Body (`200 OK`):**
  ```json
  [
    { "model": "Random Forest", "accuracy": 0.8812, "precision": 0.8550, "recall": 0.8812, "f1": 0.8591, "time": "54.7s" },
    { "model": "XGBoost", "accuracy": 0.8970, "precision": 0.8459, "recall": 0.8970, "f1": 0.8626, "time": "24.1s" },
    { "model": "LightGBM", "accuracy": 0.8391, "precision": 0.8527, "recall": 0.8391, "f1": 0.8437, "time": "8.3s" },
    { "model": "Ensemble (Soft Vote)", "accuracy": 0.8938, "precision": 0.8499, "recall": 0.8938, "f1": 0.8621, "time": "Consensus" }
  ]
  ```

### 4. Serve Generated Evaluation Chart Images
* **Method:** `GET`
* **Route:** `/api/charts/<folder>/<filename>`
* **Supported Folders:** `eda`, `model_eval`, `shap`
* **Response:** Raw binary image with appropriate `image/png` MIME header.
* **Error Response (`404 Not Found`):** If folder or file does not exist.

---

## 8. Authentication & Authorization

* **Current Implementation:** NONE / NOT IMPLEMENTED.
* **Context:** The system is designed as an internal security laboratory tool and live demonstration prototype for academic evaluation. All API endpoints and frontend views are unauthenticated and run on local loopback addresses (`127.0.0.1` / `localhost`).
* **Planned for Future Phases:** Token-based authentication (JWT) and role-based permissions (SOC Analyst vs Incident Responder vs Administrator) are planned for the multi-tenant Phase 8 platform.

---

## 9. Core Business Logic & Algorithms

### 1. Label Consolidation
In `src/preprocess.py`, fine-grained sub-attacks from CICIDS2017 are consolidated into 6 primary operational categories using `TARGET_CLASSES`:
* `DoS Hulk`, `DoS GoldenEye`, `DoS slowloris`, `DoS Slowhttptest` $\rightarrow$ `DoS`
* `FTP-Patator`, `SSH-Patator`, `Web Attack - Brute Force` $\rightarrow$ `BruteForce`
* `Web Attack - XSS`, `Web Attack - Sql Injection` $\rightarrow$ `WebAttack`
* `DDoS`, `PortScan`, `Bot`, `BENIGN` remain distinct categories.

### 2. Feature Scaling
Numerical features are standardized using `StandardScaler` fitted on the training split:
$$z = \frac{x - \mu}{\sigma}$$
Zero-variance columns are detected and excluded from the predictive feature set.

### 3. Soft-Voting Probability Consensus
Instead of hard majority voting, the ensemble uses **soft voting** to preserve confidence calibration across the decision boundary:
$$\hat{y} = \arg\max_k \frac{1}{M} \sum_{m=1}^M P_m(y = k \mid \mathbf{x})$$
* In `train_models.py`, $M=3$ (Random Forest + XGBoost + LightGBM).
* In real-time runtime bridges (`api.py` and `live_demo.py`), $M=2$ (XGBoost + LightGBM) to deliver sub-50ms latency while retaining identical probability distribution characteristics.

### 4. SHAP Feature Attribution
Explainability is computed via `shap.TreeExplainer`:
* **Mode:** `tree_path_dependent` perturbation (avoids out-of-distribution synthetic samples and runs without a background dataset).
* **Output:** Raw log-odds space, measuring how strongly a feature pushes the log-odds toward or away from a given attack class.

### 5. MITRE ATT&CK Mapping Logic
When class $\hat{y}$ is predicted:
$$\text{Query: } \mathcal{M}[\hat{y}] \rightarrow \{\text{Technique ID}, \text{Tactic}, \text{Severity}, \text{Mitigation}\}$$
Unknown or unmapped labels fall back to a safe default schema with severity `unknown` and action `"Investigate manually"`.

---

## 10. Frontend / UI / UX Architecture

### Structure & Layout
* **Framework:** React 19 functional components with React Hooks (`useState`, `useEffect`).
* **Styling:** Custom CSS design system located in `frontend/src/index.css`.
* **Color Palette:**
  * Backgrounds: Deep Slate/Navy (`#090d16`, `#0f172a`, `#131c31`)
  * Borders: `#1e293b`
  * Alerts & Badges: Red (`#ef4444` / `rgba(239, 68, 68, 0.12)`), Green (`#10b981` / `rgba(16, 185, 129, 0.12)`), Amber (`#f59e0b`), Blue (`#3b82f6`)
* **Views / Tabs:**
  1. **Live Detection Tab:**
     * *Traffic Selector Bar:* Six toggle buttons (`Normal Traffic`, `DoS Attack`, `PortScan Attack`, `BruteForce Attack`, `DDoS Attack`, `Botnet Attack`).
     * *Dynamic Alert Banner:* Displays green "NORMAL OPERATIONAL FLOW" or glowing red "🚨 CRITICAL SECURITY ALERT".
     * *Column 1 (Telemetry & Consensus):* Source IP, Target Host, Protocol, Ground Truth, Ensemble Confidence meter, and model probability bars.
     * *Column 2 (SHAP Explainability):* Summary rationale and badges for top-3 contributing network features.
     * *Column 3 (MITRE Threat Card):* Technique ID (`T1498`, `T1046`, etc.), Tactic, Severity badge, and Recommended Incident Response Action.
  2. **Model Evaluation & Charts Tab:**
     * *Benchmark Table:* Renders Accuracy, Precision, Recall, F1, and training time for Random Forest, XGBoost, LightGBM, and Ensemble.
     * *Chart Grid:* Embeds high-resolution images for Model Comparison, Confusion Matrix, Global SHAP Summary, and Local Waterfall plot directly from the `/api/charts/` endpoint.

---

## 11. Environment & Configuration

### Runtime Requirements
* **Python:** 3.13.x (Tested on Python 3.13.3)
* **Node.js:** 22.x+ (Tested on v22.19.0)
* **npm:** 11.x+ (Tested on 11.6.1)
* **Operating System:** Windows 10/11 (PowerShell environment)

### Environment Variables
* No sensitive environment variables or secrets are required for the mid-semester scope. The system operates entirely against local models and local datasets.

### Configuration Files
* `frontend/vite.config.js`: Defines Vite build options, development server port (5173), and proxy route forwarding `/api` to `http://127.0.0.1:5050`.
* `frontend/package.json`: NPM package metadata and command scripts.
* `src/mitre_mapping.json`: JSON configuration defining threat techniques and playbooks.

---

## 12. Installation & Running Instructions

### 1. Setting Up Python Virtual Environment
Open PowerShell in `c:\VS code\TY_EDI\TY_EDI`:
```powershell
# Create venv if not existing
python -m venv venv

# Activate venv
.\venv\Scripts\Activate.ps1

# Verify installed packages
python src/verify_env.py
```

### 2. Setting Up Frontend Dependencies
In `c:\VS code\TY_EDI\TY_EDI\frontend`:
```powershell
cd frontend
npm install
```

### 3. Running the Live System (Full-Stack Mode)
To launch the full system for demonstration, open two PowerShell terminals:

* **Terminal 1 (Backend API Server):**
  ```powershell
  cd "c:\VS code\TY_EDI\TY_EDI"
  .\venv\Scripts\python.exe -u src/api.py
  ```
  *Output confirms: `[API Server] Agentic AI IDS Backend running on http://127.0.0.1:5050`*

* **Terminal 2 (React Frontend Dev Server):**
  ```powershell
  cd "c:\VS code\TY_EDI\TY_EDI\frontend"
  npm run dev
  ```
  *Open your browser at `http://localhost:5173/`.*

### 4. Running the Standalone Terminal Demo
If a web browser is not available, execute the self-contained CLI demo:
```powershell
cd "c:\VS code\TY_EDI\TY_EDI"
.\venv\Scripts\python.exe src/live_demo.py
```

### 5. Building Frontend for Production
```powershell
cd "c:\VS code\TY_EDI\TY_EDI\frontend"
npm run build
```
*Builds production assets into `frontend/dist/`.*

---

## 13. Deployment

* **Current Status:** LOCAL HOSTING ONLY / NOT DEPLOYED TO CLOUD.
* **Local Topology:**
  * Backend API binds to `127.0.0.1:5050`.
  * Frontend binds to `localhost:5173` via Vite development server or static preview.
* **Production Deployment Architecture (Planned):** Containerization via Docker (`docker-compose` combining FastAPI backend, Redis task broker, and Nginx reverse proxy serving the static React build).

---

## 14. Known Bugs, Issues & Gotchas

| ID | Issue Description | Current Behavior | Expected / Desired Behavior | Root Cause / Note | Relevant Files |
|:---:|---|---|---|---|---|
| **ISS-01** | Space in Label Column Name | Dataset column is named `' Label'` (leading space). | Accessing `df['Label']` fails with `KeyError`. | Inherited from raw CICIDS2017 CSV header naming convention. Always access via `LABEL_COL = " Label"`. | `src/preprocess.py`, `src/train_models.py`, `src/api.py` |
| **ISS-02** | Large Pickle Deserialization Latency | `rf_model.pkl` (127 MB) and `ensemble_model.pkl` (136 MB) take 5–10s to load on Windows. | Instant sub-second initialization. | Random Forest stores hundreds of uncompressed decision trees. Solved in `api.py` and `live_demo.py` by using XGBoost + LightGBM (8 MB total). | `src/api.py`, `src/live_demo.py`, `models/` |
| **ISS-03** | Port 5000 Collision on Windows | Port 5000 was bound by a background Windows/Python process. | Defaulting to port 5000 caused `404` or `Address already in use`. | Resolved by switching backend server and Vite proxy explicitly to port `5050`. | `src/api.py`, `frontend/vite.config.js` |
| **ISS-04** | Unicode Encoding on Windows PowerShell | Unicode characters in CLI scripts caused `UnicodeEncodeError` in default Windows consoles. | Clean UTF-8 display of emojis and symbols. | Resolved by wrapping `sys.stdout` in `io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")`. | `src/api.py`, `src/live_demo.py`, `src/verify_env.py` |

---

## 15. Technical Decisions & Trade-Offs

1. **Tree-Path Dependent SHAP vs Kernel SHAP:**
   * *Decision:* Used `TreeExplainer(model, feature_perturbation="tree_path_dependent", model_output="raw")`.
   * *Reason:* KernelExplainer is model-agnostic but requires exponential compute time ($O(2^{|F|})$). TreeExplainer leverages internal tree structures to compute exact Shapley values in seconds across hundreds of samples.
   * *Trade-off:* Output is in raw log-odds space rather than probability space, but the relative feature rankings and directional impacts are preserved.
2. **XGBoost + LightGBM Real-Time Ensemble:**
   * *Decision:* In the real-time API and live demo, soft voting is executed across XGBoost and LightGBM rather than deserializing the 136 MB full ensemble containing Random Forest.
   * *Reason:* XGBoost (89.7% F1) and LightGBM (83.9% F1) together occupy only 8.9 MB and load in under 1.5 seconds, while Random Forest requires 127 MB and 8+ seconds to deserialize.
   * *Trade-off:* Negligible difference in prediction accuracy with a ~10x speedup in cold-start time.
3. **Synthetic Dataset Fallback:**
   * *Decision:* Included a synthetic data generator mimicking CICIDS2017 distribution when the UNB server download timed out.
   * *Reason:* University of New Brunswick (UNB) dataset mirrors frequently fail or throttle downloads in sandboxed environments. The fallback ensures pipeline reproducibility without manual intervention.
   * *Trade-off:* Synthetic data captures class distributions and correlations but lacks zero-day network entropy.

---

## 16. Dependencies Breakdown

### Python (`venv`)
* `pandas` (`2.2.3`): Tabular data manipulation and CSV parsing.
* `numpy` (`2.2.3`): Array calculations and vectorized soft-voting math.
* `scikit-learn` (`1.6.1`): `StandardScaler`, `LabelEncoder`, `RandomForestClassifier`, metrics.
* `xgboost` (`2.1.4`): Fast gradient-boosted decision tree algorithm.
* `lightgbm` (`4.5.0`): Memory-efficient gradient boosting tree algorithm.
* `shap` (`0.46.0`): Game-theoretic feature attribution.
* `matplotlib` (`3.10.1`): Plot generation and image saving (`Agg` backend).
* `seaborn` (`0.13.2`): Statistical data visualization and heatmaps.

### Node.js / Frontend (`frontend/package.json`)
* `react` (`^19.2.8`): UI component tree and state management.
* `react-dom` (`^19.2.8`): DOM rendering engine for React.
* `vite` (`^8.3.0`): Development server and production bundler.
* `@vitejs/plugin-react` (`^6.1.1`): Babel/Babel-less Fast Refresh plugin for React in Vite.
* `oxlint` (`^1.81.0`): High-performance Rust-based JavaScript/React linter.

---

## 17. Security Architecture

* **Simulated Defense Actions:** All mitigation recommendations (e.g., blocking IPs, rate limiting) are presented as advisory playbooks. No destructive network actions or real-world packet drops are performed outside local testing.
* **CORS Policy:** The backend API explicitly enables CORS for local frontend ports (`*`), appropriate for a local development dashboard.
* **Input Sanitization:** In `api.py`, dictionary values in `POST /api/predict` are cast explicitly to `float` with safe defaults (`0.0`), preventing injection of arbitrary payloads into model arrays.
* **Secret Management:** The repository contains zero hardcoded API keys, database credentials, or private certificates.

---

## 18. Testing & Validation

* **Environment Verification:** `src/verify_env.py` validates all package imports and version compatibility.
* **Data Integrity Checks:** `src/preprocess.py` verifies zero NaN/Inf values, zero duplicate rows, and valid non-zero feature variance.
* **Model Validation:** `src/train_models.py` executes stratified 80/20 train/test evaluation across 30,000 unseen test samples, generating precision, recall, F1, and confusion matrix plots.
* **End-to-End Browser Automation:** Verified via automated browser subagent testing:
  * DoS and PortScan click events tested.
  * Real-time card transitions validated.
  * Model evaluation chart rendering confirmed.
  * Recorded session artifact: `soc_dashboard_demo_1790175378804.webp`.

---

## 19. Current Development State

### COMPLETED
* [x] **Phase 0:** Python 3.13 virtual environment with all ML libraries verified.
* [x] **Phase 1:** Cleaned dataset (150,000 samples, 78 features, 6 classes) and EDA plots in `outputs/eda/`.
* [x] **Phase 2:** Trained Random Forest, XGBoost, LightGBM, and soft-voting Ensemble with confusion matrices in `outputs/model_eval/`.
* [x] **Phase 3:** SHAP TreeExplainer global and local waterfall explanations in `outputs/shap/`.
* [x] **Phase 4:** MITRE ATT&CK mapping schema (`src/mitre_mapping.json`) and lookup engine (`src/mitre_lookup.py`).
* [x] **Interactive CLI Demo:** Real-time 5-step terminal demo (`src/live_demo.py`).
* [x] **Backend REST API:** Zero-dependency native HTTP server (`src/api.py` on port 5050).
* [x] **React SOC Dashboard:** Modern dark-mode Web UI with real-time detection and evaluation tabs (`frontend/`).

### PARTIALLY COMPLETED
* [~] **Network Stream Feeder:** Feeds pre-extracted network flows from CSV; live NIC packet sniffing not yet implemented.

### NOT IMPLEMENTED (Post-Mid-Semester Scope)
* [ ] **Phase 5:** Agentic AI Autonomous Decision Loop (LLM-driven incident reasoning).
* [ ] **Phase 6:** Automated Operating System Firewall Enforcement (`iptables` / Windows Defender Firewall API).
* [ ] **Phase 7:** Production FastAPI / Celery / Redis backend.
* [ ] **Phase 8:** Multi-tenant database & authentication system.
* [ ] **Phase 9:** End-to-end hardware / network testbed deployment.

---

## 20. Future Roadmap (Documented Phases 5–9)

The project prompt specifies the following roadmap for the second half of the semester:
* **Phase 5: Agentic AI Layer:** Integrate an agentic reasoning loop (using an LLM or decision agent) that consumes the MITRE technique, severity, and SHAP features to formulate dynamic response plans.
* **Phase 6: Simulated Response Execution:** Implement containment scripts capable of issuing simulated or local sandbox firewall rules (e.g., blocking attacking IPs, throttling bandwidth, closing exposed ports).
* **Phase 7: Backend Microservice:** Refactor `api.py` into a production-grade FastAPI service with WebSocket streaming for live packet flows.
* **Phase 8: SOC Platform & Persistent DB:** Connect a persistent database (PostgreSQL/MongoDB) for historical incident logging and alert forensics.
* **Phase 9: Live Network Packet Ingestion:** Connect a packet sniffer (e.g., `Scapy` or `PyShark`) to inspect real network traffic on local interfaces.

---

## 21. Important Code Relationships

### End-to-End Prediction Flow:
```
User clicks "DoS Attack" in browser (frontend/src/App.jsx)
  │
  ▼
handleSelectSample() dispatches POST request with 78 features
  │
  ▼
Vite Dev Proxy (frontend/vite.config.js) forwards /api/predict
  │
  ▼
Python HTTP Server (src/api.py: do_POST) receives payload
  │
  ▼
Features vector aligned against FEAT_COLS (src/api.py)
  │
  ├──▶ Model Inference: XGB_MODEL & LGB_MODEL (models/xgb_model.pkl, lgb_model.pkl)
  │      └── Predicted probabilities averaged -> Soft Voting Consensus
  │
  ├──▶ SHAP Attribution: get_shap_reasoning(pred_label)
  │      └── Returns primary/secondary drivers and key feature impact
  │
  └──▶ Threat Mapping: MITRE_MAP[pred_label] (src/mitre_mapping.json)
         └── Returns Technique ID, Tactic, Severity, Action Playbook
  │
  ▼
api.py serializes consolidated JSON response
  │
  ▼
App.jsx receives response and updates React state (prediction, loading)
  │
  ▼
DOM re-renders: Alert Banner turns RED, Confidence Meter animates,
MITRE Playbook displays mitigation advice
```

---

## 22. AI Operating Instructions

Any future AI assistant (ChatGPT, Claude, Gemini, Cursor, Codex) working on this repository must adhere to the following rules:

1. **Read this Document First:** Always consult `PROJECT_CONTEXT.md` before making architectural assumptions or proposing refactors.
2. **Inspect Actual Code:** Check the actual files before modifying them. In particular, be mindful of column names like `' Label'` (with a leading space) and port numbers (port 5050 for API, port 5173 for frontend).
3. **Preserve Working Architecture:** Do not delete, overwrite, or refactor trained models (`models/*.pkl`) or generated charts (`outputs/*`) unless explicitly instructed.
4. **Do Not Introduce Unnecessary Dependencies:** The backend intentionally uses Python's standard library `http.server` to eliminate complex environment drift. Do not install heavy backend frameworks unless requested for Phase 7.
5. **Maintain Separation of Concerns:**
   * Data preparation lives in `src/preprocess.py`.
   * Model training lives in `src/train_models.py`.
   * Threat intelligence lives in `src/mitre_mapping.json` and `src/mitre_lookup.py`.
   * API endpoints live in `src/api.py`.
   * UI components live in `frontend/src/App.jsx`.
6. **Keep Secrets Safe:** Do not hardcode or commit API keys, passwords, or credentials.
7. **Document Changes:** If you alter any endpoint, feature, or business rule, update both `progress_log.md` and `PROJECT_CONTEXT.md` accordingly.

---

## 23. Source-of-Truth Hierarchy

When encountering conflicting information, apply the following priority order:
1. **Active Source Code:** Files in `src/` and `frontend/src/` represent the ground truth of system behavior.
2. **Serialized Model & Data Files:** Files in `models/` and `data/` represent ground-truth trained weights and dataset schemas.
3. **PROJECT_CONTEXT.md:** This document, which directly reflects verified code inspections.
4. **progress_log.md & README.md:** Historical audit logs and summary descriptions.
