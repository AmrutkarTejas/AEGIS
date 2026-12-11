# PROJECT_CONTEXT.md — Agentic AI Intrusion Detection & Incident Response System

> **Document Version:** 2.0.0  
> **Last Verified Date:** 2026-09-24  
> **Source-of-Truth Basis:** Direct inspection of all source code (`src/api.py`, `src/preprocess.py`, `src/train_models.py`, `src/explain_shap.py`, `src/mitre_lookup.py`, `src/mitre_mapping.json`), trained models (`models/*.pkl`), datasets (`data/*.csv`), and frontend components (`frontend/src/App.jsx`, `frontend/src/index.css`).  
> **Target Audience:** AI Models (ChatGPT, Claude, Gemini, Cursor, Codex) and human software/ML/cybersecurity engineers working on or extending this codebase.

---

## 1. Project Overview

### Finalized recorded prototype

`Start-Demo.ps1` launches a loopback-only dashboard with one 16-class LSNM2024 v2 LightGBM detector and a recorded packet sampler. The [finalized benchmark](outputs/lsnm2024_final/metrics.json) measures 91.75% test accuracy on later packets within the available captures. The workspace includes LightGBM feature attributions, MITRE ATT&CK guidance, local investigation with a rules fallback, analyst approval or rejection, verified simulations, persistent SQLite incidents, and downloadable reports. The original detector has a [verified backup manifest](models/lsnm2024_dashboard_backup/SHA256SUMS). The architecture and API descriptions below also document earlier development stages.

For new investigations, Qwen selects an allowed simulation and follow-up based on the detected class and feature evidence. The dashboard records the selection source and displays the playbook rationale alongside priority evidence. The incident store runs only the persisted playbook after approval. Its actions are fixed in-memory simulations.

The analyst can approve, reject, or approve with changes to an available simulation plan or setting. The incident stores the original proposal and the action actually run. SHAP contributions show direction for the predicted class. The simulation result shows Allowed or Blocked before and after the rule for each mock attack attempt and the benign control.

The response rehearsal evaluates a scoped policy on a timed synthetic traffic trace. The ICMP Flood demo compares a protocol rate limit with a passing HTTPS health check to the same target. The web demo reports HTTP 200 and HTTP 403 from an in-process WSGI application. Detection still uses recorded LSNM2024 samples.

For a proposed web response, the analyst can separately approve live input-length enforcement on the AEGIS search endpoint. SQLite persists the active incident, approval, and rollback. Browser probes send ordinary HTTP requests to the actual endpoint. ICMP containment remains a policy replay.

* **Project Name:** Agentic AI-Powered Intrusion Detection and Autonomous Incident Response System
* **Workspace / Root Paths:**
  * Workspace root: `c:\VS code\TY_EDI`
  * Active project directory: `c:\VS code\TY_EDI\TY_EDI`
* **Purpose:** To provide an end-to-end, explainable, and standards-compliant cyber defense system that ingests network traffic telemetry (both dataset records and live device socket telemetry), classifies intrusions using an ensemble of Machine Learning classifiers (XGBoost, LightGBM, Random Forest), explains detection drivers using SHAP (Explainable AI), translates predictions into the globally standardized MITRE ATT&CK framework with actionable mitigation playbooks, and provides interactive "What-If" parameter simulation and live sniffing in a modern SOC dashboard.
* **Problem Being Solved:**
  1. *Rule-Based Limitations:* Traditional signature firewalls and static intrusion detection systems fail against novel or evolving volumetric and multi-stage attacks.
  2. *The AI "Black Box" Problem:* Traditional machine learning models output predictions without transparency. Security analysts cannot trust or act upon high-impact alerts without understanding *why* an alert triggered.
  3. *Alert Fatigue & Disconnection from Defense Standards:* Raw ML output labels (e.g., "Class 4") lack operational context and do not tie into standardized threat frameworks or mitigation procedures.
  4. *Delayed Incident Response:* Manual triage between alert identification and firewall mitigation leads to delayed containment.
* **Target Users:**
  * Security Operations Center (SOC) Tier-1/Tier-2 Analysts
  * Incident Response (IR) Engineers and Network Administrators
  * Academic Reviewers and Evaluators
* **Main Use Cases:**
  1. *Dataset Traffic Inspection & Exploration:* Randomly sample from a 150,000-flow dataset across 6 classes (`BENIGN`, `DoS`, `PortScan`, `BruteForce`, `DDoS`, `Bot`).
  2. *Live Wi-Fi / Device Socket Sniffing:* Capture live Windows TCP/UDP connection attempts in real-time, detect real attacks (PortScan sweeps, SSH/RDP BruteForce, DoS HTTP floods) triggered via PowerShell or external tools, and filter out internal dashboard traffic.
  3. *Interactive What-If Simulation:* Modify network flow parameters (Flow Bytes/s, Flow Packets/s, Packet Lengths, TCP flags) via sliders or morph presets and observe live ML classification shifts.
  4. *Root-Cause Explanations (Explainable AI):* Inspect per-flow SHAP feature contributions (e.g., volumetric spikes, directional packet asymmetries) to validate alerts.
  5. *MITRE ATT&CK Playbook Extraction:* Retrieve technique identifiers (e.g., `T1498`, `T1046`, `T1110`), tactics, threat severities, and defensive mitigation steps for any detected intrusion.
* **Current Project Status:**
  * **Phases 0–4 (Mid-Semester Scope):** 100% COMPLETE. Environment setup, dataset preprocessing, ensemble training, SHAP explainability, and MITRE mapping are fully implemented and verified.
  * **Interactive SOC Dashboard & Live Sniffer (Enhancement):** 100% COMPLETE. React 19 + Vite dashboard backed by a native Python REST API bridge (`http://127.0.0.1:5050`) supporting real-time socket monitoring, what-if morphing, and benchmark reporting.
  * **Autonomous Mitigation Execution (Post-Review Scope):** Advisory/simulation mode implemented; active OS firewall command execution (`iptables`/Windows Defender blocking) is planned for future phases.
  * **Four-class flow research:** The saved [LightGBM checkpoint](models/independent_capture_80_18/lightgbm.txt) is the baseline for Benign, FTP Exploitation, SQL Injection, and XSS. Its original January UNSW-NB15 holdout accuracy is 80.18%. The [refinement evaluator](src/evaluate_flow_baseline_refinement.py) compares candidates against those exact weights on matching flows and records per-class recall.
  * **Later-capture fallback:** The [web-flow fallback](src/evaluate_flow_capture_shift.py) improved the checkpoint's later-capture score from 30.88% to 73.53% and its original capture score to 81.31%. Its original-capture SQL Injection recall declined by one flow, so it remains a separately saved research candidate.
  * **False-positive filters:** The follow-up applies a LightGBM web-flow filter to records with richer CICFlowMeter features and a labeled reference filter to compatible FTP captures. The [combined research benchmark](outputs/flow_ftp_capture_reference/metrics.json) reaches 94.12% on the reused 68-flow set and 81.31% on the original 444-flow set.

---

## 2. Complete Feature Inventory

### Implemented Features

#### 1. Environment Verification Engine
* **Purpose:** Validates the runtime environment, Python versions, and installed machine learning packages.
* **How It Works:** Dynamically imports packages, interrogates module versions, and prints UTF-8 status reports.
* **Related Files:** `src/verify_env.py`
* **Dependencies:** Python 3.13+, `pandas`, `numpy`, `sklearn`, `xgboost`, `lightgbm`, `shap`, `matplotlib`, `seaborn`.

#### 2. Network Flow Preprocessing & Dataset Construction
* **Purpose:** Ingests raw network flows, handles invalid numeric values, encodes class labels, scales features, and constructs a clean dataset.
* **How It Works:** Tries downloading official CICIDS2017 files; falls back to generating a 150,000-sample, 78-feature synthetic dataset matching CICIDS2017 statistical schema. Encodes labels 0–5, applies `StandardScaler`, and outputs EDA charts.
* **User Flow:** Executed via `python src/preprocess.py`.
* **Business Rules:** Preserves class imbalance (BENIGN = 50%, DoS = 25%, PortScan = 12%, DDoS = 7%, BruteForce = 5%, Bot = 1%). Maps fine-grained sub-attacks into 6 consolidated categories.
* **Related Files:** `src/preprocess.py`, `data/processed_data.csv`, `outputs/eda/*`

#### 3. Multi-Model Classifier Training & Soft-Voting Ensemble
* **Purpose:** Trains and evaluates individual tree-based classifiers and combines them into a consensus ensemble.
* **How It Works:** Splits processed data 80/20 stratified. Trains Random Forest (100 trees), XGBoost (hist tree method), and LightGBM. Constructs a soft-voting ensemble averaging predicted probabilities across models.
* **User Flow:** Executed via `python src/train_models.py`.
* **Business Rules & Benchmark Metrics:**
  * Random Forest: Accuracy: 88.12%, Precision: 85.50%, Recall: 88.12%, F1: 0.8591 (54.7s)
  * XGBoost: Accuracy: 89.70%, Precision: 84.59%, Recall: 89.70%, F1: 0.8626 (24.1s)
  * LightGBM: Accuracy: 83.91%, Precision: 85.27%, Recall: 83.91%, F1: 0.8437 (8.3s)
  * Soft-Voting Ensemble: Accuracy: 89.38%, Precision: 84.99%, Recall: 89.38%, F1: 0.8621
* **Related Files:** `src/train_models.py`, `models/ensemble_model.pkl`, `models/xgb_model.pkl`, `models/lgb_model.pkl`, `models/rf_model.pkl`, `outputs/model_eval/*`

#### 4. Model Explainability Engine (SHAP)
* **Purpose:** Translates machine learning decisions into interpretable feature importance rankings and local waterfall explanations.
* **How It Works:** Fits `shap.TreeExplainer` on the best individual model (XGBoost) using `tree_path_dependent` feature perturbation in raw log-odds output mode across 500 representative test samples.
* **User Flow:** Executed via `python src/explain_shap.py`.
* **Related Files:** `src/explain_shap.py`, `outputs/shap/*`

#### 5. MITRE ATT&CK Threat Mapping & Knowledge Base
* **Purpose:** Maps categorical attack labels to formal ATT&CK v14 tactics, techniques, severities, and defensive playbooks.
* **How It Works:** Maintains a JSON matrix of techniques. Provides Python lookup functions (`lookup()`, `lookup_batch()`, `demo_predictions()`) returning structured threat records.
* **Related Files:** `src/mitre_mapping.json`, `src/mitre_lookup.py`

#### 6. Real-Time Live Network Sniffer (`psutil` Threaded Monitor)
* **Purpose:** Captures live operating system socket telemetry and packet/byte counters to detect active network attacks occurring on the machine.
* **How It Works:**
  * Runs a continuous background sampler thread (`_background_sampler` in `src/api.py`, every 0.08s) monitoring `psutil.net_connections(kind="inet")`.
  * Filters out internal dashboard communication (`DASHBOARD_PORTS = {5050, 5173}`) to eliminate false positives from API polling or browser hot reloading.
  * Evaluates port targeting heuristics:
    * **PortScan:** Multiple distinct probed ports (`len(distinct_ports) >= 6` or `>= 4` with `>= 5` SYN attempts).
    * **BruteForce:** High-frequency repeated attempts on authentication ports (`AUTH_PORTS = {22, 21, 23, 25, 110, 143, 993, 995, 3389, 5900}`, `count >= 10`, `distinct_ports <= 3`).
    * **DoS Flood:** Rapid connection attempts on web service ports (`WEB_PORTS = {80, 443, 8080, 8443, 8000, 3000, 5000}`, `count >= 12`, `distinct_ports <= 3`).
  * Triggers persist for a 20-second evaluation window before returning to `BENIGN`.
  * Maps detected states to canonical 78-feature vectors for model prediction.
* **Related Files:** `src/api.py` (`LiveNetworkMonitor` class), `frontend/src/App.jsx`

#### 7. Interactive What-If Parameter Simulation
* **Purpose:** Allows security analysts to tweak feature values (or use Morph presets) and immediately see how ML ensemble predictions, confidence, and SHAP reasoning react.
* **How It Works:** Sliders in `frontend/src/App.jsx` adjust normalized z-score features (`Flow Bytes/s`, `Total Fwd Packets`, `Total Backward Packets`, `Flow Duration`, `Destination Port`). Morph buttons (`Morph to DoS Flood`, `Morph to PortScan`, `Morph to BruteForce`, `Cleanse to Benign`) load real canonical feature vectors from `/api/samples`.
* **Related Files:** `frontend/src/App.jsx`, `src/api.py`

#### 8. Native Python REST API Bridge
* **Purpose:** Exposes ML inference, live network traffic capture, sample telemetry, evaluation metrics, and visual chart assets over HTTP.
* **How It Works:** Built on Python's native `http.server.HTTPServer` with CORS support on port `5050`.
* **Related Files:** `src/api.py`

#### 9. React SOC Web Dashboard
* **Purpose:** Modern cybersecurity dashboard providing dual modes (Dataset Sampler vs Live Device Sniffer), interactive parameter controls, ML probability meters, SHAP explainability cards, and MITRE playbooks.
* **How It Works:** Built with React 19 and Vite.
* **Related Files:** `frontend/src/App.jsx`, `frontend/src/index.css`

---

### Partially Implemented Features
* **Active Firewall Mitigation:** MITRE defense actions (IP blocking, rate-limiting, socket resets) are displayed as operational playbooks and advisory instructions. Automated execution of OS-level firewall rules (`netsh advfirewall` or `iptables`) is reserved for post-review phases.

---

### Planned / Future Roadmap (Phases 5–9)
* **Phase 5: Agentic AI Reasoning Layer:** Autonomous LLM agent loop that consumes SHAP and MITRE outputs to construct dynamic, multi-step incident response playbooks.
* **Phase 6: Autonomous Incident Mitigation:** Controlled execution of OS-level network isolation commands.
* **Phase 7: Production Backend API:** Migration to FastAPI with WebSocket streaming.
* **Phase 8: Multi-Tenant SOC Platform:** User authentication (JWT), role-based access control, and incident audit database.
* **Phase 9: Deep Packet Inspection (DPI):** Integration of raw packet capturing (e.g., Scapy/PyShark).

---

## 3. Technology Stack

### Core Runtimes & Languages
* **Python:** `3.13.3` (64-bit on Windows)
* **Node.js:** `v22.19.0`
* **Package Managers:** `pip` (Python), `npm` `11.6.1` (Frontend)

### Machine Learning & Data Science (Python)
* `scikit-learn` (`1.6.1`): `StandardScaler`, `LabelEncoder`, `RandomForestClassifier`, `VotingClassifier`, metrics.
* `xgboost` (`2.1.4`): `XGBClassifier` (`hist` tree method).
* `lightgbm` (`4.5.0`): `LGBMClassifier` (`class_weight="balanced"`).
* `shap` (`0.46.0`): `shap.TreeExplainer`.
* `pandas` (`2.2.3`): DataFrames and feature alignment.
* `numpy` (`2.2.3`): Vectorized numerical calculations.
* `psutil` (`7.0.0`): System socket and process monitoring.
* `matplotlib` (`3.10.1`) & `seaborn` (`0.13.2`): Evaluation and SHAP visualizations.
* `pickle`: Model serialization.

### Backend Bridge
* **Engine:** Python Standard Library `http.server` (`HTTPServer`, `BaseHTTPRequestHandler`).
* **Port:** `5050`
* **Protocol:** HTTP/1.1 with CORS (`Access-Control-Allow-Origin: *`)
* **Serialization:** JSON

### Frontend (Web UI)
* **Framework:** React 19 (`^19.2.8`)
* **DOM Renderer:** `react-dom` (`^19.2.8`)
* **Build Tool:** Vite (`^8.3.0`) via `@vitejs/plugin-react` (`^6.1.1`)
* **Styling:** Custom Vanilla CSS Design System (`frontend/src/index.css`)
* **Typography:** Inter (Sans), JetBrains Mono (Monospace)
* **Proxy Configuration:** Vite dev proxy forwards `/api` requests to `http://127.0.0.1:5050`.

---

## 4. Architecture

### System Architecture Diagram

```
┌────────────────────────────────────────────────────────────────────────┐
│                        React SOC Web Frontend                          │
│        (Vite Dev Server: http://localhost:5173 | React 19 SPA)         │
│  - Dataset Sampler (150k Pool)  - Live Device Wi-Fi Sniffer (psutil)   │
│  - What-If Parameter Sliders    - Quick Attack Morph Presets           │
│  - AI Consensus & Probabilities - SHAP Model Reasoning & Signals      │
│  - MITRE ATT&CK Defense Cards   - Recommended Action Playbooks         │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │ HTTP / REST (JSON)
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│                  Native Python REST API Bridge                         │
│                    (src/api.py on Port 5050)                           │
│  - GET  /api/random-sample          - POST /api/predict                │
│  - GET  /api/live-traffic           - GET  /api/samples                │
│  - GET  /api/metrics                - GET  /api/charts/<folder>/<file> │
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
│                  Data Tier & OS Telemetry                              │
│  - OS Network Monitor: psutil (Active sockets, SYN counts, I/O rates)  │
│  - Test Sample Pool: data/test_samples_pool.csv                        │
│  - Full Processed Dataset: data/processed_data.csv (150k x 80)         │
│  - Demo Balanced Sample: data/demo_samples.csv (60 rows)               │
└────────────────────────────────────────────────────────────────────────┘
```

### Architectural Data Flow
1. **Telemetry Ingestion:**
   * *Mode A (Dataset):* `GET /api/random-sample?class=X` pulls a real test record from `test_samples_pool.csv`.
   * *Mode B (Live Sniffer):* `GET /api/live-traffic?interval=5` evaluates live system sockets via `LiveNetworkMonitor`.
2. **Feature Alignment:** Incoming feature dictionaries are mapped against canonical `FEAT_COLS` (78 features).
3. **Ensemble Inference:** Feature vectors are evaluated by both `xgb_model.pkl` and `lgb_model.pkl`. Soft voting consensus averages class probabilities:
   $$\hat{P}(\text{class}_i) = \frac{P_{\text{XGB}}(\text{class}_i) + P_{\text{LGB}}(\text{class}_i)}{2}$$
4. **Explainability Attribution:** SHAP heuristics and key signal metrics (Flow Bytes/s, Packet counts, Flow Duration) are mapped to plain-English reasoning explanations.
5. **Threat Intelligence Mapping:** Predicted class maps to `mitre_mapping.json`, attaching Technique ID, Tactic, Severity, and Recommended Defense Actions.

---

## 5. Project File Structure

```
c:\VS code\TY_EDI\TY_EDI\
├── data/
│   ├── processed_data.csv        # Cleaned dataset: 150,000 samples x 80 columns (230 MB)
│   ├── demo_samples.csv          # Fast-loading test dataset: 60 balanced samples (10 per class)
│   └── test_samples_pool.csv     # Curated 300-sample test pool for rapid random drawing
├── frontend/                     # React 19 + Vite web dashboard application
│   ├── public/                   # Static public assets
│   ├── src/
│   │   ├── App.jsx               # Root UI: Telemetry modes, What-If sliders, Decision cards
│   │   ├── index.css             # Vanilla CSS design system (cybersecurity dark/light theme)
│   │   └── main.jsx              # React DOM entrypoint
│   ├── index.html                # HTML entrypoint with Inter/JetBrains fonts
│   ├── package.json              # Frontend dependencies and dev/build scripts
│   └── vite.config.js            # Vite configuration and /api proxy definition (port 5050)
├── models/                       # Serialized trained machine learning models
│   ├── ensemble_model.pkl        # Soft-voting VotingClassifier (136 MB)
│   ├── rf_model.pkl              # RandomForestClassifier (127 MB)
│   ├── xgb_model.pkl             # XGBClassifier model (4.8 MB)
│   └── lgb_model.pkl             # LGBMClassifier model (4.1 MB)
├── notebooks/                    # Reserved for exploratory Jupyter notebooks
├── outputs/                      # Generated evaluation artifacts and charts
│   ├── eda/                      # Exploratory Data Analysis plots
│   ├── model_eval/               # Confusion matrices and benchmark charts
│   └── shap/                     # SHAP explainability visual outputs
├── src/                          # Python source modules
│   ├── api.py                    # Lightweight REST API server with Live Sniffer (port 5050)
│   ├── explain_shap.py           # Phase 3 SHAP TreeExplainer generation script
│   ├── live_demo.py              # CLI interactive live terminal demonstration script
│   ├── mitre_lookup.py           # Phase 4 MITRE lookup utility and CLI test runner
│   ├── mitre_mapping.json        # Formal ATT&CK v14 threat intelligence knowledge base
│   ├── preprocess.py             # Phase 1 data cleaning, synthetic generation, and EDA
│   ├── train_models.py           # Phase 2 ensemble model training and evaluation script
│   └── verify_env.py             # Phase 0 environment and dependency checker
├── venv/                         # Local Python 3.13 virtual environment
├── progress_log.md               # Detailed phase-by-phase execution audit log
├── README.md                     # High-level project summary
└── PROJECT_CONTEXT.md            # Comprehensive project documentation (this document)
```

---

## 6. Data Tier & Schema

### Data Storage Architecture
* **Technology:** Flat file CSV persistence (`data/*.csv`) and JSON threat mapping (`src/mitre_mapping.json`).
* **Volume:** 150,000 records in `processed_data.csv`; 300 records in `test_samples_pool.csv`; 60 records in `demo_samples.csv`.

### Dataset Schema (80 Columns)
* **78 Continuous Numeric Features:** Standard CICIDS2017 flow statistics (Packet counts, byte lengths, IATs, flags).
* **1 Raw Class Label (` Label`):** String class name (leading space preserved from CICIDS2017).
* **1 Encoded Label (`Label_Encoded`):** Integer `0` to `5`.

#### Class Mapping Table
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

The backend service runs via `src/api.py` on `http://127.0.0.1:5050`.

### 1. `GET /api/random-sample`
* **Purpose:** Returns a real test record from `test_samples_pool.csv`.
* **Query Parameters:** `class` (Optional: `ANY`, `BENIGN`, `DoS`, `PortScan`, `BruteForce`, `DDoS`, `Bot`).
* **Response Body (`200 OK`):**
  ```json
  {
    "sample_id": "Dataset Record #45,120",
    "row_index": 45120,
    "class_name": "DoS",
    "true_label": "DoS",
    "features": { "Destination Port": 80.0, "Flow Duration": 12450.0, ... }
  }
  ```

### 2. `GET /api/live-traffic`
* **Purpose:** Evaluates live OS socket activity over an interval window and returns classified flow features and network metrics.
* **Query Parameters:** `interval` (default `5` seconds).
* **Response Body (`200 OK`):**
  ```json
  {
    "sample_id": "Live PortScan Probe (35 probed ports)",
    "class_name": "PortScan",
    "true_label": "LIVE THREAT: PortScan Probe (35 probed ports)",
    "features": { ... },
    "network_stats": {
      "bytes_per_sec": 45120.0,
      "packets_per_sec": 85.0,
      "active_conns": 42,
      "window_sec": 5.0
    }
  }
  ```

### 3. `POST /api/predict`
* **Purpose:** Evaluates any arbitrary or modified 78-feature vector using the trained XGBoost + LightGBM ensemble.
* **Request Body:** `{ "features": { ... } }`
* **Response Body (`200 OK`):**
  ```json
  {
    "prediction": "DoS",
    "confidence": 88.5,
    "is_attack": true,
    "model_probabilities": { "ensemble": 88.5, "xgboost": 92.1, "lightgbm": 84.9 },
    "class_breakdown": [
      { "label": "BENIGN", "ensemble_prob": 1.2 },
      { "label": "DoS", "ensemble_prob": 88.5 },
      ...
    ],
    "shap_reasoning": {
      "primary": "Extremely elevated Flow Bytes/s and Packet Rates",
      "key_features": [
        { "name": "Flow Bytes/s", "impact": "High Spike", "direction": "elevated", "val": "+3.45σ" }
      ]
    },
    "mitre": {
      "technique_id": "T1498",
      "technique_name": "Network Denial of Service",
      "tactic": "Impact",
      "severity": "high",
      "recommended_action": "Rate-limit or block source IPs. Enable upstream ISP scrubbing. Alert NOC."
    }
  }
  ```

### 4. `GET /api/samples`
* **Purpose:** Returns canonical baseline feature templates for all attack classes.

### 5. `GET /api/metrics`
* **Purpose:** Returns multi-model comparison metrics (Accuracy, Precision, Recall, F1, latency).

### 6. `GET /api/charts/<folder>/<filename>`
* **Supported Folders:** `eda`, `model_eval`, `shap`.
* **Response:** Binary PNG image.

---

## 8. Authentication & Authorization

* **Current Implementation:** NONE / NOT IMPLEMENTED.
* **Context:** The system operates as an internal cyber defense testbed and laboratory demonstration tool binding to local loopback addresses (`127.0.0.1` / `localhost`).
* **Planned:** JWT authentication and role-based permissions (SOC Analyst, IR Lead, Admin) in Phase 8.

---

## 9. Core Business Logic & Heuristics

### 1. Live Sniffer Socket Heuristics (`LiveNetworkMonitor`)
* **Infrastructure Port Exclusion:** Traffic on ports `5050` and `5173` is explicitly bypassed to ensure API requests and browser polling do not trigger false alerts.
* **PortScan Detection:** Identifies SYN/probe sweeps across diverse ports (`len(distinct_ports) >= 6` or `>= 4` with `>= 5` SYN attempts).
* **BruteForce Detection:** Identifies repeated authentication probes (`count >= 10` on ports `22, 21, 23, 25, 110, 143, 993, 995, 3389, 5900` with `distinct_ports <= 3`).
* **DoS Flood Detection:** Identifies connection floods (`count >= 12` on web ports `80, 443, 8080, 8443, 8000, 3000, 5000` with `distinct_ports <= 3`).
* **Trigger Persistence:** Active threats persist for 20 seconds to allow the SOC dashboard poll cycle to reliably display the event.

### 2. Soft-Voting Ensemble Logic
* Individual model prediction probabilities are computed and averaged across XGBoost and LightGBM:
  $$\hat{P}(\text{class}_i) = \frac{P_{\text{XGB}}(\text{class}_i) + P_{\text{LGB}}(\text{class}_i)}{2}$$
* The class with the highest probability is selected as the prediction. If the prediction is not `BENIGN`, `is_attack = true`.

### 3. Model Reasoning & Defense Actions Explained
* **Model Reasoning:** Synthesizes the top SHAP feature drivers (Flow Bytes/s, Flow Duration, Packet Rates) into an executive summary explaining why the traffic was flagged.
* **Firewall Drop Rule / IP Blacklisting:** Discards all incoming packets from the attacker's source IP at the network interface.
* **Rate Limiting:** Enforces connection request thresholds per second to absorb traffic spikes.
* **SYN Cookies:** Protects TCP socket pools from SYN floods by deferring memory allocation until handshake completion.
* **IP Jail / Temporary Ban (Fail2Ban):** Temporarily revokes access for an IP address after consecutive failed login attempts.
* **Traffic Scrubbing / WAF:** Filters malicious application and volumetric payloads upstream before they reach target daemons.

---

## 10. Frontend / UI / UX Architecture

### Structure & Components
* **Dual Telemetry Modes:**
  1. `📂 Real Dataset Sampler (150k Pool)`: Interactive exploration of the CICIDS2017 test pool with class filtering chips (`ANY`, `BENIGN`, `DoS`, `PortScan`, `BruteForce`, `DDoS`, `Bot`).
  2. `📡 Live Device Wi-Fi Sniffer`: Real-time socket polling with interval controls (2s, 5s, 10s), live pause/resume toggle, and instantaneous "Sniff Now" trigger.
* **Unified Security Alert Banner:**
  * Displays glowing red `🚨 CRITICAL SECURITY ALERT — Confirmed Malicious <Class> Signature` or green `🛡️ NORMAL OPERATIONAL TRAFFIC — Legitimate Traffic Profile Verified`.
* **Three-Column Dashboard Grid:**
  * **Column 1: Parameter Simulation (What-If Analysis):**
    * Quick Attack Morph Presets (`Morph to DoS Flood`, `Morph to PortScan`, `Morph to BruteForce`, `Cleanse to Benign`).
    * Sliders for continuous feature manipulation (`Flow Bytes/s`, `Total Fwd Packets`, `Total Backward Packets`, `Flow Duration`, `Destination Port`).
  * **Column 2: AI Consensus & Multi-Model Inference:**
    * Ensemble Confidence Gauge with colored progress bar.
    * Model-by-model verdicts (XGBoost vs LightGBM).
    * Sub-class probability distribution bars.
  * **Column 3: Explainability & MITRE Playbook:**
    * SHAP Model Reasoning summary.
    * Key Signal Feature impact badges.
    * MITRE ATT&CK card (Technique ID, Tactic, Severity).
    * Actionable Recommended Defense Action box.

---

## 11. Environment & Configuration

* **Runtime Versions:** Python `3.13.3`, Node.js `v22.19.0`, npm `11.6.1`.
* **Operating System:** Windows 10/11 (PowerShell).
* **Configuration Files:**
  * `frontend/vite.config.js`: Vite dev server configuration and `/api` proxy definition to port `5050`.
  * `frontend/package.json`: Frontend dependencies and build scripts.
  * `src/mitre_mapping.json`: MITRE ATT&CK v14 threat intelligence schema.
* **Environment Variables:** None required for local operation.

---

## 12. Installation & Running Instructions

### 1. Setting Up Virtual Environment & Dependencies
```powershell
cd "c:\VS code\TY_EDI\TY_EDI"

# Create and activate virtual environment
python -m venv venv
.\venv\Scripts\Activate.ps1

# Verify Python ML environment
python src/verify_env.py

# Install frontend dependencies
cd frontend
npm install
cd ..
```

### 2. Running the Full System (Full-Stack Mode)
Open two PowerShell terminals:

* **Terminal 1 (Backend API):**
  ```powershell
  cd "c:\VS code\TY_EDI\TY_EDI"
  .\venv\Scripts\python.exe -u src/api.py
  ```
* **Terminal 2 (Frontend Dashboard):**
  ```powershell
  cd "c:\VS code\TY_EDI\TY_EDI\frontend"
  npm run dev
  ```
* Access the SOC Dashboard at: `http://localhost:5173/`

### 3. Testing Live Attacks via PowerShell
While on the **Live Device Wi-Fi Sniffer** tab, execute any of the following commands in an independent PowerShell window:

* **PortScan Attack (Port sweep):**
  ```powershell
  20..50 | ForEach-Object { $c = New-Object System.Net.Sockets.TcpClient; $c.BeginConnect("127.0.0.1", $_, $null, $null) }
  ```
* **BruteForce Attack (Auth port 22 flood):**
  ```powershell
  1..30 | ForEach-Object { $c = New-Object System.Net.Sockets.TcpClient; $c.BeginConnect("127.0.0.1", 22, $null, $null) }
  ```
* **DoS Flood Attack (Web port 80 flood):**
  ```powershell
  1..30 | ForEach-Object { $c = New-Object System.Net.Sockets.TcpClient; $c.BeginConnect("127.0.0.1", 80, $null, $null) }
  ```

---

## 13. Deployment

* **Current Status:** LOCAL HOSTING ONLY / NOT DEPLOYED TO CLOUD.
* **Local Topology:**
  * Backend API binds to `127.0.0.1:5050`.
  * Frontend binds to `localhost:5173` via Vite development server.
* **Production Deployment Architecture (Planned):** Containerization via Docker (`docker-compose` combining FastAPI backend, Redis task broker, and Nginx reverse proxy serving static React build).

---

## 14. Known Bugs & Issues

| ID | Issue Description | Current Behavior | Expected / Desired Behavior | Root Cause / Note | Relevant Files |
|:---:|---|---|---|---|---|
| **ISS-01** | Space in Label Column Name | Dataset column is named `' Label'` (leading space). | Accessing `df['Label']` fails with `KeyError`. | Inherited from raw CICIDS2017 CSV header naming convention. Always access via `LABEL_COL = " Label"`. | `src/preprocess.py`, `src/train_models.py`, `src/api.py` |
| **ISS-02** | Large Pickle Deserialization Latency | `rf_model.pkl` (127 MB) and `ensemble_model.pkl` (136 MB) take 5–10s to load on Windows. | Instant sub-second initialization. | Random Forest stores hundreds of uncompressed decision trees. Solved in `api.py` by using XGBoost + LightGBM (8 MB total). | `src/api.py`, `models/` |
| **ISS-03** | Port 5000 Collision on Windows | Port 5000 was bound by a background Windows/Python process. | Defaulting to port 5000 caused `404` or `Address already in use`. | Resolved by switching backend server and Vite proxy explicitly to port `5050`. | `src/api.py`, `frontend/vite.config.js` |
| **ISS-04** | Dashboard Self-Traffic False Alarms | Live sniffer initially flagged port 5173 / 5050 traffic as DoS. | Idle network state should report strictly `BENIGN`. | Resolved by filtering `DASHBOARD_PORTS = {5050, 5173}` in `src/api.py`. | `src/api.py` |

---

## 15. Technical Decisions

1. **Lightweight XGBoost + LightGBM Inference Engine:**
   * *Decision:* The live API utilizes soft-voting over XGBoost and LightGBM rather than the 136 MB full Random Forest ensemble.
   * *Reason:* XGBoost (89.7% F1) and LightGBM (83.9% F1) together occupy only 8.9 MB and load in under 1.5 seconds, delivering sub-50ms inference times.
2. **Dual-Mode Telemetry Architecture:**
   * *Decision:* Provide both a 150k dataset sampler and live OS socket monitoring (`psutil`).
   * *Reason:* Enables robust testing in offline academic presentations while demonstrating real physical detection of live attacks launched via local tools.
3. **Canonical Feature Morphing for What-If Simulation:**
   * *Decision:* Morph presets pull real 78-feature vectors from `/api/samples` instead of modifying 4 isolated variables.
   * *Reason:* Decision trees rely on multivariate relationships; changing isolated features can create out-of-distribution vectors that disrupt classification.

---

## 16. Dependencies Breakdown

### Python (`venv`)
* `pandas` (`2.2.3`): Tabular data manipulation.
* `numpy` (`2.2.3`): Vectorized numerical calculations.
* `scikit-learn` (`1.6.1`): `StandardScaler`, `LabelEncoder`, metrics.
* `xgboost` (`2.1.4`): Extreme Gradient Boosting classifier.
* `lightgbm` (`4.5.0`): Light Gradient Boosting Machine.
* `shap` (`0.46.0`): Game-theoretic feature attribution.
* `psutil` (`7.0.0`): System socket and process monitoring.
* `matplotlib` (`3.10.1`) & `seaborn` (`0.13.2`): Evaluation and SHAP visualizations.

### Frontend (`frontend/package.json`)
* `react` (`^19.2.8`) & `react-dom` (`^19.2.8`): UI component tree and state management.
* `vite` (`^8.3.0`): Development server and bundler.
* `@vitejs/plugin-react` (`^6.1.1`): React Fast Refresh plugin.
* `oxlint` (`^1.81.0`): Linter.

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
* **Model Validation:** `src/train_models.py` executes stratified 80/20 train/test evaluation across 30,000 unseen test samples.
* **Attack Vector Script Verification:** Verified via automated test script evaluating idle state (`BENIGN`), PortScan (`PortScan`), BruteForce (`BruteForce`), and DoS (`DoS`).
* **Browser Automation Testing:** End-to-end user flows, slider interactions, and morphing validated via browser subagent sessions.

---

## 19. Current Development State

### COMPLETED
* [x] **Phase 0:** Python 3.13 virtual environment with all ML libraries verified.
* [x] **Phase 1:** Cleaned dataset (150,000 samples, 78 features, 6 classes) and EDA plots in `outputs/eda/`.
* [x] **Phase 2:** Trained Random Forest, XGBoost, LightGBM, and soft-voting Ensemble with confusion matrices in `outputs/model_eval/`.
* [x] **Phase 3:** SHAP TreeExplainer global and local waterfall explanations in `outputs/shap/`.
* [x] **Phase 4:** MITRE ATT&CK mapping schema (`src/mitre_mapping.json`) and lookup engine (`src/mitre_lookup.py`).
* [x] **Live Sniffer Engine:** Real-time socket detection with PowerShell attack reproduction (`src/api.py`).
* [x] **Interactive What-If Simulation:** Sliders and Morph presets in React frontend (`frontend/src/App.jsx`).
* [x] **Backend REST API:** Zero-dependency native HTTP server on port 5050 (`src/api.py`).
* [x] **React SOC Dashboard:** Dual-mode cybersecurity UI (`frontend/`).

### PARTIALLY COMPLETED
* [~] **Active Firewall Mitigation:** Advisory playbooks displayed; automated command execution reserved for future phases.

### NOT IMPLEMENTED (Post-Mid-Semester Scope)
* [ ] **Phase 5:** Agentic AI Autonomous Decision Loop (LLM-driven incident reasoning).
* [ ] **Phase 6:** Automated Operating System Firewall Enforcement (`iptables` / Windows Defender Firewall API).
* [ ] **Phase 7:** Production FastAPI / Celery / Redis backend.
* [ ] **Phase 8:** Multi-tenant database & authentication system.
* [ ] **Phase 9:** End-to-end hardware / network testbed deployment.

---

## 20. Future Roadmap

* **Phase 5: Agentic AI Layer:** Integrate an agentic reasoning loop (using an LLM or decision agent) that consumes the MITRE technique, severity, and SHAP features to formulate dynamic response plans.
* **Phase 6: Simulated Response Execution:** Implement containment scripts capable of issuing simulated or local sandbox firewall rules (e.g., blocking attacking IPs, throttling bandwidth, closing exposed ports).
* **Phase 7: Backend Microservice:** Refactor `api.py` into a production-grade FastAPI service with WebSocket streaming for live packet flows.
* **Phase 8: SOC Platform & Persistent DB:** Connect a persistent database (PostgreSQL/MongoDB) for historical incident logging and alert forensics.
* **Phase 9: Live Network Packet Ingestion:** Connect a packet sniffer (e.g., `Scapy` or `PyShark`) to inspect real network traffic on local interfaces.

---

## 21. Important Code Relationships

### End-to-End Prediction Flow:
```
User clicks "Draw Random Flow" or Live Sniffer polls (frontend/src/App.jsx)
  │
  ▼
GET /api/random-sample OR GET /api/live-traffic
  │
  ▼
Features vector aligned against FEAT_COLS (src/api.py)
  │
  ├──▶ Model Inference: XGB_MODEL & LGB_MODEL (models/xgb_model.pkl, lgb_model.pkl)
  │      └── Predicted probabilities averaged -> Soft Voting Consensus
  │
  ├──▶ SHAP Attribution: get_shap_reasoning(pred_label, feats)
  │      └── Returns primary/secondary drivers and key signal metrics
  │
  └──▶ Threat Mapping: MITRE_MAP[pred_label] (src/mitre_mapping.json)
         └── Returns Technique ID, Tactic, Severity, Action Playbook
  │
  ▼
api.py serializes consolidated JSON response
  │
  ▼
App.jsx updates React state (prediction, liveNetworkStats, isAttack)
  │
  ▼
DOM re-renders: Alert Banner updates, Confidence Meter animates,
MITRE Playbook displays mitigation advice
```

---

## 22. AI Operating Instructions

Any future AI assistant (ChatGPT, Claude, Gemini, Cursor, Codex) working on this repository must adhere to the following rules:

1. **Read this Document First:** Always consult `PROJECT_CONTEXT.md` before making architectural assumptions or proposing refactors.
2. **Inspect Actual Code:** Check the actual files before modifying them. In particular, remember:
   * Target dataset column name has a leading space: `' Label'`.
   * Backend API runs on port `5050`, frontend on port `5173`.
   * Live sniffer excludes internal ports `5050` and `5173` to prevent self-triggering.
3. **Preserve Working Architecture:** Do not delete, overwrite, or refactor trained models (`models/*.pkl`) or generated charts (`outputs/*`) unless explicitly instructed.
4. **Do Not Introduce Unnecessary Dependencies:** The backend intentionally uses Python's standard library `http.server` to eliminate complex environment drift.
5. **Maintain Separation of Concerns:**
   * Data preparation lives in `src/preprocess.py`.
   * Model training lives in `src/train_models.py`.
   * Threat intelligence lives in `src/mitre_mapping.json` and `src/mitre_lookup.py`.
   * API endpoints and Live Sniffer live in `src/api.py`.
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
