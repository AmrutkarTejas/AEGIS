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

The dashboard serves one 16-class LSNM2024 v2 LightGBM packet-and-context classifier. Inference uses [the finalized weights](models/lsnm2024_final/lightgbm.txt) and [the matching metrics](outputs/lsnm2024_final/metrics.json). The split uses 151,209 training packets, 37,923 validation packets, and 48,003 test packets. The validation set selects the boosting round count. The test set contains separate rows from capture files that also supplied training data. Overall test accuracy is **91.75%**. The report includes the confusion matrix and recall for every class. The launcher verifies the finalized model and recorded-only mode before reporting readiness.

To reproduce the finalized model on the prepared chronological split, run:

```powershell
.\venv\Scripts\python.exe -B -u src/train_lsnm2024_context.py --original-test --finalize-lightgbm --rounds 100 --threads 4 --cache data/lsnm2024_v2/original_test_context.npz
```

On a fresh checkout, create a Python virtual environment and install `lightgbm`, `numpy`, and `psutil`. Run `npm ci` from `frontend` to install the dashboard dependencies. Reproducing training also uses `scikit-learn` and `xgboost` because the shared training module supports the older comparison runs.

Start the demo with `.\Start-Demo.ps1`. **Detection** shows model results, feature contributions, and response guidance for recorded test packets. **Model evaluation** shows LightGBM scores on the within-capture benchmark and the separate CSV holdout benchmark.

The prepared feature samples are derived from LSNM2024 v2 by Qasem Abu Al-Haija, Zaid Masoud, Assim Yasin, Karam Alesawi, and Yousef Alkarnawi (2025). The source dataset is available under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) from the [authors’ Mendeley Data release](https://doi.org/10.17632/7pzyfvv9jn.2).

The earlier CICIDS2017-style training and evaluation scripts remain available separately from dashboard inference.

## Faculty demo

### Live IPv4 monitoring on Windows

From Administrator PowerShell in the project directory, run
`.\Start-Demo.ps1 -LiveCapture`. In the dashboard, open **Live Monitor**,
select an active local IPv4 interface, then click **Start capture**. Use
**Pause capture** to close the capture socket. No capture starts automatically.

This mode reads IPv4 headers from the selected interface. It shares the
training-time five-second context logic and checks up to 40 candidate packets
per second. For TCP, the candidate check tracks completed, refused, and
incomplete connection attempts. The alert list shows only incidents whose
traffic evidence agrees with repeated LightGBM predictions. Live incidents
show Qwen's recommendation for review in read-only mode. The separate terminal simulations exercise
the local HTTP enforcement and rollback tools.

Live accuracy must be evaluated on live traffic. This Windows capture source
does not provide Ethernet or ARP frames or encrypted HTTP application fields.
Use a controlled, authorized environment if you have live test traffic.

### Three terminal-driven scenarios

Run `.\Start-Demo.ps1` once. In a second PowerShell terminal, run these from the
project directory, one scenario at a time:

```powershell
.\venv\Scripts\python.exe -B -u src/run_demo.py port-scan --wait
.\venv\Scripts\python.exe -B -u src/run_demo.py icmp-flood --wait
.\venv\Scripts\python.exe -B -u src/run_demo.py sql-injection --wait
```

Each run generates five synthetic feature observations and sends them to the
actual LightGBM inference API. The expected label is evaluated separately.
Open the incident link printed by the terminal. Read the lab evidence and
recommendation, click **Approve and apply lab response**, and wait for the
terminal to report the active HTTP check. Then click **Roll back lab response**
and verify the target returns to HTTP 200. The control should stay at HTTP 200.

To compare decisions for the same detection, click **Compare with scheduled
activity** in the incident. This opens a second incident with the same detector
input and a different lab evidence fixture. The history labels both cases.
For a flood case, choose **Limit request rate**, approve, and click **Test three requests**.
A fresh active window allows the first request and rate limits the next two.
The control and read-only paths stay available. Rollback allows all three again.

### Recorded packet walkthrough

For the approval and rollback walkthrough, choose **MITM ARP Spoofing** (recorded
test packet #4,386) in **Detection**, analyze it, and choose **Investigate**.
New lab incidents show the inventory and activity checks. Qwen picks an extra
read-only lookup before recommending an allowed action and citing a finding.
The dashboard shows which options were available, what each option changes,
and whether Qwen or the fallback rules supplied the recommendation. The analyst
can approve the proposed response, select another permitted response, or reject.

1. Click **Test lab access**. The target and control both return HTTP 200.
2. Approve a restriction or isolation and click **Test lab access**. The target
   returns HTTP 403 and the control remains HTTP 200. Read-only access is available
   for a restriction and blocked for isolation.
3. Click **Roll back lab response** and check again. Both return HTTP 200. The
   timeline records approval, enforcement, and rollback.

The ARP lab fixture compares the observed peer binding with a trusted binding.
The approved policy enforces access on AEGIS-owned loopback HTTP endpoints.
Detection uses a recorded packet, and the access check measures application
containment. Open a new investigation to try the lab action for an older case.

Run `.\Start-Demo.ps1` from this project directory and open [AEGIS](http://127.0.0.1:5173/).

1. In **Detection**, analyze **Benign demo** (test packet #1,767).
2. Select **SQL Injection · recorded** (test packet #36,506) or **ICMP Flood · recorded** (test packet #28,694), select **Analyze sample**, and choose **Investigate**.
3. Read the SHAP contributions and the proposed lab action. Use **Check lab access**, approve the lab policy, check again, roll back, then repeat the access check. The alternative policy replay has its own approval and edit flow. Older web incidents can also show the original search length policy.
4. Compare the target and control results before enforcement, during enforcement, and after rollback. Open **Incident details and report** for the timeline, MITRE mapping, and report download.

Incidents are stored in `.aegis-local/incidents.sqlite3`. The launcher uses recorded detections and disables host socket monitoring for the rehearsal. The ICMP Flood rehearsal evaluates timed synthetic ingress events against the approved protocol, destination, and rate limit. The HTTPS health check exercises the same destination outside the policy scope. The web rehearsal runs ordinary requests through an in-process demo application and displays HTTP 200 or HTTP 403. Analyst handoffs use a rehearsal queue. Reports include the approved scope, rule, review decision, and verification results. The rehearsal uses the Python standard library and requires no paid service.

The launcher uses the local language model when `.aegis-local/llama/llama-server.exe` and `.aegis-local/investigator.gguf` are present. The portable runner comes from [llama.cpp](https://github.com/ggml-org/llama.cpp/releases/tag/b13146) and the model is [Qwen2.5-0.5B-Instruct Q4_K_M](https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF). Qwen selects a permitted simulation and its follow-up using the predicted attack and feature evidence. The dashboard shows the selected action, its purpose, and the priority evidence in **Why this action?**. On approval, built-in Python fixtures compute the dry-run results in memory. Use `.\Start-Demo.ps1 -RulesOnly` to run with the deterministic response rules when starting from stopped services.

The prototype uses one LightGBM detector, a local reviewer, and SQLite. Reports download as plain text. The model evaluation page identifies the benchmark used by the dashboard and shows the separate mixed CSV holdout as a generalization check. Dataset split counts and recall by class are available under each benchmark.

## LightGBM capture-holdout experiment

**Model 1** is the 58.74% mixed-holdout LightGBM checkpoint in `models/model_1/`. It contains the original LightGBM weights and evaluation report. “Go back to model 1” refers to this checkpoint.

The [capture-holdout report](outputs/lsnm2024_holdout_lightgbm/metrics.json) uses the same 173,419 training, 58,581 validation, and 85,143 test packets as the earlier mixed benchmark. Three whole CSVs account for 38,186 test packets. The remaining test packets come from later time segments of captures used for training. Application metadata and causal flow history are added to the packet features. The training script selects one candidate using validation and scores the saved winner on the test packets.

| Test partition | Baseline accuracy | Updated accuracy |
|---|---:|---:|
| Mixed CSV and time holdout | 57.15% | 58.74% |
| Whole held-out CSVs only | 12.82% | 16.98% |

The result falls short of the 90% target. The updated model is an experiment with a different input schema. The dashboard uses its existing model.

To reproduce the run with the official archive and the existing `context_sample.npz`, use a separate output directory:

```powershell
.\venv\Scripts\python.exe -B -u src/train_lsnm2024_holdout.py --rounds 100 --threads 4 --output .aegis-local/holdout-reproduction
```

### Independent SQL Injection supplement

The [SCADANet experiment](outputs/lsnm2024_scadanet_transfer/metrics.json) added 383 labeled SQL Injection packets and 407 benign HTTP packets to training. The LSNM2024 validation and test partitions stayed fixed. The validation-selected LightGBM candidate scored 62.66% on the mixed test and 25.70% on the three wholly unseen CSVs. Its benign false-positive rate rose from 1.51% to 15.37%, so Model 1 remains the checkpoint.

CICIoT2023 and CICIDS2017 provide independent recordings with XSS scenarios. This experiment used only packet labels compatible with the existing feature schema. The available CICIDS2017 labels described flows, while the CICIoT2023 capture labels include unrelated background packets. The FTP service-exploitation sources reviewed did not provide packet-level ground truth that could be verified for this run.

### Whole-capture evaluation status

A full 16-class benchmark with disjoint training, validation, and test captures needs at least one independently labeled capture per class in each split. The LSNM2024 archive has 13 classes represented by one CSV each, FTP Exploitation by two, and SQL Injection and XSS by three each. Even treating all 21 CSVs as independent, LSNM2024 alone is short by at least 27 class-by-capture assignments. The publisher lists the same archive checksum for versions 1 and 2. The two bundled raw PCAPs overlap the packet CSVs and cannot supply extra groups.

The [dashboard model backup](models/lsnm2024_dashboard_backup/SHA256SUMS) includes the pre-finalization LightGBM weights, feature and class metadata, demonstration samples, and detector mapping. Reloading it reproduced the backed-up model's predictions. The [original model report](outputs/lsnm2024_original_test/metrics.json) gives per-class recall on the same 48,003 within-capture test packets.

The [whole-capture training entry point](src/train_lsnm2024_disjoint.py) checks that every class is represented in each split before training. Its manifest uses the existing packet CSV audit fields (`file`, `folder`, `rows`, and `labels`) plus `recording_id` and `split`. Assign derived files from the same original recording the same `recording_id`. The script also checks for exact duplicate files across splits, fits categorical mappings from training only, and saves a single LightGBM model selected on validation before computing test metrics. Capture provenance and label equivalence must come from the source records. The stock LSNM2024 audit fails this check, so it yields no new sixteen-class benchmark.

The preceding 25.70% result covers the three wholly unseen CSVs within the mixed benchmark. It is not a full 16-class evaluation in which all three splits are capture-disjoint. The dashboard model and the Model 1 rollback checkpoint are retained pending a replacement evaluated under that protocol.

The saved SCADANet model reproduces the original test confusion matrix. Of its 31,793 test errors, 28,374 came from the three wholly unseen CSVs. FTP Exploitation recall dropped from 99.79% on validation packets from the training capture to 1.06% on the held-out CSV. Wireshark dissected 79 of 135,729 packets in the training-source CSV as FTP, versus 25,574 of 72,074 in the held-out CSV. The held-out SQL Injection and XSS files inherit their labels from their directory and include large amounts of DNS traffic without independent packet-level attack labels. These findings support collecting independently labeled attack sessions and associated benign background before the next training and test cycle.

### Independent four-class flow benchmark

The [flow benchmark](outputs/independent_capture_lightgbm/metrics.json) covers Benign, FTP Exploitation, SQL Injection, and XSS. The February UNSW-NB15 recording supplies all training flows. The January recording supplies all test flows. FTP validation uses the labeled MIT Lincoln Laboratory DARPA week 3 Wednesday recording, and web validation uses the Berkat Enriched CICIDS2017 recordings. This keeps the recording groups separate. UNSW attack flow labels are joined by connection endpoints and overlapping event times from the event ground truth. The test includes 222 attack flows and 222 benign controls sampled from the relevant services.

The selected LightGBM scored **80.18%** accuracy and **79.19%** balanced accuracy. XSS recall was **42.45%**. The DARPA validation file ends in a partial packet and provided only three complete matched FTP attack flows from one session, so FTP validation coverage is limited. This four-class flow model is a separate research artifact from the 16-class packet model used by the dashboard.

Data sources are [UNSW-NB15](https://research.unsw.edu.au/projects/unsw-nb15-dataset), [DARPA IDEVAL](https://archive.ll.mit.edu/ideval/data/1998/training/week3/index.html), and [Enriched CICIDS2017 Web Attacks](https://zenodo.org/records/22730225). The [training script](src/train_independent_capture_flows.py) consumes the downloaded files from the local cache and writes the chosen model and evaluation report to a fresh output directory.

#### Four-class baseline refinement

The [saved 80.18% checkpoint](models/independent_capture_80_18/lightgbm.txt) is the four-class research baseline. On its original 444-flow holdout, 72 of its 88 errors were SQL Injection/XSS swaps, including 58 XSS flows labeled as SQL Injection.

The [refinement evaluator](src/evaluate_flow_baseline_refinement.py) loads the original weights and reconsiders only the subtype of flows already predicted as SQL Injection or XSS. It selects a trial using the independent validation recordings, then compares it against the checkpoint on the same original and later test flows. Both test sets have appeared in earlier reports. The evaluation requires gains in accuracy and balanced accuracy with at least the baseline recall for every class. Trial outputs are stored separately from the checkpoint.

The [packet-statistics trial](outputs/flow_baseline_refinement/metrics.json) scored 79.73% on the original holdout. The [directional timing and byte-count trial](outputs/flow_baseline_directional_refinement_checked/metrics.json) matched the baseline at 80.18% on the original holdout and 30.88% on the later holdout. On the original flows it correctly identified 13 more SQL Injection flows and 13 fewer XSS flows. The preserved checkpoint remains the baseline.

#### Later-capture accuracy

The later CICIDS2017 web flows have different durations and packet counts from the baseline's February UNSW-NB15 training flows. Median benign web flow duration increased from 1.05 to 30.54 seconds. The checkpoint identified none of the 31 benign web flows and assigned 12 of the 62 web flows to FTP Exploitation. Restricting the FTP label on clearly web-port flows alone raised later accuracy from 30.88% to 36.76%.

The [capture-shift evaluator](src/evaluate_flow_capture_shift.py) adds a web-flow LightGBM fallback trained on the February UNSW-NB15 capture and the [independently recorded Berkat web flows](https://zenodo.org/records/22730225). It selects the fallback settings on corrected CSE-CIC-IDS2018 flows and evaluates on the same two prior holdouts. [Results](outputs/flow_capture_shift/metrics.json) show **73.53%** on the later holdout, up from **30.88%**, with 10 of 13 SQL Injection flows recovered. The original holdout improved from **80.18% to 81.31%**, with one fewer correct SQL Injection prediction. The fallback is saved as a research candidate alongside its training-support points. The saved 80.18% model remains the reference checkpoint.

Fifteen of the 18 remaining errors were false alarms on benign flows. The 12 false-alarm web flows had a median duration of 5.77 seconds, close to the 5.01-second median for SQL Injection. A [LightGBM filter](src/evaluate_flow_false_positives.py) uses directional payload byte counts and timing from CICFlowMeter. It corrected all 12 benign web false alarms and missed one additional SQL Injection flow, raising accuracy to **89.71%**. An [FTP reference filter](src/evaluate_ftp_false_positives.py) compares compatible FTP records with labeled DARPA week 3 flows. It corrected the three remaining FTP false alarms. The saved [combined result](outputs/flow_ftp_capture_reference/metrics.json) is **94.12% (64/68)** on the reused later benchmark and **81.31% (361/444)** on the original benchmark. The four remaining errors are all SQL Injection. The original seven-feature records use the prior fallback, and the 80.18% checkpoint is retained. The FTP test covers three attack flows from one session. The reused benchmark has informed development, so this result needs a fresh capture for a generalization claim.

### XSS and SQL Injection follow-up

The original **80.18%** model, metrics, and checksums are saved in `models/independent_capture_80_18/`. In its held-out UNSW-NB15 recording, both web attack classes had a median of ten forward packets and close to half a second of flow duration. The follow-up training script adds directional payload byte counts, packet-size dispersion, inter-arrival timing, and the number of forward packets carrying data. It uses statistical metadata from CICFlowMeter and does not read request or response contents.

The [follow-up training script](src/train_web_flow_capture_holdout.py) uses UNSW-NB15 for FTP training and the Enriched CICIDS2017 recordings for web training. It selects on the corrected CSE-CIC-IDS2018 February 22 web recording and DARPA week 3 Wednesday. It evaluates the selected model and the saved checkpoint on the same fresh corrected CICIDS2017 Thursday web recording and DARPA week 2 Friday. Exact web feature duplicates across the recording splits are removed from training and validation before fitting. The benchmark covers the same four flow classes and keeps the dashboard's 16-class packet detector separate.

On the [fresh test](outputs/xss_directional_capture_lightgbm/metrics.json), the follow-up model scored **75.00%** (51/68), and the saved checkpoint scored **30.88%** (21/68). The improvement came from benign recall (30/34 versus 0/34). Both models found all 18 XSS flows and all three FTP Exploitation flows. Both missed all 13 SQL Injection flows. The follow-up classified nine SQL Injection flows as XSS and four as benign. The test includes one FTP exploitation session and both DARPA recordings end with a partial packet, so only complete records were analyzed.

### Held-out HTTP request benchmark

The [HTTP training script](src/train_http_request_lightgbm.py) fits a three-class LightGBM classifier for Benign, SQL Injection, and XSS. It derives numeric features from the HTTP method, request dimensions, decoded query and body values, punctuation, and vocabulary counts. It also counts vocabulary and punctuation in selected header values. Raw header values, source identifiers, and endpoint text are excluded from the saved model. The script reads the data offline and produces a model and aggregate evaluation metrics.

| Split | Source | Label unit |
|---|---|---|
| Training | [WAMM DS-Augmented-v2](https://github.com/CyShield-Security-R-D/WAMM-Dataset-Repository) | HTTP request |
| Validation | [CICIDS2017 Thursday with corrected labels](https://intrusion-detection.distrinet-research.be/CNS2022/index.html) | HTTP connection flow |
| Test | [ECML/PKDD 2007 challenge](https://www.lirmm.fr/pkdd2007-challenge/) request collection from the [WebRequests archive](https://doi.org/10.60895/REDATA/RWUUSV) | HTTP request |

Each complete source stays in one split. Validation combines request predictions within each flow before comparing them to the published flow labels. The script selects by validation macro-F1 and saves the model before loading the test file. An exact fingerprint audit excludes repeated normalized parameter contents of at least 16 characters across splits.

The [first run](outputs/http_request_lightgbm/metrics.json) scored 21.37%. The feature audit found that ECML's `null` marker was being read as body text and that the WAMM headers carried evidence the first extractor discarded. After correcting these issues, the [revised model](outputs/http_request_lightgbm_verified/metrics.json) reached **56.68% accuracy**, **46.82% balanced accuracy**, and **45.04% macro-F1** on 14,343 parsed requests from the same held-out collection. It recovered 869 of 2,239 SQL Injection requests and 676 of 1,786 XSS requests. The source is independent from the training and validation recordings, and the revised run reuses the first run's test benchmark. Another independently labeled request collection would be needed to measure performance on a fresh benchmark. The saved 80.18% flow checkpoint and the dashboard detector are preserved.

The local inputs are `wamm.db` (the decompressed WAMM release), `ecml-validation.txt` (WebRequests file 388), and `cic17-web-window.pcapng` in `.aegis-local/http-research/`, plus `cic2017-corrected.zip` in `.aegis-local/capture-research/`. The validation capture contains the PCAPNG header and Thursday recording blocks covering about 13:12–13:45 UTC. Wireshark's TShark reads this file offline. Use a fresh output directory to reproduce the run.

```powershell
.\venv\Scripts\python.exe -B -u src/train_http_request_lightgbm.py --output .aegis-local/http-reproduction
```
