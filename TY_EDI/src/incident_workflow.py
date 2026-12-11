"""Investigate recorded detections and store approval-gated simulations."""

from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from urllib.request import ProxyHandler, Request, build_opener
from uuid import UUID

from protected_search import MAX_QUERY_LENGTH, SEARCH_PATH
from response_rehearsal import policy_description, replay


WEB_LABELS = {"SQL Injection", "XSS"}
WAF_PLAYBOOK = {
    "id": "preview_waf",
    "title": "Simulate a temporary WAF rule",
    "preview": "Preview a rule that would block matching requests against the demo web application.",
    "operation": "Send ordinary test requests through the demo web app before and after applying the rehearsal rule.",
    "impact": "Potential exposure or modification of application data.",
    "reason": "A WAF preview tests whether matching web requests can be blocked while a benign request still passes.",
    "checks": {
        "web_logs": "Review web application and WAF logs for matching requests.",
        "database_logs": "Review application errors and database audit logs for corroborating activity.",
    },
}
RATE_LIMIT_PLAYBOOK = {
    "id": "preview_rate_limit",
    "title": "Rate-limit traffic to the demo service",
    "preview": "Apply a request cap to a mock service and check that ordinary traffic still passes.",
    "operation": "Replay the same timed event trace through the network policy. Check whether excess traffic is dropped and the HTTPS health check still passes.",
    "impact": "Potential degradation or loss of service availability.",
    "reason": "Rate limiting tests whether excess traffic can be reduced while ordinary traffic still passes.",
    "checks": {
        "service_metrics": "Review service saturation and packet loss around the detection.",
        "traffic_history": "Compare recorded request volume with the service baseline.",
    },
}
AUTH_PLAYBOOK = {
    "id": "preview_auth_limit",
    "title": "Simulate login throttling",
    "preview": "Throttle repeated failures in a mock login service and check that an ordinary login still passes.",
    "operation": "Run the mock login attempts again with throttling. Check that an ordinary login still succeeds.",
    "impact": "Potential unauthorized account access if credentials were guessed.",
    "reason": "Login throttling tests whether repeated attempts can be limited while a normal login still succeeds.",
    "checks": {
        "auth_logs": "Review failed logins and any later successful sign-ins in the authentication logs.",
        "account_activity": "Correlate affected accounts with their recent sign-in activity.",
    },
}
REVIEW_PLAYBOOK = {
    "id": "preview_review",
    "title": "Simulate escalation for analyst review",
    "preview": "Preview a handoff of the detection evidence and recommended manual checks.",
    "operation": "Add an evidence record to the mock analyst queue and verify that one case was added.",
    "impact": "The affected service and potential impact need analyst confirmation.",
    "reason": "An analyst handoff preserves the evidence for review when recorded traffic gives limited confirmation.",
    "checks": {
        "service_logs": "Review the affected service’s logs for corroborating activity.",
        "traffic_history": "Compare the pattern with related traffic in the same time window.",
    },
}
ISOLATION_PLAYBOOK = {
    "id": "preview_service_isolation",
    "title": "Simulate isolating the affected service",
    "preview": "Test containment against an affected mock service and an unrelated control service.",
    "operation": "Run mock requests before and after isolation. Check that requests to the affected service are blocked and the unrelated service remains reachable.",
    "impact": "Potential compromise of the affected service or host.",
    "reason": "Service isolation tests containment for suspected exploitation while checking that an unrelated service stays reachable.",
    "checks": {
        "service_logs": "Review application and service logs for corroborating activity.",
        "host_events": "Review host audit events for unexpected changes or processes.",
    },
}
PLAYBOOKS = {plan["id"]: plan for plan in (WAF_PLAYBOOK, RATE_LIMIT_PLAYBOOK, AUTH_PLAYBOOK, REVIEW_PLAYBOOK, ISOLATION_PLAYBOOK)}


def response_for(label):
    if label in WEB_LABELS:
        return WAF_PLAYBOOK
    if label.startswith("DDoS ") or label in {"DoS", "ICMP Flood", "SYN Flood"}:
        return RATE_LIMIT_PLAYBOOK
    if label in {"FTP Brute Force", "SSH Brute Force"}:
        return AUTH_PLAYBOOK
    return REVIEW_PLAYBOOK


def response_options(label):
    default = response_for(label)
    if label in {"Remote Code Execution", "FTP Exploitation"}:
        return (ISOLATION_PLAYBOOK, default)
    return (default, REVIEW_PLAYBOOK) if default is not REVIEW_PLAYBOOK else (default,)


TRAFFIC_FIXTURES = {
    "preview_waf": ("Matching web requests", "Benign web requests", 3, 0),
    "preview_rate_limit": ("Burst requests", "Ordinary requests", 5, 2),
    "preview_auth_limit": ("Repeated login attempts", "Ordinary logins", 4, 1),
    "preview_service_isolation": ("Requests to affected service", "Requests to unrelated service", 3, 0),
}


def response_setting(playbook_id):
    if playbook_id == "preview_review":
        return {"label": "Handoff priority", "default": "Normal", "choices": ["Normal", "High", "Urgent"]}
    _, _, count, allowance = TRAFFIC_FIXTURES[playbook_id]
    return {"label": "Matching events allowed per second", "default": allowance, "choices": list(range(count))}


def simulate_response(playbook_id, setting=None, label=""):
    """Run the policy on a bounded rehearsal and check its decisions."""
    if setting is None:
        setting = response_setting(playbook_id)["default"]
    if playbook_id == "preview_review":
        queue = []
        before = len(queue)
        queue.append({"incident_evidence": "mock record", "status": "awaiting analyst", "priority": setting})
        after = len(queue)
        return {"passed": after == before + 1 and queue[-1]["priority"] == setting,
                "detail": f"Mock analyst queue entries: {before} before, {after} after. Priority: {setting}.",
                "measurement": "Mock analyst queue entries", "before": before, "after": after}

    flagged, control, flagged_count, _ = TRAFFIC_FIXTURES[playbook_id]
    events = replay(playbook_id, flagged_count, setting, label)
    before = sum(event["type"] == "attack" and event["before"] == "Allowed" for event in events)
    after = sum(event["type"] == "attack" and event["after"] == "Allowed" for event in events)
    control_count = sum(event["type"] == "control" and event["after"] == "Allowed" for event in events)
    detail = (
        f"Mock allowed events ({flagged}): {before} before, {after} after. "
        f"Control ({control}): {control_count} of 1 allowed."
    )
    return {"passed": after == setting < before and control_count == 1, "detail": detail, "events": events,
            "policy": policy_description(playbook_id, setting, label),
            "measurement": f"Mock allowed events ({flagged})", "before": before, "after": after,
            "control": {"name": control, "allowed": control_count, "total": 1}}


class WorkflowError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


class Investigator:
    def __init__(self, port=None, api_key=None):
        self.port = port
        self.api_key = api_key

    def investigate(self, prediction):
        label = prediction["prediction"]
        playbook = response_for(label)
        evidence = prediction["attributions"]
        focus = next((i for i, item in enumerate(evidence) if item["raw_score_contribution"] > 0), 0)
        check = next(iter(playbook["checks"]))
        engine = "Evidence rules"
        if self.port and evidence:
            selected = self._select_response(prediction, response_options(label))
            if selected:
                playbook, focus, check = selected
                engine = "Local language model"

        mapping = prediction["mitre"]
        severity = mapping["severity"] if mapping else "unassessed"
        if prediction["confidence"] < 80:
            severity = "needs review"
        return {
            "engine": engine,
            "severity": severity,
            "impact": playbook["impact"],
            "summary": (
                f"LightGBM classified the recorded packet as {label} "
                f"with {prediction['confidence']:.2f}% model probability."
            ),
            "focus": evidence[focus] if evidence else None,
            "followup": playbook["checks"][check],
            "response_source": engine,
            "response_reason": playbook["reason"],
            "limitation": "Recorded packet features cannot verify exploitation or identify a live target.",
            "playbook": {key: playbook[key] for key in ("id", "title", "preview", "operation")},
        }

    def _select_response(self, prediction, options):
        evidence = prediction["attributions"]
        focus_ids = [f"feature_{i}" for i in range(len(evidence))]
        allowed = {f"{plan['id']}:{check}": (plan, check) for plan in options for check in plan["checks"]}
        schema = {
            "type": "object",
            "properties": {
                "focus": {"type": "string", "enum": focus_ids},
                "decision": {"type": "string", "enum": list(allowed)},
            },
            "required": ["decision", "focus"],
            "additionalProperties": False,
        }
        content = {
            "prediction": prediction["prediction"],
            "probability": prediction["confidence"],
            "mitre": (prediction["mitre"] or {}).get("technique_id"),
            "features": dict(zip(focus_ids, evidence)),
            "options": {key: {"action": plan["title"], "why": plan["reason"], "followup": plan["checks"][check]}
                        for key, (plan, check) in allowed.items()},
        }
        body = {
            "model": "aegis-local",
            "messages": [
                {"role": "system", "content": (
                    "Triage a recorded network detection. Choose one listed simulation playbook based on the suspected "
                    "attack and its evidence. Prefer the matching defensive preview when the attack is clear, or analyst "
                    "handoff when the evidence is uncertain. Choose a supporting feature. Return only the decision ID "
                    "that pairs the selected playbook with its follow-up, and the focus ID, as JSON."
                )},
                {"role": "user", "content": json.dumps(content, ensure_ascii=True)},
            ],
            "response_format": {"type": "json_schema", "json_schema": {"name": "triage", "schema": schema}},
            "temperature": 0,
            "max_tokens": 110,
        }
        request = Request(
            f"http://127.0.0.1:{self.port}/v1/chat/completions",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"},
        )
        if self.api_key:
            request.add_header("Authorization", f"Bearer {self.api_key}")
        try:
            opener = build_opener(ProxyHandler({}))
            with opener.open(request, timeout=15) as response:
                output = json.load(response)["choices"][0]["message"]["content"]
            selected = json.loads(output)
            plan, check = allowed[selected["decision"]]
            return plan, focus_ids.index(selected["focus"]), check
        except (OSError, ValueError, TypeError, LookupError):
            return None


class IncidentStore:
    def __init__(self, path, detector, investigator):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.detector = detector
        self.investigator = investigator
        with closing(self._connect()) as db, db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS incidents (
                    id INTEGER PRIMARY KEY,
                    request_id TEXT NOT NULL UNIQUE,
                    sample_id INTEGER NOT NULL,
                    sample_name TEXT NOT NULL,
                    dataset_label TEXT NOT NULL,
                    prediction TEXT NOT NULL,
                    investigation TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    decision TEXT,
                    note TEXT,
                    outcome TEXT
                );
                CREATE TABLE IF NOT EXISTS incident_events (
                    id INTEGER PRIMARY KEY,
                    incident_id INTEGER NOT NULL REFERENCES incidents(id),
                    stage TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS search_policies (
                    incident_id INTEGER PRIMARY KEY REFERENCES incidents(id),
                    applied_at TEXT NOT NULL,
                    rolled_back_at TEXT
                );
                CREATE UNIQUE INDEX IF NOT EXISTS one_active_search_policy
                    ON search_policies ((1)) WHERE rolled_back_at IS NULL;
            """)
            db.execute("BEGIN IMMEDIATE")
            columns = {row["name"] for row in db.execute("PRAGMA table_info(incidents)")}
            if "verification" not in columns:
                db.execute("ALTER TABLE incidents ADD COLUMN verification TEXT")

    def _connect(self):
        db = sqlite3.connect(self.path)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        return db

    @staticmethod
    def _event(db, incident_id, stage, detail):
        db.execute(
            "INSERT INTO incident_events(incident_id, stage, detail, created_at) VALUES (?, ?, ?, ?)",
            (incident_id, stage, detail, datetime.now(timezone.utc).isoformat()),
        )

    def list(self):
        with closing(self._connect()) as db:
            return [
                {
                    "id": row["id"], "status": row["status"], "sample_name": row["sample_name"],
                    "label": json.loads(row["prediction"])["prediction"], "created_at": row["created_at"],
                }
                for row in db.execute(
                    "SELECT id, status, sample_name, prediction, created_at FROM incidents ORDER BY id DESC"
                )
            ]

    def get(self, incident_id):
        with closing(self._connect()) as db:
            db.execute("BEGIN")
            row = db.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if row is None:
                raise WorkflowError(404, "Incident not found.")
            result = dict(row)
            result.pop("request_id")
            for column in ("prediction", "investigation"):
                result[column] = json.loads(result[column])
            result["verification"] = json.loads(result["verification"]) if result["verification"] else None
            proposed = result["investigation"]["playbook"]["id"]
            label = result["prediction"]["prediction"]
            if proposed == "preview_waf" and label in WEB_LABELS:
                result["endpoint_policy"] = {"path": SEARCH_PATH, "max_query_length": MAX_QUERY_LENGTH,
                                             "available": result["decision"] is None}
                policy = db.execute("SELECT applied_at, rolled_back_at FROM search_policies WHERE incident_id = ?",
                                    (incident_id,)).fetchone()
                if policy:
                    result["endpoint_policy"].update(dict(policy))
            if proposed in PLAYBOOKS:
                result["proposal_setting"] = response_setting(proposed)
                result["proposal_policy"] = policy_description(proposed, result["proposal_setting"]["default"], label)
            if result["decision"] is None:
                result["response_options"] = [{"id": plan["id"], "title": plan["title"], "setting": response_setting(plan["id"])}
                                              for plan in response_options(label)]
            result["source"] = "Recorded dataset simulation"
            result["events"] = [dict(event) for event in db.execute(
                "SELECT stage, detail, created_at FROM incident_events WHERE incident_id = ? ORDER BY id",
                (incident_id,),
            )]
            return result

    def report(self, incident_id):
        case = self.get(incident_id)
        research = case["investigation"]
        mapping = case["prediction"]["mitre"]
        lines = [
            f"AEGIS incident #{case['id']}", "Recorded dataset simulation",
            f"Sample: {case['sample_name']}", f"Dataset label: {case['dataset_label']}",
            f"Investigation method: {research['engine']}", research["summary"],
            f"Suggested severity: {research['severity']}",
        ]
        if mapping and mapping["technique_id"]:
            lines.append(f"Suggested MITRE ATT&CK mapping: {mapping['technique_id']} {mapping['technique_name']}")
        else:
            lines.append("MITRE ATT&CK mapping: Insufficient context for a technique.")
        if research.get("impact"):
            lines.append(f"Potential impact: {research['impact']}")
        if research["focus"]:
            focus = research["focus"]
            lines.append(f"Priority evidence: {focus['feature']} = {focus['value']} "
                         f"(raw score contribution {focus['raw_score_contribution']:+.4f})")
        lines.append("Detection evidence (LightGBM raw-score contributions)")
        lines.extend(f"  {item['feature']} = {item['value']} ({item['raw_score_contribution']:+.4f})"
                     for item in case["prediction"]["attributions"])
        lines.extend([
            f"Follow-up: {research['followup']}", research["limitation"],
            f"Proposed response: {research['playbook']['title']}", research["playbook"]["preview"],
            *([f"Response selected by: {research['response_source']}", f"Why: {research['response_reason']}"]
              if research.get("response_source") else []),
            f"Decision: {case['decision'] or 'Awaiting review'}",
            f"Reviewer note: {case['note'] or 'None'}",
            f"Outcome: {case['outcome'] or 'Pending review'}",
        ])
        if case["verification"]:
            verification = case["verification"]
            if verification.get("action"):
                action = verification["action"]
                lines.extend([f"Action run: {action['title']}", f"{action['setting_label']}: {action['value']}"])
            if verification.get("policy"):
                policy = verification["policy"]
                lines.extend([f"Policy scope: {policy['match']}", f"Rule: {policy['rule']}"])
            lines.append(f"Verification: {'Passed' if verification['passed'] else 'Failed'}")
            lines.append(verification["detail"])
        endpoint = case.get("endpoint_policy", {})
        if endpoint.get("applied_at"):
            lines.extend([f"Search endpoint: {endpoint['path']}",
                          f"Approved query length limit: {endpoint['max_query_length']}",
                          f"Applied: {endpoint['applied_at']}",
                          f"Rolled back: {endpoint['rolled_back_at'] or 'Still active'}"])
        lines.extend(["", "Timeline"])
        lines.extend(f"{event['created_at']} | {event['stage']} | {event['detail']}" for event in case["events"])
        return "\n".join(lines) + "\n"

    def open(self, sample_id, request_id):
        if type(sample_id) is not int or sample_id < 1:
            raise WorkflowError(400, "Choose a valid recorded sample ID.")
        try:
            request_id = UUID(request_id).hex
        except (AttributeError, TypeError, ValueError):
            raise WorkflowError(400, "A valid investigation request ID is required.") from None
        with closing(self._connect()) as db:
            existing = db.execute("SELECT id, sample_id FROM incidents WHERE request_id = ?", (request_id,)).fetchone()
        if existing:
            return self._replay(existing, sample_id), False

        sample = self.detector.sample_by_id(sample_id)
        prediction = self.detector.predict(sample["features"])
        if not prediction["is_attack"]:
            raise WorkflowError(409, "LightGBM predicted benign traffic for this sample.")
        investigation = self.investigator.investigate(prediction)
        now = datetime.now(timezone.utc).isoformat()
        with closing(self._connect()) as db, db:
            insert = db.execute("""
                INSERT INTO incidents(request_id, sample_id, sample_name, dataset_label, prediction, investigation,
                                      status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 'awaiting_review', ?)
                ON CONFLICT(request_id) DO NOTHING
            """, (request_id, sample_id, sample["sample_id"], sample["true_label"],
                  json.dumps(prediction), json.dumps(investigation), now))
            created = bool(insert.rowcount)
            if created:
                incident_id = insert.lastrowid
                self._event(db, incident_id, "Detection recorded", f"LightGBM flagged {prediction['prediction']}.")
                self._event(db, incident_id, "Investigation complete",
                            f"{investigation['engine']} selected the proposed simulation, priority evidence, and follow-up.")
                self._event(db, incident_id, "Awaiting review",
                            f"Proposed dry run: {investigation['playbook']['title']}.")
            else:
                existing = db.execute("SELECT id, sample_id FROM incidents WHERE request_id = ?", (request_id,)).fetchone()
                incident_id = existing["id"]
        case = self.get(incident_id) if created else self._replay(existing, sample_id)
        return case, created

    def _replay(self, existing, sample_id):
        if existing["sample_id"] != sample_id:
            raise WorkflowError(409, "That request ID belongs to another sample.")
        return self.get(existing["id"])

    def active_search_policy(self):
        with closing(self._connect()) as db:
            row = db.execute("SELECT incident_id FROM search_policies WHERE rolled_back_at IS NULL").fetchone()
        return dict(row) if row else None

    def deploy_search_policy(self, incident_id, note=""):
        if not isinstance(note, str) or len(note) > 500:
            raise WorkflowError(400, "Use a reviewer note of up to 500 characters.")
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT decision, investigation, prediction FROM incidents WHERE id = ?",
                             (incident_id,)).fetchone()
            if row is None:
                raise WorkflowError(404, "Incident not found.")
            if row["decision"] == "approve_policy" and db.execute(
                "SELECT 1 FROM search_policies WHERE incident_id = ? AND rolled_back_at IS NULL", (incident_id,)
            ).fetchone():
                pass
            elif row["decision"] is not None:
                raise WorkflowError(409, "This incident already has a recorded decision.")
            else:
                if (json.loads(row["prediction"])["prediction"] not in WEB_LABELS
                    or json.loads(row["investigation"])["playbook"]["id"] != "preview_waf"):
                    raise WorkflowError(409, "The search policy requires a proposed web response.")
                if db.execute("SELECT 1 FROM search_policies WHERE rolled_back_at IS NULL").fetchone():
                    raise WorkflowError(409, "Roll back the current endpoint policy before approving a replacement.")
                db.execute("INSERT INTO search_policies(incident_id, applied_at) VALUES (?, ?)",
                           (incident_id, datetime.now(timezone.utc).isoformat()))
                db.execute("UPDATE incidents SET decision = 'approve_policy', status = 'policy_active', outcome = ?, note = ? WHERE id = ?",
                           ("Search endpoint policy applied after analyst approval.", note.strip(), incident_id))
                self._event(db, incident_id, "Endpoint policy applied",
                            f"Requests to {SEARCH_PATH} with queries longer than {MAX_QUERY_LENGTH} characters return HTTP 403.")
        return self.get(incident_id)

    def rollback_search_policy(self, incident_id):
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            state = db.execute("SELECT rolled_back_at FROM search_policies WHERE incident_id = ?", (incident_id,)).fetchone()
            if state is None:
                raise WorkflowError(409, "This incident has no endpoint policy to roll back.")
            if state["rolled_back_at"] is None:
                db.execute("UPDATE search_policies SET rolled_back_at = ? WHERE incident_id = ?",
                           (datetime.now(timezone.utc).isoformat(), incident_id))
                db.execute("UPDATE incidents SET status = 'policy_rolled_back', outcome = ? WHERE id = ?",
                           ("Search endpoint policy rolled back by the analyst.", incident_id))
                self._event(db, incident_id, "Endpoint policy rolled back", "The search endpoint no longer enforces this incident’s rule.")
        return self.get(incident_id)

    def review(self, incident_id, decision, note="", changes=None):
        if decision not in ("approve", "approve_with_changes", "reject") or not isinstance(note, str) or len(note) > 500:
            raise WorkflowError(400, "Choose a valid review decision and a note of up to 500 characters.")
        if (decision == "approve_with_changes") != (changes is not None):
            raise WorkflowError(400, "Send changes only with approval with changes.")
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT decision, investigation, prediction, verification FROM incidents WHERE id = ?", (incident_id,)).fetchone()
            if row is None:
                raise WorkflowError(404, "Incident not found.")
            plan = None
            value = None
            if decision != "reject":
                investigation = json.loads(row["investigation"])
                plan = PLAYBOOKS.get(investigation["playbook"]["id"])
                if not plan:
                    raise WorkflowError(409, "The proposed simulation is unavailable.")
                value = response_setting(plan["id"])["default"]
            label = json.loads(row["prediction"])["prediction"]
            if decision == "approve_with_changes":
                available = {option["id"]: option for option in response_options(label)}
                if not isinstance(changes, dict) or changes.keys() != {"playbook_id", "value"}:
                    raise WorkflowError(400, "Choose a response and a supported setting.")
                requested = changes["playbook_id"]
                if not isinstance(requested, str) or requested not in available:
                    raise WorkflowError(400, "That response is unavailable for this detection.")
                plan = available[requested]
                value = changes["value"]
                choices = response_setting(requested)["choices"]
                if type(value) is not type(choices[0]) or value not in choices:
                    raise WorkflowError(400, "Choose a supported setting.")
                proposed = investigation["playbook"]["id"]
                if requested == proposed and value == response_setting(proposed)["default"]:
                    raise WorkflowError(400, "Change the response or its setting before approving with changes.")
            if row["decision"] is not None:
                if row["decision"] != decision:
                    raise WorkflowError(409, "This incident already has a recorded decision.")
                if decision == "approve_with_changes":
                    action = json.loads(row["verification"])["action"]
                    if (action["id"], action["value"]) != (plan["id"], value):
                        raise WorkflowError(409, "This incident was already approved with different changes.")
            else:
                self._apply_review(db, incident_id, decision, note.strip(), plan, value, label)
        return self.get(incident_id)

    def _apply_review(self, db, incident_id, decision, note, plan, value, label):
        verification = None
        if plan is not None:
            setting_label = response_setting(plan["id"])["label"]
            action = {"id": plan["id"], "title": plan["title"], "setting_label": setting_label, "value": value}
            edited = decision == "approve_with_changes"
            self._event(db, incident_id, "Approved with changes" if edited else "Approved by local reviewer",
                        f"{plan['title']}. {setting_label}: {value}.")
            if plan["id"] in {"preview_rate_limit", "preview_auth_limit"}:
                result = simulate_response(plan["id"], value, label)
            else:
                result = simulate_response(plan["id"], value) if edited else simulate_response(plan["id"])
            result["action"] = action
            passed, detail = result["passed"], result["detail"]
            verification = json.dumps(result)
            status = "dry_run_completed" if passed else "dry_run_failed"
            outcome = "Dry run completed. No live mitigation applied." if passed else (
                "Dry-run verification failed. Review the simulated outcome."
            )
            self._event(db, incident_id, "Dry run verified" if passed else "Dry run verification failed", detail)
        else:
            status = "rejected"
            outcome = "The reviewer rejected the proposed response. No dry run was executed."
            self._event(db, incident_id, "Rejected by local reviewer", outcome)
        db.execute(
            "UPDATE incidents SET decision = ?, note = ?, status = ?, outcome = ?, verification = ? WHERE id = ?",
            (decision, note, status, outcome, verification, incident_id),
        )
