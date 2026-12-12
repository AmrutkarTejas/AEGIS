"""Investigate recorded detections and store approval-gated simulations."""

from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sqlite3
from time import time
from urllib.request import ProxyHandler, Request, build_opener
from uuid import UUID

from demo_observations import SCENARIOS, observations
from lab_response import (
    ACTION_TITLES, EVIDENCE_CASES, PROBES, STRATEGIES, RESPONSES as LAB_RESPONSES,
    investigate_lab, lab_followups, lab_request, policy_details,
)
from protected_search import MAX_QUERY_LENGTH, SEARCH_PATH
from response_rehearsal import policy_description, replay


WEB_LABELS = {"SQL Injection", "XSS"}
LIVE_RECOMMENDATIONS = {
    "Port Scan": ("review_exposure", "Review exposed services and consider restricting access from a verified source."),
    "ICMP Flood": ("review_icmp_limit", "Check service impact and consider ICMP rate limiting on the affected managed interface."),
    "SYN Flood": ("review_syn_protection", "Check connection backlog and consider SYN-flood protection on the affected managed service."),
}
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
    if label in {"MITM ARP Spoofing", "Port Scan", "Fuzzing", "Remote Code Execution", "FTP Exploitation"}:
        return ISOLATION_PLAYBOOK
    return REVIEW_PLAYBOOK


def response_options(label):
    default = response_for(label)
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

    def investigate(self, prediction, evidence_case=None, synthetic=False, live_finding=None):
        label = prediction["prediction"]
        playbook = response_for(label)
        lab = LAB_RESPONSES.get(label)
        evidence = prediction["attributions"]
        focus = next((i for i, item in enumerate(evidence) if item["raw_score_contribution"] > 0), 0)
        check = next(iter(playbook["checks"]))
        engine = "Evidence rules"
        explanation = None
        lab_review = (self._investigate_lab(prediction, lab, evidence_case, live_finding)
                      if lab and (evidence_case or live_finding) else None)
        if lab_review:
            explanation = lab_review["reason"] if lab_review["source"] == "Qwen" else None
            engine = "Local language model" if explanation else engine
        elif self.port and evidence:
            selected = self._select_response(prediction, response_options(label), lab)
            if selected:
                playbook, focus, check, explanation = selected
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
                f"LightGBM classified the {'live IPv4 packet' if live_finding else 'simulated observation' if synthetic else 'recorded packet'} as {label} "
                f"with {prediction['confidence']:.2f}% model probability."
            ),
            "focus": evidence[focus] if evidence else None,
            "followup": ("Review the observed traffic and verify target ownership before considering containment."
                         if live_finding else playbook["checks"][check]),
            "response_source": engine,
            "response_reason": playbook["reason"],
            "lab_response": lab.key if lab else None,
            "lab_reason": explanation or (lab.evidence if lab else None),
            "lab_reason_source": "Qwen" if explanation else "Evidence rules",
            "lab_review": lab_review,
            "limitation": ("Passive observation supports review. Network containment requires a verified target and an enforcement integration."
                           if live_finding else "Synthetic features and lab fixtures describe this test run."
                           if synthetic else "Recorded packet features cannot verify exploitation or identify a live target."),
            "playbook": {key: playbook[key] for key in ("id", "title", "preview", "operation")},
        }

    def _investigate_lab(self, prediction, lab, evidence_case, live_finding=None):
        titles = ACTION_TITLES.copy()
        live_option = LIVE_RECOMMENDATIONS.get(prediction["prediction"]) if live_finding else None
        if live_option:
            titles[live_option[0]] = live_option[1]
        evidence = ({"case": "live", "source": "Live IPv4 capture", "risk": "elevated",
                     "checked": [{"id": "activity", "check": "Read observed traffic window", "finding": live_finding}],
                     "allowed": ("monitor", "escalate", live_option[0]) if live_option else ("monitor", "escalate")}
                    if live_finding else investigate_lab(lab, evidence_case))
        actions = evidence["allowed"]
        action = ("escalate" if live_finding else
                  {"corroborated": "restrict", "ambiguous": "escalate", "expected": "monitor"}[evidence_case])
        evidence_id = "activity"
        source = "Evidence rules"
        if not live_finding:
            self._check_lab_evidence(prediction, lab, evidence)
        findings = {check["id"]: check["finding"] for check in evidence["checked"]}
        reason = findings[evidence_id]
        if self.port:
            schema = {
                "type": "object",
                "properties": {"action": {"type": "string", "enum": list(actions)},
                               "evidence": {"type": "string", "enum": list(findings)},
                               "reason": {"type": "string", "maxLength": 180}},
                "required": ["action", "evidence", "reason"],
                "additionalProperties": False,
            }
            result = self._complete(schema, (
                "Review the supplied traffic evidence. Choose one permitted action. "
                "Prefer the least disruptive effective action. Monitor expected activity, escalate "
                "uncertain identity, throttle excessive volume when some access should remain, "
                "restrict harmful operations, or isolate when read access should also stop. "
                "For live observations, suggest review only and never claim a remediation has been applied. "
                "Cite one evidence ID. Explain how the finding supports your choice in plain language. Return JSON."
            ), {
                "alert": prediction["prediction"], "confidence": prediction["confidence"],
                "model_evidence": prediction["attributions"][:2], "findings": findings,
                "risk": evidence["risk"], "actions": {key: STRATEGIES.get(key, titles[key]) for key in actions},
            })
            if (isinstance(result, dict) and result.get("action") in actions
                    and result.get("evidence") in tuple(findings)):
                action, evidence_id = result["action"], result["evidence"]
                source = "Qwen"
                reason = findings[evidence_id]
                raw = result.get("reason")
                if isinstance(raw, str):
                    normalized = " ".join(raw.split())
                    sentence = re.match(r"^(.+?[.!?])(?:\s|$)", normalized)
                    candidate = sentence[1] if sentence else normalized
                    if 12 <= len(candidate) <= 180:
                        reason = candidate if candidate.endswith((".", "!", "?")) else candidate + "."
        return {**evidence, "action": action, "evidence_id": evidence_id,
                "action_title": titles[action], "reason": reason, "source": source}

    def _check_lab_evidence(self, prediction, lab, evidence):
        checks = lab_followups(lab, evidence)
        choice = None
        if self.port:
            choice = self._complete(
                {"type": "object",
                 "properties": {"check": {"type": "string", "enum": list(checks)}},
                 "required": ["check"], "additionalProperties": False},
                "Choose one read-only lab lookup that would best clarify this alert. Return JSON.",
                {"alert": prediction["prediction"], "findings": evidence["checked"],
                 "available_lookups": {key: title for key, (title, _) in checks.items()}},
                timeout=12,
            )
        selected = choice.get("check") if isinstance(choice, dict) else None
        chosen_by_model = isinstance(selected, str) and selected in checks
        if not chosen_by_model:
            selected = next(iter(checks))
        title, finding = checks[selected]
        evidence["checked"].append({"id": selected, "check": title, "finding": finding,
                                    "selected_by": "Qwen" if chosen_by_model else "Evidence rules"})

    def _select_response(self, prediction, options, lab):
        evidence = prediction["attributions"]
        focus_ids = [f"feature_{i}" for i in range(len(evidence))]
        allowed = {f"{plan['id']}:{check}": (plan, check) for plan in options for check in plan["checks"]}
        schema = {
            "type": "object",
            "properties": {
                "focus": {"type": "string", "enum": focus_ids},
                "decision": {"type": "string", "enum": list(allowed)},
                "reason": {"type": "string", "minLength": 20, "maxLength": 200},
            },
            "required": ["decision", "focus", "reason"],
            "additionalProperties": False,
        }
        if lab:
            schema["properties"]["lab_action"] = {"type": "string", "enum": [lab.key]}
            schema["required"].append("lab_action")
        content = {
            "prediction": prediction["prediction"],
            "features": {key: item["feature"] for key, item in zip(focus_ids, evidence)},
            "lab_action": {"id": lab.key, "action": lab.action, "target": lab.target, "control": lab.control,
                           "test_evidence": lab.evidence} if lab else None,
            "checks": list(allowed),
        }
        selected = self._complete(schema, (
            "Recommend the supplied action for an AEGIS-owned lab endpoint. Copy its id into lab_action. "
            "Explain the lab rule briefly. Choose a listed check id and a supplied feature. Return JSON."
        ), content)
        try:
            plan, check = allowed[selected["decision"]]
            raw_reason = selected.get("reason")
            reason = None
            if isinstance(raw_reason, str) and (not lab or selected.get("lab_action") == lab.key):
                sentence = re.match(r"^(.+?[.!?])(?:\s|$)", " ".join(raw_reason.split()))
                if sentence and 20 <= len(sentence[1]) <= 200:
                    reason = sentence[1]
            return plan, focus_ids.index(selected["focus"]), check, reason
        except (ValueError, TypeError, LookupError, AttributeError):
            return None

    def _complete(self, schema, instruction, content, timeout=40):
        body = {
            "model": "aegis-local",
            "messages": [
                {"role": "system", "content": instruction},
                {"role": "user", "content": json.dumps(content, ensure_ascii=True)},
            ],
            "response_format": {"type": "json_schema", "json_schema": {"name": "triage", "schema": schema}},
            "temperature": 0,
            "max_tokens": 120,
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
            with opener.open(request, timeout=timeout) as response:
                output = json.load(response)["choices"][0]["message"]["content"]
            return json.loads(output)
        except (OSError, ValueError, TypeError, LookupError, AttributeError):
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
                CREATE TABLE IF NOT EXISTS lab_policies (
                    incident_id INTEGER PRIMARY KEY REFERENCES incidents(id),
                    response_key TEXT NOT NULL,
                    applied_at TEXT NOT NULL,
                    rolled_back_at TEXT
                );
                CREATE TABLE IF NOT EXISTS lab_rate_counts (
                    incident_id INTEGER PRIMARY KEY REFERENCES lab_policies(incident_id),
                    bucket INTEGER NOT NULL,
                    hits INTEGER NOT NULL
                );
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
                    "evidence_case": row["evidence_case"],
                }
                for row in db.execute(
                    """SELECT id, status, sample_name, prediction, created_at,
                              json_extract(investigation, '$.lab_review.case') AS evidence_case
                       FROM incidents ORDER BY id DESC"""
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
            lab = self._lab_response(result["prediction"], result["investigation"])
            review = result["investigation"].get("lab_review")
            strategy = result["investigation"].get("approved_lab_action", review["action"] if review else "isolate")
            if lab and strategy in STRATEGIES:
                policy = db.execute("SELECT applied_at, rolled_back_at FROM lab_policies WHERE incident_id = ?",
                                    (incident_id,)).fetchone()
                result["lab_policy"] = {**policy_details(lab, incident_id, strategy), "available": result["decision"] is None}
                if policy:
                    result["lab_policy"].update(dict(policy))
            if not review and proposed == "preview_waf" and label in WEB_LABELS:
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
            result["source"] = ("Live IPv4 capture" if result["investigation"].get("live") else
                                "Simulated terminal traffic" if result["investigation"].get("demo") else "Recorded dataset simulation")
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
            f"AEGIS incident #{case['id']}", case["source"],
            f"Sample: {case['sample_name']}",
            f"{'Scenario expectation' if research.get('demo') else 'Reference label'}: {case['dataset_label']}",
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
            *([f"Proposed response: {research['playbook']['title']}", research["playbook"]["preview"],
               f"Response selected by: {research['response_source']}", f"Why: {research['response_reason']}"]
              if not research.get("lab_review") else []),
            f"Decision: {case['decision'] or ('Recommendation only' if research.get('live') else 'Awaiting review')}",
            f"Reviewer note: {case['note'] or 'None'}",
            f"Outcome: {case['outcome'] or ('Recommendation displayed for review' if research.get('live') else 'Pending review')}",
        ])
        if review := research.get("lab_review"):
            lines.extend([f"Evidence source: {review['case']} ({review['source']})",
                          f"Risk: {review['risk']}",
                          f"Recommended action: {review.get('action_title') or ACTION_TITLES[review['action']]}",
                          f"Reason: {review['reason']}"])
            lines.extend(f"{item['check']}: {item['finding']}" for item in review["checked"])
            if approved := research.get("approved_lab_action"):
                lines.append(f"Action approved by analyst: {ACTION_TITLES[approved]}")
        if case["verification"] and "lab_checks" in case["verification"]:
            for phase, checks in case["verification"]["lab_checks"].items():
                lines.append(f"Lab verification, {phase}: " + ", ".join(f"{name} HTTP {code}" for name, code in checks.items()))
        elif case["verification"]:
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
        if lab := case.get("lab_policy"):
            lines.extend([f"Lab response: {lab['action']}", f"Lab target: {lab['target']}",
                          f"Control: {lab['control']}", f"Lab evidence: {lab['evidence']}",
                          f"Applied rule scope: {lab['rule']}"])
            if not research.get("lab_review"):
                lines.append(f"Lab rationale ({research['lab_reason_source']}): {research['lab_reason']}")
            if lab.get("applied_at"):
                lines.extend([f"Lab action applied: {lab['applied_at']}",
                              f"Lab action rolled back: {lab['rolled_back_at'] or 'Still active'}"])
        lines.extend(["", "Timeline"])
        lines.extend(f"{event['created_at']} | {event['stage']} | {event['detail']}" for event in case["events"])
        return "\n".join(lines) + "\n"

    def open(self, sample_id, request_id, evidence_case=None):
        if type(sample_id) is not int or sample_id < 1:
            raise WorkflowError(400, "Choose a valid recorded sample ID.")
        if evidence_case is not None and evidence_case not in EVIDENCE_CASES:
            raise WorkflowError(400, "Choose a supported lab evidence scenario.")
        request_id = self._request_id(request_id)
        with closing(self._connect()) as db:
            existing = db.execute("SELECT id, sample_id FROM incidents WHERE request_id = ?", (request_id,)).fetchone()
        if existing:
            return self._replay(existing, sample_id, evidence_case, None), False
        sample = self.detector.sample_by_id(sample_id)
        prediction = self.detector.predict(sample["features"])
        if not prediction["is_attack"]:
            raise WorkflowError(409, "LightGBM predicted benign traffic for this sample.")
        return self._record(sample_id, sample["sample_id"], sample["true_label"], request_id, evidence_case, prediction)

    @staticmethod
    def _request_id(request_id):
        try:
            return UUID(request_id).hex
        except (AttributeError, TypeError, ValueError):
            raise WorkflowError(400, "A valid investigation request ID is required.") from None

    def open_demo(self, scenario, seed, request_id, evidence_case):
        if not isinstance(scenario, str) or scenario not in SCENARIOS or type(seed) is not int or not 0 <= seed < 2**32:
            raise WorkflowError(400, "Choose a named terminal scenario and a valid run seed.")
        if evidence_case not in EVIDENCE_CASES:
            raise WorkflowError(400, "Choose a supported lab evidence scenario.")
        request_id = self._request_id(request_id)
        demo = {"scenario": scenario, "seed": seed}
        with closing(self._connect()) as db:
            existing = db.execute("SELECT id, sample_id FROM incidents WHERE request_id = ?", (request_id,)).fetchone()
        if existing:
            return self._replay(existing, 0, evidence_case, demo), False
        features = tuple(observations(scenario, seed))[-1]
        prediction = self.detector.predict(features)
        expected = SCENARIOS[scenario]
        if prediction["prediction"] != expected:
            raise WorkflowError(409, f"LightGBM predicted {prediction['prediction']} for this run. Expected {expected}.")
        return self._record(0, f"Terminal simulation · run {seed:08X}", expected,
                            request_id, evidence_case, prediction, demo)

    def open_live(self, features, label, finding, request_id):
        prediction = self.detector.predict(features)
        if prediction["prediction"] != label or label not in LAB_RESPONSES:
            raise ValueError("The live prediction did not match the queued alert.")
        case, _ = self._record(-1, "Observed IPv4 traffic", "Unavailable for live traffic", request_id,
                               None, prediction, live_finding=finding)
        return case

    def _record(self, sample_id, sample_name, expected, request_id, evidence_case, prediction, demo=None, live_finding=None):
        investigation = self.investigator.investigate(prediction, evidence_case, demo is not None, live_finding)
        if demo:
            investigation["demo"] = demo
        if live_finding:
            investigation["live"] = True
        status = "advisory" if live_finding else "awaiting_review"
        now = datetime.now(timezone.utc).isoformat()
        with closing(self._connect()) as db, db:
            insert = db.execute("""
                INSERT INTO incidents(request_id, sample_id, sample_name, dataset_label, prediction, investigation,
                                      status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(request_id) DO NOTHING
            """, (request_id, sample_id, sample_name, expected,
                  json.dumps(prediction), json.dumps(investigation), status, now))
            created = bool(insert.rowcount)
            if created:
                incident_id = insert.lastrowid
                self._event(db, incident_id, "Detection recorded", f"LightGBM flagged {prediction['prediction']}.")
                if review := investigation.get("lab_review"):
                    for item in review["checked"]:
                        self._event(db, incident_id, item["check"], item["finding"])
                    self._event(db, incident_id, "Recommendation only" if live_finding else "Awaiting review",
                                f"{review['source']} recommends: {review['action_title'].rstrip('.')}.")
                else:
                    self._event(db, incident_id, "Investigation complete",
                                f"{investigation['engine']} selected a replay and supporting evidence.")
                    self._event(db, incident_id, "Awaiting review",
                                f"Proposed dry run: {investigation['playbook']['title']}.")
            else:
                existing = db.execute("SELECT id, sample_id FROM incidents WHERE request_id = ?", (request_id,)).fetchone()
                incident_id = existing["id"]
        case = self.get(incident_id) if created else self._replay(existing, sample_id, evidence_case, demo)
        return case, created

    def _replay(self, existing, sample_id, evidence_case, demo):
        if existing["sample_id"] != sample_id:
            raise WorkflowError(409, "That request ID belongs to another sample.")
        case = self.get(existing["id"])
        if case["investigation"].get("demo") != demo:
            raise WorkflowError(409, "That request ID belongs to another terminal run.")
        if (case["investigation"].get("lab_review") or {}).get("case") != evidence_case:
            raise WorkflowError(409, "That request ID belongs to a different evidence scenario.")
        return case

    def active_search_policy(self):
        with closing(self._connect()) as db:
            row = db.execute("SELECT incident_id FROM search_policies WHERE rolled_back_at IS NULL").fetchone()
        return dict(row) if row else None

    @staticmethod
    def _lab_response(prediction, investigation):
        if investigation.get("live"):
            return None
        response = LAB_RESPONSES.get(prediction["prediction"])
        return response if response and response.key == investigation.get("lab_response") else None

    def _load_lab(self, db, incident_id):
        row = db.execute("SELECT prediction, investigation, decision FROM incidents WHERE id = ?",
                         (incident_id,)).fetchone()
        if row is None:
            raise WorkflowError(404, "Incident not found.")
        investigation = json.loads(row["investigation"])
        if investigation.get("live"):
            raise WorkflowError(409, "Live incidents are recommendation-only.")
        lab = self._lab_response(json.loads(row["prediction"]), investigation)
        if lab is None:
            raise WorkflowError(409, "This incident has no approved-scope lab proposal. Open a new investigation.")
        policy = db.execute("SELECT response_key, rolled_back_at FROM lab_policies WHERE incident_id = ?",
                            (incident_id,)).fetchone()
        if policy and policy["response_key"] != lab.key:
            raise WorkflowError(409, "Stored lab policy does not match this incident.")
        review = investigation.get("lab_review")
        strategy = investigation.get("approved_lab_action", review["action"] if review else "isolate")
        allowed = investigate_lab(lab, review["case"])["allowed"] if review else tuple(STRATEGIES)
        if strategy not in allowed:
            raise WorkflowError(409, "Stored action is outside the lab evidence policy.")
        return row, lab, policy, strategy

    def probe_lab(self, incident_id, probe):
        if isinstance(probe, bool):
            probe = "lab-control" if probe else "lab-target"
        if probe not in PROBES:
            raise WorkflowError(400, "Unknown lab access check.")
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            _, lab, policy, strategy = self._load_lab(db, incident_id)
            if strategy not in STRATEGIES:
                raise WorkflowError(409, "This recommendation has no lab enforcement endpoint.")
            active = policy is not None and policy["rolled_back_at"] is None
            hit = self._throttle_hits(db, incident_id, 1) if active and strategy == "throttle" and probe == "lab-target" else 1
            return lab_request(lab, incident_id, active, strategy, probe, hit=hit)

    @staticmethod
    def _throttle_hits(db, incident_id, count):
        result = db.execute("""
            INSERT INTO lab_rate_counts (incident_id, bucket, hits) VALUES (?, ?, ?)
            ON CONFLICT(incident_id) DO UPDATE SET
                hits = CASE WHEN bucket = excluded.bucket THEN hits + excluded.hits ELSE excluded.hits END,
                bucket = excluded.bucket
            RETURNING hits
        """, (incident_id, int(time()), count)).fetchone()
        return result["hits"]

    def probe_lab_burst(self, incident_id):
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            _, lab, policy, strategy = self._load_lab(db, incident_id)
            if strategy != "throttle":
                raise WorkflowError(409, "This recommendation is not a rate limit.")
            active = policy is not None and policy["rolled_back_at"] is None
            end = self._throttle_hits(db, incident_id, 3) if active else 3
            return {"operations": [
                lab_request(lab, incident_id, active, strategy, "lab-target", hit=hit)[0]
                for hit in range(end - 2, end + 1)
            ]}

    @staticmethod
    def _check_lab(db, lab, incident_id, strategy):
        policy = db.execute("SELECT rolled_back_at FROM lab_policies WHERE incident_id = ?",
                            (incident_id,)).fetchone()
        active = policy is not None and policy["rolled_back_at"] is None
        return {probe: lab_request(lab, incident_id, active, strategy, probe, hit=3)[0] for probe in PROBES}

    def deploy_lab_policy(self, incident_id, note="", approved_action=None):
        if not isinstance(note, str) or len(note) > 500:
            raise WorkflowError(400, "Use a reviewer note of up to 500 characters.")
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row, lab, policy, strategy = self._load_lab(db, incident_id)
            if approved_action is not None:
                investigation = json.loads(row["investigation"])
                review = investigation.get("lab_review")
                if not review or approved_action not in investigate_lab(lab, review["case"])["allowed"]:
                    raise WorkflowError(400, "Choose an action supported by the incident evidence.")
                if row["decision"] is not None and approved_action != strategy:
                    raise WorkflowError(409, "This incident already has a recorded decision.")
                if approved_action != strategy:
                    investigation["approved_lab_action"] = approved_action
                    db.execute("UPDATE incidents SET investigation = ? WHERE id = ?", (json.dumps(investigation), incident_id))
                    detail = f"Changed from {ACTION_TITLES[strategy]} to {ACTION_TITLES[approved_action]}."
                    self._event(db, incident_id, "Analyst changed response", detail)
                    strategy = approved_action
            if strategy not in STRATEGIES:
                if row["decision"] is None:
                    status = "monitoring" if strategy == "monitor" else "escalated"
                    outcome = ("Alert marked for monitoring." if strategy == "monitor" else
                               "Incident queued in AEGIS for analyst review.")
                    db.execute("UPDATE incidents SET decision = ?, status = ?, note = ?, outcome = ? WHERE id = ?",
                               ("approve_lab_advisory", status, note.strip(), outcome, incident_id))
                    self._event(db, incident_id, "Approved by analyst", outcome)
                elif row["decision"] != "approve_lab_advisory":
                    raise WorkflowError(409, "This incident already has a recorded decision.")
            elif policy is None:
                if row["decision"] is not None:
                    raise WorkflowError(409, "This incident already has a recorded decision.")
                now = datetime.now(timezone.utc).isoformat()
                checks = {"Before approval": self._check_lab(db, lab, incident_id, strategy)}
                baseline = dict.fromkeys(PROBES, 200)
                if checks["Before approval"] != baseline:
                    raise WorkflowError(409, "Lab baseline verification failed. No policy was applied.")
                db.execute("INSERT INTO lab_policies(incident_id, response_key, applied_at) VALUES (?, ?, ?)",
                           (incident_id, lab.key, now))
                self._event(db, incident_id, "Lab policy applied after approval",
                            f"{ACTION_TITLES[strategy]}. Scope: {lab.target}.")
                checks["Policy active"] = self._check_lab(db, lab, incident_id, strategy)
                details = policy_details(lab, incident_id, strategy)
                expected = {"lab-target": details["target_when_active"], "lab-control": 200,
                            "lab-read": details["read_only_when_active"]}
                passed = checks["Policy active"] == expected
                if not passed:
                    db.execute("UPDATE lab_policies SET rolled_back_at = ? WHERE incident_id = ?", (now, incident_id))
                    checks["After rollback"] = self._check_lab(db, lab, incident_id, strategy)
                    self._event(db, incident_id, "Automatic rollback",
                                "Containment or control verification failed. The approved plan reversed the policy.")
                else:
                    self._event(db, incident_id, "Lab policy verified",
                                f"{ACTION_TITLES[strategy]}. The separate control stayed available.")
                db.execute("UPDATE incidents SET decision = ?, status = ?, note = ?, outcome = ?, verification = ? WHERE id = ?",
                           ("approve_lab_policy", "policy_active" if passed else "policy_rolled_back", note.strip(),
                            "Lab policy active and verified." if passed else "Verification failed. Policy was rolled back.",
                            json.dumps({"passed": passed, "lab_checks": checks,
                                        "rollback_verified": checks.get("After rollback") == baseline}), incident_id))
            elif policy["rolled_back_at"] is not None:
                raise WorkflowError(409, "This rule was rolled back. Open a new incident to apply another rule.")
        return self.get(incident_id)

    def rollback_lab_policy(self, incident_id):
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            _, lab, policy, strategy = self._load_lab(db, incident_id)
            if policy is None:
                raise WorkflowError(409, "This incident has no active lab policy.")
            if policy["rolled_back_at"] is None:
                now = datetime.now(timezone.utc).isoformat()
                db.execute("UPDATE lab_policies SET rolled_back_at = ? WHERE incident_id = ?", (now, incident_id))
                existing = db.execute("SELECT verification FROM incidents WHERE id = ?", (incident_id,)).fetchone()
                verification = json.loads(existing["verification"] or "{}")
                checks = verification.setdefault("lab_checks", {})
                checks["After rollback"] = self._check_lab(db, lab, incident_id, strategy)
                verification["rollback_verified"] = checks["After rollback"] == dict.fromkeys(PROBES, 200)
                db.execute("UPDATE incidents SET status = ?, outcome = ?, verification = ? WHERE id = ?",
                           ("policy_rolled_back", "Lab policy rolled back.", json.dumps(verification), incident_id))
                self._event(db, incident_id, "Lab policy rolled back", f"Access restored: {lab.target}.")
        return self.get(incident_id)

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
                    or json.loads(row["investigation"])["playbook"]["id"] != "preview_waf"
                    or json.loads(row["investigation"]).get("lab_review")):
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
            investigation = json.loads(row["investigation"])
            if investigation.get("live"):
                raise WorkflowError(409, "Live incidents are recommendation-only.")
            plan = None
            value = None
            if decision != "reject":
                if investigation.get("lab_review"):
                    raise WorkflowError(409, "Use the incident's evidence-based approval control.")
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
