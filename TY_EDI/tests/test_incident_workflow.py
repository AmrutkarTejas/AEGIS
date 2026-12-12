from concurrent.futures import ThreadPoolExecutor
import io
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from incident_workflow import IncidentStore, Investigator, WorkflowError, response_for, simulate_response
from demo_observations import SCENARIOS, observations
from lab_response import RESPONSES
from lsnm_detector import LsnmDetector
from protected_search import MAX_QUERY_LENGTH, search


class IncidentWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.detector = LsnmDetector(ROOT)

    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "incidents.sqlite3"
        self.store = IncidentStore(self.path, self.detector, Investigator())

    def open_sql(self):
        case, created = self.store.open(36506, str(uuid4()))
        self.assertTrue(created)
        self.assertEqual(case["prediction"]["prediction"], "SQL Injection")
        self.assertEqual(case["investigation"]["playbook"]["id"], "preview_waf")
        return case

    def test_benign_sample_stays_out_of_queue(self):
        with self.assertRaises(WorkflowError) as error:
            self.store.open(1767, str(uuid4()))
        self.assertEqual(error.exception.status, 409)
        self.assertEqual(self.store.list(), [])

    def test_approve_retry_and_restart(self):
        case = self.open_sql()
        self.assertEqual(case["status"], "awaiting_review")
        self.assertIsNone(case["outcome"])
        approved = self.store.review(case["id"], "approve", "Faculty dry run")
        self.assertEqual(approved["status"], "dry_run_completed")
        self.assertIn("No live mitigation applied", approved["outcome"])
        self.assertTrue(approved["verification"]["passed"])
        self.assertIn("3 before, 0 after", approved["verification"]["detail"])
        self.assertIn("1 of 1 allowed", approved["verification"]["detail"])
        self.assertEqual((approved["verification"]["before"], approved["verification"]["after"]), (3, 0))
        self.assertEqual(approved["verification"]["control"]["allowed"], 1)
        self.assertEqual(len(approved["events"]), 5)
        self.assertEqual(self.store.review(case["id"], "approve")["events"], approved["events"])
        with self.assertRaises(WorkflowError) as error:
            self.store.review(case["id"], "reject")
        self.assertEqual(error.exception.status, 409)
        restarted = IncidentStore(self.path, self.detector, Investigator())
        self.assertEqual(restarted.get(case["id"]), approved)
        self.assertIn("Faculty dry run", restarted.report(case["id"]))
        self.assertIn("Verification: Passed", restarted.report(case["id"]))

    def test_rejected_case_has_no_simulation_event(self):
        case = self.open_sql()
        rejected = self.store.review(case["id"], "reject")
        self.assertEqual(rejected["status"], "rejected")
        self.assertIsNone(rejected["verification"])
        self.assertNotIn("Dry run verified", [event["stage"] for event in rejected["events"]])

    def test_approve_with_changes_runs_and_records_only_the_edited_setting(self):
        case = self.open_sql()
        changes = {"playbook_id": "preview_waf", "value": 1}
        result = self.store.review(case["id"], "approve_with_changes", changes=changes)
        self.assertEqual(result["proposal_setting"]["default"], 0)
        self.assertEqual(result["verification"]["action"]["value"], 1)
        self.assertEqual([event["after"] for event in result["verification"]["events"]],
                         ["Allowed", "Blocked", "Blocked", "Allowed"])
        self.assertEqual(result, self.store.review(case["id"], "approve_with_changes", changes=changes))
        with self.assertRaises(WorkflowError) as error:
            self.store.review(case["id"], "approve_with_changes", changes={**changes, "value": 2})
        self.assertEqual(error.exception.status, 409)

    def test_edit_cannot_run_an_unlisted_action_or_accept_an_invalid_setting(self):
        case = self.open_sql()
        for changes in ({"playbook_id": "preview_service_isolation", "value": 0},
                        {"playbook_id": "preview_waf", "value": True},
                        {"playbook_id": "preview_waf", "value": 3},
                        {"playbook_id": "preview_waf", "value": 0}):
            with self.subTest(changes=changes), self.assertRaises(WorkflowError) as error:
                self.store.review(case["id"], "approve_with_changes", changes=changes)
            self.assertEqual(error.exception.status, 400)
        self.assertEqual(self.store.get(case["id"])["status"], "awaiting_review")

    def test_llm_choice_is_saved_and_used_only_after_approval(self):
        investigator = Investigator(port=8089)
        store = IncidentStore(self.path, self.detector, investigator)
        answer = {"decision": "preview_review:service_logs", "focus": "feature_0",
                  "lab_action": "sql-search", "reason": "Closing the search path limits exposure while preserving the status check."}
        encoded = json.dumps({"choices": [{"message": {"content": json.dumps(answer)}}]}).encode()
        with patch("incident_workflow.build_opener") as opener, patch("incident_workflow.simulate_response", wraps=simulate_response) as simulation:
            opener.return_value.open.return_value = io.BytesIO(encoded)
            case, _ = store.open(36506, str(uuid4()))
            self.assertEqual(case["investigation"]["response_source"], "Local language model")
            self.assertEqual(case["investigation"]["playbook"]["id"], "preview_review")
            self.assertIn("handoff", case["investigation"]["response_reason"])
            self.assertEqual(case["investigation"]["lab_reason"], answer["reason"])
            self.assertEqual(case["investigation"]["lab_reason_source"], "Qwen")
            self.assertEqual(store.probe_lab(case["id"], False)[0], 200)
            simulation.assert_not_called()
            approved = store.review(case["id"], "approve")
            simulation.assert_called_once_with("preview_review")
        self.assertEqual(approved["verification"]["after"], 1)
        self.assertIn("Response selected by: Local language model", store.report(case["id"]))

    def test_llm_cannot_select_an_unrelated_playbook(self):
        sample = self.detector.sample_by_id(36506)
        prediction = self.detector.predict(sample["features"])
        answer = {"decision": "preview_service_isolation:host_events", "focus": "feature_0"}
        encoded = json.dumps({"choices": [{"message": {"content": json.dumps(answer)}}]}).encode()
        with patch("incident_workflow.build_opener") as opener:
            opener.return_value.open.return_value = io.BytesIO(encoded)
            result = Investigator(port=8089).investigate(prediction)
        self.assertEqual(result["response_source"], "Evidence rules")
        self.assertEqual(result["playbook"]["id"], "preview_waf")

    def test_failed_verification_is_preserved(self):
        case = self.open_sql()
        with patch("incident_workflow.simulate_response", return_value={"passed": False, "detail": "Control request blocked."}):
            result = self.store.review(case["id"], "approve")
        self.assertEqual(result["status"], "dry_run_failed")
        self.assertFalse(result["verification"]["passed"])
        self.assertIn("Verification: Failed", self.store.report(case["id"]))

    def test_contextual_mock_responses(self):
        for label, playbook_id, evidence in (
            ("DDoS UDP", "preview_rate_limit", "5 before, 2 after"),
            ("SSH Brute Force", "preview_auth_limit", "4 before, 1 after"),
            ("Port Scan", "preview_service_isolation", "3 before, 0 after"),
        ):
            with self.subTest(label=label):
                self.assertEqual(response_for(label)["id"], playbook_id)
                result = simulate_response(playbook_id)
                self.assertTrue(result["passed"])
                self.assertIn(evidence, result["detail"])

    def test_icmp_cap_matches_protocol_and_leaves_https_healthy(self):
        result = simulate_response("preview_rate_limit", 2, "ICMP Flood")
        self.assertEqual(result["policy"]["match"], "ICMP ingress to demo-api")
        self.assertEqual((result["before"], result["after"]), (5, 2))
        control = next(item for item in result["events"] if item["type"] == "control")
        self.assertIn("HTTPS", control["traffic"])
        self.assertEqual((control["after"], control["reason"]), ("Allowed", "Outside policy scope"))

    def test_demo_wsgi_application_returns_block_and_success_statuses(self):
        result = simulate_response("preview_waf")
        self.assertEqual([item["before_status"] for item in result["events"]], [200, 200, 200, 200])
        self.assertEqual([item["after_status"] for item in result["events"]], [403, 403, 403, 200])

    def test_concurrent_duplicate_open_creates_one_incident(self):
        request = str(uuid4())
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda _: self.store.open(36506, request), range(2)))
        self.assertEqual(sum(created for _, created in results), 1)
        self.assertEqual(results[0][0]["id"], results[1][0]["id"])
        self.assertEqual(len(self.store.list()), 1)
        self.assertEqual(len(self.store.get(results[0][0]["id"])["events"]), 3)

    def test_search_policy_applies_after_approval_and_rolls_back(self):
        case = self.open_sql()
        long_query = "q=" + "a" * (MAX_QUERY_LENGTH + 1)
        self.assertEqual(search(long_query, self.store.active_search_policy())[0], 200)
        active = self.store.deploy_search_policy(case["id"], "Approve search protection")
        self.assertEqual(active["status"], "policy_active")
        self.assertEqual(active, self.store.deploy_search_policy(case["id"]))
        restarted = IncidentStore(self.path, self.detector, Investigator())
        self.assertEqual(search(long_query, restarted.active_search_policy())[0], 403)
        self.assertEqual(search("q=health", restarted.active_search_policy())[0], 200)
        rolled_back = restarted.rollback_search_policy(case["id"])
        self.assertEqual(rolled_back["status"], "policy_rolled_back")
        self.assertEqual(search(long_query, restarted.active_search_policy())[0], 200)
        self.assertIn("Approved query length limit", restarted.report(case["id"]))

    def test_search_policy_cannot_replace_active_policy_or_override_rejection(self):
        first, second = self.open_sql(), self.open_sql()
        self.store.deploy_search_policy(first["id"])
        with self.assertRaises(WorkflowError) as conflict:
            self.store.deploy_search_policy(second["id"])
        self.assertEqual(conflict.exception.status, 409)
        self.store.review(second["id"], "reject")
        self.store.rollback_search_policy(first["id"])
        with self.assertRaises(WorkflowError) as rejected:
            self.store.deploy_search_policy(second["id"])
        self.assertEqual(rejected.exception.status, 409)

    def test_lab_actions_cover_all_attack_classes(self):
        self.assertEqual(set(RESPONSES), set(self.detector.classes) - {"Benign"})
        self.assertEqual(len({item.key for item in RESPONSES.values()}), 15)

    def test_arp_lab_policy_requires_approval_and_rollback_survives_restart(self):
        case, _ = self.store.open(4386, str(uuid4()))
        self.assertEqual(case["prediction"]["prediction"], "MITM ARP Spoofing")
        case_id = case["id"]
        before, evidence = self.store.probe_lab(case_id, False)
        self.assertEqual(before, 200)
        self.assertNotEqual(evidence["registered_binding"], evidence["observed_binding"])
        with self.assertRaises(WorkflowError):
            self.store.rollback_lab_policy(case_id)
        applied = self.store.deploy_lab_policy(case_id, "Approve lab test")
        self.assertEqual(applied["decision"], "approve_lab_policy")
        self.assertEqual(applied, self.store.deploy_lab_policy(case_id))
        restarted = IncidentStore(self.path, self.detector, Investigator())
        self.assertEqual(restarted.probe_lab(case_id, False)[0], 403)
        control_status, control = restarted.probe_lab(case_id, True)
        self.assertEqual(control_status, 200)
        self.assertEqual(control["registered_binding"], control["observed_binding"])
        rolled_back = restarted.rollback_lab_policy(case_id)
        self.assertEqual(rolled_back["status"], "policy_rolled_back")
        self.assertEqual(restarted.probe_lab(case_id, False)[0], 200)
        self.assertEqual(restarted.probe_lab(case_id, True)[0], 200)
        self.assertEqual(rolled_back, restarted.rollback_lab_policy(case_id))
        with self.assertRaises(WorkflowError):
            restarted.deploy_lab_policy(case_id)

    def test_rejection_cannot_be_overridden_by_lab_approval(self):
        case = self.open_sql()
        self.store.review(case["id"], "reject")
        with self.assertRaises(WorkflowError):
            self.store.deploy_lab_policy(case["id"])
        self.assertEqual(self.store.probe_lab(case["id"], False)[0], 200)

    def test_terminal_scenarios_use_model_predictions_and_require_approval(self):
        for name, expected in SCENARIOS.items():
            with self.subTest(scenario=name):
                seed = 42
                for row in observations(name, seed):
                    self.assertEqual(self.detector.predict(row)["prediction"], expected)
                request_id = str(uuid4())
                case, created = self.store.open_demo(name, seed, request_id, "corroborated")
                self.assertTrue(created)
                self.assertEqual(case["prediction"]["prediction"], expected)
                self.assertEqual(case["source"], "Simulated terminal traffic")
                self.assertIsNone(case["decision"])
                case_id = case["id"]
                self.assertEqual(self.store.probe_lab(case_id, "lab-target")[0], 200)
                active = self.store.deploy_lab_policy(case_id)
                self.assertEqual(active["status"], "policy_active")
                self.assertEqual(self.store.probe_lab(case_id, "lab-target")[0], 403)
                self.assertEqual(self.store.probe_lab(case_id, "lab-read")[0], 200)
                self.assertEqual(self.store.probe_lab(case_id, "lab-control")[0], 200)
                restored = self.store.rollback_lab_policy(case_id)
                self.assertTrue(restored["verification"]["rollback_verified"])
                self.assertEqual(self.store.probe_lab(case_id, "lab-target")[0], 200)
                self.assertEqual(self.store.open_demo(name, seed, request_id, "corroborated"), (restored, False))
                with self.assertRaises(WorkflowError):
                    self.store.open_demo(name, seed + 1, request_id, "corroborated")

    def test_qwen_recommendations_use_evidence_and_bound_response_scope(self):
        store = IncidentStore(self.path, self.detector, Investigator(port=8089))
        answers = [
            {"check": "target_scope"},
            {"action": "isolate", "evidence": "inventory", "reason": "The peer conflicts with the registered binding."},
            {"check": "activity_context"},
            {"action": "monitor", "evidence": "activity", "reason": "The recent activity matches a scheduled lab test."},
            {"check": "unexpected_check"},
            {"action": "isolate", "evidence": "inventory", "reason": "The peer conflicts with the registered binding."},
        ]
        with patch.object(store.investigator, "_complete", side_effect=answers) as complete:
            high, _ = store.open(4386, str(uuid4()), "corroborated")
            expected, _ = store.open(4386, str(uuid4()), "expected")
            ambiguous, _ = store.open(4386, str(uuid4()), "ambiguous")
        self.assertEqual(high["investigation"]["lab_review"]["action"], "isolate")
        self.assertEqual(expected["investigation"]["lab_review"]["action"], "monitor")
        self.assertIn("approved test window", complete.call_args_list[3].args[2]["findings"]["activity_context"])
        self.assertNotIn("target_scope", complete.call_args_list[3].args[2]["findings"])
        self.assertEqual(ambiguous["investigation"]["lab_review"]["action"], "escalate")
        self.assertEqual(ambiguous["investigation"]["lab_review"]["source"], "Evidence rules")
        self.assertEqual(store.deploy_lab_policy(expected["id"])["status"], "monitoring")
        with self.assertRaises(WorkflowError):
            store.probe_lab(expected["id"], "lab-target")

    def test_rate_limit_distinguishes_a_burst_from_normal_access_and_rolls_back(self):
        self.store.investigator = Investigator(port=8089)
        answers = [
            {"check": "activity_context"},
            {"action": "throttle", "evidence": "activity", "reason": "Excess traffic warrants a limit that preserves normal access."},
        ]
        with patch.object(self.store.investigator, "_complete", side_effect=answers):
            case, _ = self.store.open_demo("icmp-flood", 42, str(uuid4()), "corroborated")
        case_id = case["id"]
        self.assertEqual(self.store.probe_lab_burst(case_id)["operations"], [200, 200, 200])
        self.assertTrue(self.store.deploy_lab_policy(case_id)["verification"]["passed"])
        with patch("incident_workflow.time", return_value=100):
            self.assertEqual(self.store.probe_lab_burst(case_id)["operations"], [200, 429, 429])
            self.assertEqual(self.store.probe_lab(case_id, "lab-target")[0], 429)
        with patch("incident_workflow.time", return_value=101):
            self.assertEqual(self.store.probe_lab(case_id, "lab-target")[0], 200)
        self.assertEqual(self.store.probe_lab(case_id, "lab-read")[0], 200)
        self.assertEqual(self.store.probe_lab(case_id, "lab-control")[0], 200)
        self.assertTrue(self.store.rollback_lab_policy(case_id)["verification"]["rollback_verified"])
        self.assertEqual(self.store.probe_lab_burst(case_id)["operations"], [200, 200, 200])

    def test_failed_control_check_automatically_rolls_back(self):
        case, _ = self.store.open_demo("port-scan", 42, str(uuid4()), "corroborated")
        baseline = dict.fromkeys(("lab-target", "lab-control", "lab-read"), 200)
        failed = {**baseline, "lab-target": 403, "lab-control": 403}
        with patch.object(self.store, "_check_lab", side_effect=[baseline, failed, baseline]):
            result = self.store.deploy_lab_policy(case["id"])
        self.assertEqual(result["status"], "policy_rolled_back")
        self.assertFalse(result["verification"]["passed"])
        self.assertTrue(result["verification"]["rollback_verified"])
        self.assertEqual(self.store.probe_lab(case["id"], "lab-target")[0], 200)

    def test_analyst_can_approve_another_permitted_response(self):
        case, _ = self.store.open_demo("icmp-flood", 42, str(uuid4()), "corroborated")
        case_id = case["id"]
        self.assertEqual(case["investigation"]["lab_review"]["action"], "restrict")
        with self.assertRaises(WorkflowError):
            self.store.deploy_lab_policy(case_id, approved_action="monitor")
        active = self.store.deploy_lab_policy(case_id, "Keep normal requests working.", "throttle")
        self.assertEqual(active["investigation"]["lab_review"]["action"], "restrict")
        self.assertEqual(active["investigation"]["approved_lab_action"], "throttle")
        self.assertEqual(active["lab_policy"]["strategy"], "throttle")
        self.assertEqual(self.store.probe_lab_burst(case_id)["operations"], [200, 429, 429])
        with self.assertRaises(WorkflowError):
            self.store.deploy_lab_policy(case_id, approved_action="isolate")
        self.assertTrue(self.store.rollback_lab_policy(case_id)["verification"]["rollback_verified"])

    def test_live_incident_records_qwen_recommendation_without_execution(self):
        features = next(observations("port-scan", 42))
        finding = "Observed corroborating activity during the capture window."
        self.store.investigator = Investigator(port=8089)
        answer = {"action": "review_exposure", "evidence": "activity", "reason": "Review unexpected connections before changing access."}
        with patch.object(self.store.investigator, "_complete", return_value=answer):
            case = self.store.open_live(features, "Port Scan", finding, str(uuid4()))
        self.assertEqual(case["source"], "Live IPv4 capture")
        self.assertEqual(case["status"], "advisory")
        self.assertEqual(case["investigation"]["lab_review"]["checked"][0]["finding"], finding)
        self.assertEqual(case["investigation"]["lab_review"]["source"], "Qwen")
        self.assertIn("Review exposed services", self.store.report(case["id"]))
        self.assertNotIn("lab_policy", case)
        self.assertIsNone(case["decision"])
        case_id = case["id"]
        for attempt in (
            lambda: self.store.deploy_lab_policy(case_id),
            lambda: self.store.rollback_lab_policy(case_id),
            lambda: self.store.probe_lab(case_id, "lab-target"),
            lambda: self.store.deploy_search_policy(case_id),
            lambda: self.store.review(case_id, "approve"),
        ):
            with self.assertRaises(WorkflowError):
                attempt()
        self.assertEqual(self.store.get(case_id), case)


if __name__ == "__main__":
    unittest.main()
