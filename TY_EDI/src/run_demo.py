"""Stream synthetic observations to the local AEGIS dashboard and verify access."""

import argparse
import json
from secrets import randbits
from time import sleep
from urllib.error import HTTPError, URLError
from urllib.request import ProxyHandler, Request, build_opener
from uuid import uuid4

from demo_observations import SCENARIOS, observations
from lab_response import ACTION_TITLES, EVIDENCE_CASES


BASE = "http://127.0.0.1:5173"
CLIENT = build_opener(ProxyHandler({}))


def request(path, payload=None, accept=(200,)):
    data = json.dumps(payload).encode() if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    try:
        response = CLIENT.open(Request(BASE + path, data=data, headers=headers), timeout=70)
    except HTTPError as error:
        response = error
    with response:
        body = json.load(response)
        if response.status not in accept:
            raise ValueError(body.get("error", f"HTTP {response.status}"))
        return response.status, body


def check_access(policy):
    if policy.get("burst_path"):
        _, burst = request(policy["burst_path"])
        print("Burst operations   " + " → ".join(map(str, burst["operations"])))
        target = burst["operations"][-1]
    else:
        target = request(policy["target_path"], accept=(200, 403))[0]
    return (target, *(request(policy[field], accept=(200, 403))[0]
                      for field in ("read_only_path", "control_path")))


def verify_until_finished(case):
    policy = case["lab_policy"]
    if check_access(policy) != (200, 200, 200):
        raise ValueError("The target, read-only path, and control must all start at HTTP 200.")
    print("Before approval   Target 200 | Read-only 200 | Control 200")
    print("Approve the lab response in the dashboard. Leave this terminal open.")
    route = f"/api/incidents/{case['id']}"
    seen_active = False
    while True:
        _, state = request(route)
        status = state["status"]
        if status == "rejected":
            print("The analyst rejected the proposal.")
            return
        if status in ("monitoring", "escalated"):
            print(state["outcome"])
            return
        policy = state.get("lab_policy", policy)
        if status == "policy_active" and not seen_active:
            expected = (policy.get("target_when_active", 403), policy["read_only_when_active"], 200)
            codes = check_access(policy)
            if codes != expected:
                raise ValueError(f"Active access check failed. Observed {codes}; expected {expected}.")
            print(f"After approval    Target {codes[0]} | Read-only {codes[1]} | Control {codes[2]}")
            print("Click Roll back lab response in the dashboard.")
            seen_active = True
        elif status == "policy_rolled_back":
            codes = check_access(policy)
            if codes != (200, 200, 200):
                raise ValueError(f"Rollback access check failed. Observed {codes}.")
            print("After rollback    Target 200 | Read-only 200 | Control 200")
            print(state["outcome"])
            return
        sleep(.8)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenario", choices=SCENARIOS)
    parser.add_argument("--evidence", choices=EVIDENCE_CASES, default="corroborated")
    parser.add_argument("--seed", type=int, help="Repeat a particular synthetic run.")
    parser.add_argument("--wait", action="store_true", help="Check HTTP access as you approve and roll back in the dashboard.")
    args = parser.parse_args()
    seed = randbits(32) if args.seed is None else args.seed
    if not 0 <= seed < 2**32:
        parser.error("seed must be between 0 and 4294967295")

    expected = SCENARIOS[args.scenario]
    print(f"Simulated traffic | {expected} | run {seed:08X}")
    for index, features in enumerate(observations(args.scenario, seed), start=1):
        _, prediction = request("/api/predict", {"features": features})
        actual = prediction["prediction"]
        print(f"Observation {index}   LightGBM: {actual} ({prediction['confidence']:.2f}%) "
              f"| {'matches' if actual == expected else 'differs from'} scenario")
        sleep(.25)
    if actual != expected:
        raise ValueError("The last observation did not match the scenario. An incident was not opened.")
    print("Reading lab evidence and preparing the recommendation...")
    _, case = request("/api/demo/incidents", {
        "scenario": args.scenario, "seed": seed, "evidence_case": args.evidence, "request_id": str(uuid4()),
    }, accept=(201,))
    review = case["investigation"]["lab_review"]
    print(f"{review['source']}: {ACTION_TITLES[review['action']]}")
    print(review["reason"])
    print(f"Open {BASE}/?incident={case['id']} for analyst approval.")
    if args.wait and case.get("lab_policy"):
        verify_until_finished(case)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, URLError, TimeoutError) as error:
        raise SystemExit(f"Demo could not continue: {error}") from None
    except KeyboardInterrupt:
        raise SystemExit("\nTerminal verification stopped. Check the incident for its current policy state.") from None
