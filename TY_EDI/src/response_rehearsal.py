"""Evaluate bounded defense policies on synthetic events and a demo web app."""

from collections import Counter
from dataclasses import dataclass
from wsgiref.util import setup_testing_defaults


@dataclass(frozen=True)
class Event:
    time_ms: int
    protocol: str
    destination: str
    route: str
    fixture: str = ""


def make_traffic(plan_id, count, label):
    target = "demo-api"
    if plan_id == "preview_waf":
        traffic = Event(0, "HTTP", target, "/search", "review-marker")
        control = Event(250, "HTTP", target, "/search")
    elif plan_id == "preview_service_isolation":
        traffic = Event(0, "HTTP", target, "/health")
        control = Event(250, "HTTP", "demo-status", "/health")
    elif plan_id == "preview_auth_limit":
        protocol = "SSH" if label == "SSH Brute Force" else "FTP"
        traffic = Event(0, protocol, "demo-auth", "Login", "repeated-failure")
        control = Event(250, protocol, "demo-auth", "Login")
    else:
        protocol = "ICMP" if "ICMP" in label else "UDP" if "UDP" in label else "IP" if label == "DDoS RAW IP" else "TCP"
        traffic = Event(0, protocol, target, "Ingress")
        control = Event(250, "HTTPS", target, "/health")
    events = [Event(i * 100, traffic.protocol, traffic.destination, traffic.route, traffic.fixture) for i in range(count)]
    return traffic, sorted([*((event, False) for event in events), (control, True)], key=lambda pair: pair[0].time_ms)


def policy_description(plan_id, allowance, label):
    if plan_id == "preview_review":
        return {"kind": "Analyst handoff", "match": "Incident evidence", "rule": f"Queue for review with {allowance.lower()} priority."}
    if plan_id == "preview_waf":
        return {"kind": "HTTP application test", "match": "Requests to demo-api /search with the rehearsal marker",
                "rule": "Return HTTP 403 for matching requests." if allowance == 0 else
                f"Allow up to {allowance} matching requests per second during the trial. Return HTTP 403 for the rest."}
    if plan_id == "preview_service_isolation":
        return {"kind": "HTTP application test", "match": "Requests to demo-api", "rule":
                "Return HTTP 403 for the isolated service." if allowance == 0 else
                f"Allow up to {allowance} requests per second to the affected service during the trial."}
    if plan_id == "preview_auth_limit":
        return {"kind": "Authentication policy test", "match": "Repeated failed logins to demo-auth",
                "rule": f"Allow up to {allowance} matching attempts per second. Deny excess attempts."}
    traffic, _ = make_traffic(plan_id, 0, label)
    return {"kind": "Network policy test", "match": f"{traffic.protocol} ingress to {traffic.destination}",
            "rule": f"Allow up to {allowance} matching events per second. Drop excess events."}


def demo_http_status(event, permitted):
    """Pass an ordinary request through a demo WSGI application and collect its status."""
    environ = {}
    setup_testing_defaults(environ)
    environ.update(REQUEST_METHOD="GET", PATH_INFO=event.route, SERVER_NAME=event.destination)
    status = []

    def start_response(value, headers):
        status.append(int(value.split()[0]))

    def demo_app(request, respond):
        respond("200 OK", [("Content-Type", "text/plain")])
        return [b"Demo application reached"]

    def guarded_app(request, respond):
        if permitted:
            return demo_app(request, respond)
        respond("403 Forbidden", [("Content-Type", "text/plain")])
        return [b"Blocked by the rehearsal policy"]

    b"".join(guarded_app(environ, start_response))
    return status[0]


def replay(plan_id, traffic, setting, label):
    pattern, events = make_traffic(plan_id, traffic, label)
    counts = Counter()
    trace = []
    attempt = 0
    for event, control in events:
        attempt += not control
        matches = (event.protocol == pattern.protocol and event.destination == pattern.destination
                   and (plan_id == "preview_service_isolation" or event.route == pattern.route and event.fixture == pattern.fixture))
        window = event.time_ms // 1000
        allowed = not matches or counts[window] < setting
        if matches:
            counts[window] += 1
        traffic_label = f"{event.protocol} → {event.destination} {event.route}"
        if event.fixture == "review-marker":
            traffic_label += " · Rehearsal marker"
        row = {"label": "Control request" if control else f"Attempt {attempt}", "type": "control" if control else "attack",
               "traffic": traffic_label, "time_ms": event.time_ms,
               "before": "Allowed", "after": "Allowed" if allowed else "Blocked",
               "reason": "Outside policy scope" if not matches else "Within limit" if allowed else "Policy limit reached"}
        if event.protocol == "HTTP":
            row["before_status"] = demo_http_status(event, True)
            row["after_status"] = demo_http_status(event, allowed)
            row["before"] = "Allowed" if row["before_status"] == 200 else "Blocked"
            row["after"] = "Allowed" if row["after_status"] == 200 else "Blocked"
        trace.append(row)
    return trace
