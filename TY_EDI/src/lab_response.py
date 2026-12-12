"""Fixed containment rules for AEGIS-owned loopback test services."""

from dataclasses import dataclass


@dataclass(frozen=True)
class LabResponse:
    key: str
    action: str
    target: str
    control: str
    evidence: str


RESPONSES = {
    "MITM ARP Spoofing": LabResponse(
        "arp-peer", "Suspend the flagged test peer’s lab access",
        "Lab peer with the conflicting binding", "Lab peer with the trusted binding",
        "Lab inventory fixture: the observed peer binding differs from the registered binding.",
    ),
    "DDoS RAW IP": LabResponse("raw-ip", "Close the lab raw-IP ingress test path",
        "Raw-IP ingress path", "Status path", "A separate status path stays available during isolation."),
    "DDoS ICMP": LabResponse("ddos-icmp", "Close the lab ICMP ingress test path",
        "ICMP ingress path", "Status path", "Isolate the affected ICMP test path while checking availability."),
    "DDoS UDP": LabResponse("ddos-udp", "Close the lab UDP ingress test path",
        "UDP ingress path", "Status path", "Isolate the affected UDP test path while checking availability."),
    "DoS": LabResponse("dos-service", "Isolate the affected lab service path",
        "Service request path", "Status path", "Containment isolates the affected path while preserving the status check."),
    "FTP Exploitation": LabResponse("ftp-service", "Suspend the lab file-transfer service path",
        "File-transfer path", "Status path", "Suspending the lab path temporarily limits exposure while logs are reviewed."),
    "FTP Brute Force": LabResponse("ftp-login", "Suspend the flagged lab FTP login",
        "Flagged FTP test login", "Unrelated test login", "A targeted suspension separates the flagged test login from the control."),
    "Fuzzing": LabResponse("fuzzed-input", "Isolate the affected lab input handler",
        "Input handler path", "Status path", "Isolating the input handler limits further requests while preserving the status path."),
    "ICMP Flood": LabResponse("icmp-flood", "Close the affected lab ICMP test path",
        "ICMP test path", "Status path", "The affected test path can be isolated independently of the status check."),
    "Port Scan": LabResponse("scan-surface", "Close the exposed lab discovery path",
        "Discovery path", "Status path", "Closing a test discovery path limits the visible lab surface."),
    "Remote Code Execution": LabResponse("rce-service", "Isolate the affected lab application path",
        "Affected application path", "Status path", "Route isolation limits application access while evidence is reviewed."),
    "SQL Injection": LabResponse("sql-search", "Temporarily close the lab search path",
        "Affected search path", "Status path", "Closing the search path denies access to it regardless of input."),
    "SSH Brute Force": LabResponse("ssh-login", "Suspend the flagged lab SSH login",
        "Flagged SSH test login", "Unrelated test login", "A targeted suspension separates the flagged test login from the control."),
    "SYN Flood": LabResponse("syn-ingress", "Close the lab connection ingress test path",
        "Connection ingress path", "Status path", "Isolate the affected ingress test path while checking service status."),
    "XSS": LabResponse("xss-render", "Temporarily close the lab content-view path",
        "Affected content-view path", "Status path", "Closing the content-view path stops access while rendering is reviewed."),
}

STRATEGIES = {
    "isolate": "Isolate all access from the lab target, including read-only access.",
    "restrict": "Block the protected operation while keeping read-only lab access available.",
    "throttle": "Allow one protected operation per second. Return HTTP 429 for excess operations.",
}
EVIDENCE_CASES = ("corroborated", "ambiguous", "expected")
PROBES = ("lab-target", "lab-control", "lab-read")
ACTION_TITLES = {"monitor": "Monitor the alert", "escalate": "Escalate for analyst review",
                 "restrict": "Restrict the lab target to read-only access", "isolate": "Isolate the lab target",
                 "throttle": "Throttle excess requests"}
VOLUME_TARGETS = {"raw-ip", "ddos-icmp", "ddos-udp", "dos-service", "icmp-flood", "syn-ingress"}

SIGNALS = {
    "arp-peer": "Repeated binding conflicts in the lab inventory",
    "raw-ip": "Sustained raw-IP ingress above the lab baseline",
    "ddos-icmp": "Sustained ICMP ingress from several lab sources",
    "ddos-udp": "Sustained UDP ingress from several lab sources",
    "dos-service": "Request saturation and a degraded service health signal",
    "ftp-service": "An unexpected file-transfer service operation in the lab audit trail",
    "ftp-login": "Repeated rejected FTP logins for the same lab identity",
    "fuzzed-input": "Repeated input-validation failures in the lab handler",
    "icmp-flood": "An ICMP event rate above the recorded lab baseline",
    "scan-surface": "Connection attempts across several monitored lab ports",
    "rce-service": "An unexpected process event linked to the lab application",
    "sql-search": "Repeated search input validation alerts in the application log",
    "ssh-login": "Repeated rejected SSH logins for the same lab identity",
    "syn-ingress": "A rise in incomplete connection attempts in lab telemetry",
    "xss-render": "Repeated content validation alerts on the lab content path",
}


def investigate_lab(response, evidence_case):
    """Read the fixed lab fixture records for the assigned test scenario."""
    corroborated = evidence_case == "corroborated"
    expected = evidence_case == "expected"
    signal = SIGNALS[response.key]
    activity = (signal if corroborated else
                "Recent activity matches a scheduled lab test." if expected else
                "The available lab log does not corroborate the detector alert.")
    identity = response.target if corroborated else (
        "The test identity matches the inventory." if expected else "Target identity could not be verified."
    )
    if response.key == "arp-peer" and corroborated:
        _, binding = lab_request(response, 0, False, "isolate", "lab-target")
        identity = f"Registered {binding['registered_binding']}; observed {binding['observed_binding']}."
    return {
        "case": evidence_case,
        "source": "AEGIS lab fixtures",
        "risk": "elevated" if corroborated else "low" if expected else "uncertain",
        "checked": [
            {"id": "inventory", "check": "Read trusted lab inventory", "finding": identity},
            {"id": "activity", "check": "Read recent lab activity", "finding": activity},
        ],
        "allowed": (("throttle", "restrict", "isolate") if response.key in VOLUME_TARGETS else ("restrict", "isolate"))
                   if corroborated else ("monitor", "escalate"),
    }


def policy_details(response, incident_id, strategy):
    prefix = f"/api/incidents/{incident_id}"
    action = ({"restrict": f"Restrict {response.target.lower()} to read-only access",
               "throttle": f"Throttle {response.target.lower()}"}.get(strategy, response.action))
    return {
        "key": response.key, "strategy": strategy, "action": action,
        "evidence": response.evidence, "rule": STRATEGIES[strategy],
        "target": response.target, "control": response.control,
        "target_path": prefix + "/lab-target", "control_path": prefix + "/lab-control",
        "read_only_path": prefix + "/lab-read", "read_only_when_active": 403 if strategy == "isolate" else 200,
        "target_when_active": 429 if strategy == "throttle" else 403,
        "burst_path": prefix + "/lab-burst" if strategy == "throttle" else None,
    }


def lab_request(response, incident_id, active, strategy, probe, hit=1):
    control = probe == "lab-control"
    if response.key == "arp-peer":
        registered = "02:00:00:00:00:01"
        observed = registered if control else "02:00:00:00:00:02"
        identity = {"registered_binding": registered, "observed_binding": observed}
        subject_matches = registered != observed
    else:
        identity = {}
        subject_matches = not control
    if active and strategy == "throttle" and probe == "lab-target" and hit > 1:
        return 429, {"allowed": False, "policy_incident": incident_id, "reason": "Request limit exceeded"}
    if active and subject_matches and (strategy == "isolate" or strategy == "restrict" and probe == "lab-target"):
        return 403, {"allowed": False, "policy_incident": incident_id, **identity}
    return 200, {"allowed": True, "scope": response.control if control else response.target,
                 "access": "read-only" if probe == "lab-read" else "service", **identity}


def lab_followups(response, evidence):
    """List available fixture lookups and their findings."""
    case = evidence["case"]
    return {
        "target_scope": ("Check which target and control are in scope",
                         f"The lab inventory lists {response.target} as the affected target. "
                         f"{response.control} is a separate control."
                         if case == "corroborated" else "Containment scope has not been verified for this evidence."),
        "activity_context": ("Check the lab maintenance schedule", {
            "corroborated": "The fixture has no approved test window for this activity.",
            "ambiguous": "The fixture has no schedule record that can explain or corroborate this alert.",
            "expected": "The fixture records an approved test window covering this activity.",
        }[case]),
    }
