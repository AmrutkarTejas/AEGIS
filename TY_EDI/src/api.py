"""Local API for LSNM2024 inference and independent host socket monitoring."""

import argparse
import json
import mimetypes
import re
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import psutil

from incident_workflow import IncidentStore, Investigator, WorkflowError
from lab_response import PROBES
from live_capture import LiveCapture
from lsnm_detector import LsnmDetector
from protected_search import SEARCH_PATH, search


BASE_DIR = Path(__file__).resolve().parents[1]
OUTPUT_DIR = BASE_DIR / "outputs"
CHART_DIRS = {"eda", "model_eval", "shap"}
INCIDENT_ACTIONS = {"review", "deploy-policy", "rollback-policy", "deploy-lab-policy", "rollback-lab-policy"}
INCIDENT_PATH = re.compile(
    r"/api/incidents/([0-9]{1,10})(?:/(review|report|deploy-policy|rollback-policy|"
    r"deploy-lab-policy|rollback-lab-policy|lab-target|lab-control|lab-read|lab-burst))?$"
)


class LiveNetworkMonitor:
    def __init__(self):
        self.last_time = time.time()
        self.last_io = psutil.net_io_counters()
        self.last_portscan_trigger = 0.0
        self.last_bruteforce_trigger = 0.0
        self.last_dos_trigger = 0.0
        self.last_portscan_detail = ""
        self.last_bruteforce_detail = ""
        self.last_dos_detail = ""
        self.lock = threading.Lock()
        self.capture_lock = threading.Lock()

        # Start continuous background sampler (every 0.08s)
        sampler = threading.Thread(target=self._background_sampler, daemon=True)
        sampler.start()

    def _background_sampler(self):
        from collections import Counter
        # Filter out our own dashboard infrastructure ports
        DASHBOARD_PORTS = {5050, 5173}
        # Ports that indicate authentication services (BruteForce targets)
        AUTH_PORTS = {22, 21, 23, 25, 110, 143, 993, 995, 3389, 5900}
        # Ports that indicate web services (DoS flood targets)
        WEB_PORTS = {80, 443, 8080, 8443, 8000, 3000, 5000}

        while True:
            try:
                conns = psutil.net_connections(kind="inet")
                now = time.time()
                probed = []
                syn_count = 0
                for c in conns:
                    # Skip our own dashboard connections entirely
                    if (c.laddr and c.laddr.port in DASHBOARD_PORTS) or (c.raddr and c.raddr.port in DASHBOARD_PORTS):
                        continue
                    if c.raddr and c.status in ['TIME_WAIT', 'SYN_SENT', 'SYN_RECV'] and c.raddr.port < 49152:
                        probed.append(c.raddr.port)
                    if c.status in ['SYN_SENT', 'SYN_RECV'] and c.raddr and c.raddr.port < 49152:
                        syn_count += 1

                distinct_ports = set(probed)
                counts = Counter(probed)

                # --- 1. PortScan: scanning MANY different ports ---
                if len(distinct_ports) >= 6 or (len(distinct_ports) >= 4 and syn_count >= 5):
                    with self.lock:
                        self.last_portscan_trigger = now
                        self.last_portscan_detail = f"{len(distinct_ports)} probed ports"

                # --- 2. BruteForce: many connections to a SINGLE auth/service port ---
                for port, count in counts.items():
                    if port in AUTH_PORTS and count >= 10 and len(distinct_ports) <= 3:
                        with self.lock:
                            self.last_bruteforce_trigger = now
                            self.last_bruteforce_detail = f"{count} attempts on port {port}"
                        break

                # --- 3. DoS Flood: many connections to a SINGLE web port ---
                for port, count in counts.items():
                    if port in WEB_PORTS and count >= 12 and len(distinct_ports) <= 3:
                        with self.lock:
                            self.last_dos_trigger = now
                            self.last_dos_detail = f"{count} flood connections on port {port}"
                        break
            except Exception:
                pass
            time.sleep(0.08)

    def capture_window(self):
        from collections import Counter
        now = time.time()
        current_io = psutil.net_io_counters()
        elapsed = max(0.5, now - self.last_time)

        if elapsed < 0.6:
            time.sleep(0.6)
            now = time.time()
            current_io = psutil.net_io_counters()
            elapsed = now - self.last_time

        bytes_sent = max(0, current_io.bytes_sent - self.last_io.bytes_sent)
        bytes_recv = max(0, current_io.bytes_recv - self.last_io.bytes_recv)
        pkts_sent = max(0, current_io.packets_sent - self.last_io.packets_sent)
        pkts_recv = max(0, current_io.packets_recv - self.last_io.packets_recv)

        self.last_time = now
        self.last_io = current_io

        bytes_per_sec = (bytes_sent + bytes_recv) / elapsed
        pkts_per_sec = (pkts_sent + pkts_recv) / elapsed

        conns = []
        try:
            conns = psutil.net_connections(kind="inet")
            active_conns = len(conns)
        except (OSError, psutil.Error):
            active_conns = None

        # Filter out our own dashboard connections
        DASHBOARD_PORTS = {5050, 5173}
        AUTH_PORTS = {22, 21, 23, 25, 110, 143, 993, 995, 3389, 5900}
        WEB_PORTS = {80, 443, 8080, 8443, 8000, 3000, 5000}

        external_conns = [
            c for c in conns 
            if c.laddr and c.laddr.port not in DASHBOARD_PORTS and (not c.raddr or c.raddr.port not in DASHBOARD_PORTS)
        ]

        probed_remote_ports = [
            c.raddr.port for c in external_conns 
            if c.raddr and c.status in ['TIME_WAIT', 'SYN_SENT', 'SYN_RECV'] and c.raddr.port < 49152
        ]

        num_probed_ports = len(set(probed_remote_ports))
        port_counts = Counter(probed_remote_ports)
        syn_conns = [c for c in external_conns if c.status in ['SYN_SENT', 'SYN_RECV'] and c.raddr and c.raddr.port < 49152]

        # Detect active patterns in this snapshot
        scan_active = (num_probed_ports >= 6) or (num_probed_ports >= 4 and len(syn_conns) >= 5)
        bf_active = any(cnt >= 10 for p, cnt in port_counts.items() if p in AUTH_PORTS) and num_probed_ports <= 3
        dos_active = any(cnt >= 12 for p, cnt in port_counts.items() if p in WEB_PORTS) and num_probed_ports <= 3

        with self.lock:
            if scan_active and not bf_active and not dos_active:
                self.last_portscan_trigger = now
                self.last_portscan_detail = f"{num_probed_ports} probed ports"
            if bf_active:
                self.last_bruteforce_trigger = now
                top_port, top_cnt = max(((p, c) for p, c in port_counts.items() if p in AUTH_PORTS), key=lambda x: x[1])
                self.last_bruteforce_detail = f"{top_cnt} rapid attempts on port {top_port}"
            if dos_active:
                self.last_dos_trigger = now
                top_port, top_cnt = max(((p, c) for p, c in port_counts.items() if p in WEB_PORTS), key=lambda x: x[1])
                self.last_dos_detail = f"{top_cnt} flood connections on port {top_port}"

            recent = [
                ("DoS", self.last_dos_trigger, self.last_dos_detail),
                ("Brute force", self.last_bruteforce_trigger, self.last_bruteforce_detail),
                ("Port scan", self.last_portscan_trigger, self.last_portscan_detail),
            ]
        name, timestamp, detail = max(recent, key=lambda item: item[1])
        pattern = {"label": name, "detail": detail} if now - timestamp < 20.0 else None
        return {
            "source": "Local network counters and socket activity",
            "pattern": pattern,
            "network_stats": {
                "bytes_per_sec": round(bytes_per_sec, 1),
                "packets_per_sec": round(pkts_per_sec, 1),
                "bytes_sent": bytes_sent,
                "bytes_recv": bytes_recv,
                "pkts_sent": pkts_sent,
                "pkts_recv": pkts_recv,
                "active_conns": active_conns,
                "window_sec": round(elapsed, 1)
            }
        }


class IDSRequestHandler(BaseHTTPRequestHandler):
    def _send(self, status, content_type, payload, filename=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(payload)))
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        try:
            self.end_headers()
            self.wfile.write(payload)
        except ConnectionError:
            pass

    def _json(self, status, body):
        payload = json.dumps(body, allow_nan=False).encode("utf-8")
        self._send(status, "application/json; charset=utf-8", payload)

    def do_GET(self):
        parsed = urlparse(self.path)
        detector = self.server.detector
        incident = INCIDENT_PATH.fullmatch(parsed.path)
        try:
            if parsed.path == "/api/model":
                body = {**detector.model_info(), "recorded_only": self.server.live_monitor is None}
            elif parsed.path == "/api/random-sample":
                label = parse_qs(parsed.query).get("class", ["ANY"])[0]
                body = detector.sample(label)
            elif parsed.path == "/api/sample":
                sample_id = int(parse_qs(parsed.query).get("id", ["0"])[0])
                body = detector.sample_by_id(sample_id)
            elif parsed.path == "/api/live-traffic":
                if self.server.live_monitor is None:
                    raise WorkflowError(404, "Live socket monitoring is disabled in recorded demo mode.")
                with self.server.live_monitor.capture_lock:
                    body = self.server.live_monitor.capture_window()
            elif parsed.path == "/api/live-capture":
                body = self.server.packet_capture.status()
            elif parsed.path == "/api/samples":
                body = [detector.sample(label) for label in detector.classes]
            elif parsed.path == "/api/metrics":
                body = detector.metrics()
            elif parsed.path == "/api/incidents":
                body = self.server.incidents.list()
            elif parsed.path == SEARCH_PATH:
                status, body = search(parsed.query, self.server.incidents.active_search_policy())
                self._json(status, body)
                return
            elif incident and incident[2] in PROBES:
                status, body = self.server.incidents.probe_lab(int(incident[1]), incident[2])
                self._json(status, body)
                return
            elif incident and incident[2] == "lab-burst":
                body = self.server.incidents.probe_lab_burst(int(incident[1]))
            elif incident and incident[2] == "report":
                incident_id = int(incident[1])
                report = self.server.incidents.report(incident_id)
                self._send(200, "text/plain; charset=utf-8", report.encode(), f"AEGIS-incident-{incident_id}.txt")
                return
            elif incident and incident[2] is None:
                body = self.server.incidents.get(int(incident[1]))
            elif parsed.path.startswith("/api/charts/"):
                self._chart(parsed.path.removeprefix("/api/charts/"))
                return
            else:
                self._json(404, {"error": "Unknown endpoint"})
                return
        except WorkflowError as error:
            self._json(error.status, {"error": str(error)})
            return
        except ValueError as error:
            self._json(400, {"error": str(error)})
            return
        except (OSError, psutil.Error, sqlite3.Error):
            self._json(503, {"error": "The requested resource is unavailable"})
            return
        self._json(200, body)

    def _chart(self, path):
        parts = path.split("/")
        if len(parts) == 2 and parts[0] in CHART_DIRS:
            directory = OUTPUT_DIR / parts[0]
            chart = (directory / parts[1]).resolve()
            if chart.parent == directory and chart.suffix.lower() == ".png" and chart.is_file():
                payload = chart.read_bytes()
                self._send(200, mimetypes.guess_type(chart)[0] or "image/png", payload)
                return
        self._json(404, {"error": "Chart not found"})

    def do_POST(self):
        path = urlparse(self.path).path
        incident = INCIDENT_PATH.fullmatch(path)
        is_incident_action = incident and incident[2] in INCIDENT_ACTIONS
        if path not in ("/api/predict", "/api/incidents", "/api/demo/incidents",
                        "/api/live-capture/start", "/api/live-capture/pause") and not is_incident_action:
            self._json(404, {"error": "Unknown endpoint"})
            return
        try:
            if self.headers.get_content_type() != "application/json":
                raise WorkflowError(415, "Send the request as application/json.")
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 8192:
                raise ValueError("Provide a JSON request of up to 8192 bytes")
            data = json.loads(self.rfile.read(size))
            if not isinstance(data, dict):
                raise ValueError("Provide a JSON object")
            status = 200
            if path == "/api/predict":
                response = self.server.detector.predict(data.get("features"))
            elif path == "/api/live-capture/start":
                self.server.packet_capture.start(data.get("address"))
                response = self.server.packet_capture.status()
            elif path == "/api/live-capture/pause":
                self.server.packet_capture.pause()
                response = self.server.packet_capture.status()
            elif path == "/api/incidents":
                response, created = self.server.incidents.open(
                    data.get("sample_id"), data.get("request_id"), data.get("evidence_case", "corroborated"),
                )
                status = 201 if created else 200
            elif path == "/api/demo/incidents":
                response, created = self.server.incidents.open_demo(
                    data.get("scenario"), data.get("seed"), data.get("request_id"),
                    data.get("evidence_case", "corroborated"),
                )
                status = 201 if created else 200
            elif incident[2] == "deploy-policy":
                response = self.server.incidents.deploy_search_policy(int(incident[1]), data.get("note", ""))
            elif incident[2] == "rollback-policy":
                response = self.server.incidents.rollback_search_policy(int(incident[1]))
            elif incident[2] == "deploy-lab-policy":
                response = self.server.incidents.deploy_lab_policy(
                    int(incident[1]), data.get("note", ""), data.get("approved_action"),
                )
            elif incident[2] == "rollback-lab-policy":
                response = self.server.incidents.rollback_lab_policy(int(incident[1]))
            else:
                response = self.server.incidents.review(int(incident[1]), data.get("decision"), data.get("note", ""),
                                                        data.get("changes"))
        except WorkflowError as error:
            self._json(error.status, {"error": str(error)})
            return
        except (UnicodeError, ValueError, RecursionError) as error:
            self._json(400, {"error": str(error)})
            return
        except PermissionError as error:
            self._json(403, {"error": str(error)})
            return
        except (OSError, sqlite3.Error):
            self._json(503, {"error": "Unable to update the local incident store."})
            return
        self._json(status, response)


def run_server(port=5050, incident_db=None, investigator_port=None, investigator_key=None, recorded_only=False):
    with ThreadingHTTPServer(("127.0.0.1", port), IDSRequestHandler) as server:
        server.detector = LsnmDetector(BASE_DIR)
        server.live_monitor = None if recorded_only else LiveNetworkMonitor()
        local_dir = BASE_DIR / ".aegis-local"
        server.incidents = IncidentStore(
            incident_db or local_dir / "incidents.sqlite3",
            server.detector,
            Investigator(investigator_port, investigator_key),
        )
        server.packet_capture = LiveCapture(server.detector, server.incidents)
        print(f"[API Server] LSNM2024 backend running on http://127.0.0.1:{server.server_port}", flush=True)
        server.serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=5050)
    parser.add_argument("--incident-db", type=Path, help="Local SQLite path for simulation cases.")
    parser.add_argument("--recorded-only", action="store_true", help="Disable local socket monitoring for the demo.")
    parser.add_argument("--investigator-port", type=int, help="Loopback port of the optional language model.")
    parser.add_argument("--investigator-key-file", type=Path, help="Local API key file for the language model.")
    args = parser.parse_args()
    key = args.investigator_key_file.read_text(encoding="utf-8").strip() if args.investigator_key_file else None
    run_server(args.port, args.incident_db, args.investigator_port, key, args.recorded_only)
