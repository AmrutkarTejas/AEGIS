"""Opt-in passive IPv4 capture and local LightGBM monitoring on Windows."""

from collections import Counter, defaultdict, deque
import ctypes
from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import IPv4Address
import socket
import sqlite3
from threading import Event, Lock, Thread
from time import monotonic
from uuid import uuid4

import psutil

from packet_context import CONTEXT, WINDOW_SECONDS, PacketContext


CAPTURE_LABELS = ("Port Scan", "ICMP Flood", "SYN Flood")
LOCAL_APP_PORTS = {5050, 5173, 8089}
ALERT_POLICY_VERSION = 4


def adapters():
    status = psutil.net_if_stats()
    return [{"name": name, "address": address.address}
            for name, addresses in psutil.net_if_addrs().items()
            if name in status and status[name].isup
            for address in addresses if address.family == socket.AF_INET
            and not (IPv4Address(address.address).is_loopback or IPv4Address(address.address).is_link_local)]


def ipv4_observation(raw):
    if len(raw) < 20 or raw[0] >> 4 != 4:
        return None
    header = (raw[0] & 15) * 4
    length = int.from_bytes(raw[2:4], "big")
    if not 20 <= header <= length <= len(raw):
        return None
    protocol = raw[9]
    fragment = ((raw[6] & 31) << 8) | raw[7]
    if fragment or protocol not in (1, 6, 17):
        return None
    src, dst = socket.inet_ntoa(raw[12:16]), socket.inet_ntoa(raw[16:20])
    available = length - header
    sport = dport = flags = 0
    features = {
        "Length": length, "IP Length": length, "IP TTL": raw[8], "IP Flags": raw[6] & 224,
        "IP Fragment Offset": fragment, "IP Version": 4, "IP DSCP Field": raw[1] >> 2,
        "TCP Length": None, "TCP Flags": None, "TCP Window Size": None, "UDP Length": None,
        "ICMP Type": None, "HTTP Response Code": None, "HTTP Content-Length": None,
        "Ethernet Type": None, "IP Protocol": {6: 0, 17: 1, 1: 2}[protocol], "HTTP Request Method": None,
    }
    if protocol == 6 and available >= 20:
        offset = (raw[header + 12] >> 4) * 4
        if not 20 <= offset <= available:
            return None
        flags = raw[header + 13]
        features.update({"TCP Flags": flags, "TCP Length": available - offset,
                         "TCP Window Size": int.from_bytes(raw[header + 14:header + 16], "big")})
    elif protocol == 17 and available >= 8:
        features["UDP Length"] = int.from_bytes(raw[header + 4:header + 6], "big")
    elif protocol == 1 and available >= 4:
        features["ICMP Type"] = raw[header]
    else:
        return None
    if protocol in (6, 17):
        sport = int.from_bytes(raw[header:header + 2], "big")
        dport = int.from_bytes(raw[header + 2:header + 4], "big")
    return src, dst, protocol, sport, dport, length, flags, features


@dataclass(slots=True)
class ConnectionStart:
    time: float
    sequence: int
    server_sequence: int | None = None
    completed: bool = False
    refused: bool = False


class TrafficEvidence:
    def __init__(self):
        self.syn = defaultdict(dict)
        self.expirations = deque()
        self.icmp = Counter()
        self.echoes = deque()
        self.votes = Counter()
        self.vote_window = None

    def observe(self, pair, protocol, sport, dport, flags, stamp, sequence=0, acknowledgement=0, icmp_type=None):
        cutoff = stamp - WINDOW_SECONDS
        while self.expirations and self.expirations[0][0].time < cutoff:
            attempt, peer_pair, ports = self.expirations.popleft()
            attempts = self.syn.get(peer_pair)
            if attempts and attempts.get(ports) is attempt:
                del attempts[ports]
                if not attempts:
                    del self.syn[peer_pair]
        while self.echoes and self.echoes[0][0] < cutoff:
            _, key = self.echoes.popleft()
            self.icmp[key] -= 1
            if self.icmp[key] == 0:
                del self.icmp[key]

        if protocol == 1 and icmp_type in (0, 8):
            key = (pair, icmp_type)
            self.echoes.append((stamp, key))
            self.icmp[key] += 1
        if protocol != 6:
            return
        ports = (sport, dport)
        if flags & 18 == 2:
            attempts = self.syn[pair]
            existing = attempts.get(ports)
            if existing is None or existing.sequence != sequence:
                attempt = attempts[ports] = ConnectionStart(stamp, sequence)
                self.expirations.append((attempt, pair, ports))
            return
        reverse = self.syn.get(pair[::-1], {}).get(ports[::-1])
        if reverse is not None and acknowledgement == (reverse.sequence + 1) % 2**32:
            if flags & 4:
                reverse.refused = True
            elif flags & 18 == 18:
                reverse.server_sequence = sequence
        forward = self.syn.get(pair, {}).get(ports)
        if (forward is not None and forward.server_sequence is not None and flags & 22 == 16
                and acknowledgement == (forward.server_sequence + 1) % 2**32):
            forward.completed = True

    def candidates(self, pair, protocol, stamp, icmp_type=None):
        if protocol == 1:
            echoes = self.icmp[pair, icmp_type]
            return {"ICMP Flood": f"Observed {echoes} matching ICMP echo packets for one endpoint pair."} if echoes >= 60 else {}
        if protocol != 6:
            return {}
        completed, incomplete, unanswered = Counter(), Counter(), Counter()
        for (_, port), attempt in self.syn.get(pair, {}).items():
            if attempt.completed:
                completed[port] += 1
            elif attempt.refused:
                incomplete[port] += 1
            elif stamp - attempt.time >= 1:
                incomplete[port] += 1
                unanswered[port] += 1
        failed_ports = len(incomplete.keys() - completed.keys())
        failures, successes = sum(incomplete.values()), sum(completed.values())
        findings = {}
        if failed_ports >= 6 and failures >= 4 * successes:
            findings["Port Scan"] = f"Observed uncompleted or refused connections across {failed_ports} distinct ports."
        port, count = max(unanswered.items(), key=lambda item: item[1], default=(0, 0))
        if count >= 40 and count >= 4 * completed[port]:
            findings["SYN Flood"] = f"Observed {count} connection starts to one port without a completed handshake."
        return findings

    def corroborate(self, pair, candidates, stamp, prediction):
        window = int(stamp // WINDOW_SECONDS)
        if window != self.vote_window:
            self.vote_window = window
            self.votes.clear()
        label = prediction["prediction"]
        if label not in candidates or prediction["confidence"] < 90:
            return None
        self.votes[pair, label] += 1
        return candidates[label] if self.votes[pair, label] >= 3 else None


class LiveCapture:
    def __init__(self, detector, incidents):
        self.detector = detector
        self.incidents = incidents
        self.lock = Lock()
        self.stop = Event()
        self.thread = None
        self.error = None
        self.address = None
        self.events = deque(maxlen=16)
        self.packets = self.classified = 0
        self.investigating = False

    def status(self):
        with self.lock:
            return {
                "running": bool(self.thread and self.thread.is_alive() and not self.stop.is_set()),
                "alert_policy_version": ALERT_POLICY_VERSION,
                "requires_admin": not bool(getattr(ctypes, "windll", None) and ctypes.windll.shell32.IsUserAnAdmin()),
                "address": self.address, "packets": self.packets, "classified": self.classified,
                "error": self.error, "events": list(self.events), "investigating": self.investigating,
                "interfaces": adapters(), "automatic_alert_labels": CAPTURE_LABELS,
            }

    def start(self, address):
        if not isinstance(address, str) or address not in {item["address"] for item in adapters()}:
            raise ValueError("Choose an active local IPv4 interface.")
        if not hasattr(socket, "SIO_RCVALL"):
            raise ValueError("This capture backend requires Windows.")
        with self.lock:
            if self.thread and self.thread.is_alive():
                raise ValueError("Pause capture before selecting another interface.")
            try:
                ip_socket = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
                try:
                    ip_socket.bind((address, 0))
                    ip_socket.settimeout(.25)
                    ip_socket.ioctl(socket.SIO_RCVALL, 3)  # RCVALL_IPLEVEL, without promiscuous mode
                except (OSError, ValueError):
                    ip_socket.close()
                    raise
            except PermissionError as error:
                raise PermissionError("Windows denied packet capture. Restart AEGIS with Start-Demo.ps1 -LiveCapture in Administrator PowerShell.") from error
            self.address, self.error = address, None
            self.events.clear()
            self.packets = self.classified = 0
            self.stop.clear()
            self.thread = Thread(target=self._capture, args=(ip_socket,), name="aegis-ipv4-capture", daemon=True)
            self.thread.start()

    def pause(self):
        with self.lock:
            self.stop.set()
            thread = self.thread
        if thread:
            thread.join(timeout=2)
            if thread.is_alive():
                raise ValueError("Capture is stopping. Try again shortly.")

    def _capture(self, ip_socket):
        context = PacketContext()
        evidence = TrafficEvidence()
        window, next_sample, cooldown = None, 0, {}
        try:
            with ip_socket:
                while not self.stop.is_set():
                    try:
                        raw = ip_socket.recv(65535)
                    except TimeoutError:
                        continue
                    packet = ipv4_observation(raw)
                    if packet is None:
                        continue
                    src, dst, protocol, sport, dport, length, flags, fields = packet
                    if sport in LOCAL_APP_PORTS or dport in LOCAL_APP_PORTS:
                        continue
                    stamp = monotonic()
                    if window != int(stamp // WINDOW_SECONDS):
                        window = int(stamp // WINDOW_SECONDS)
                        cooldown = {key: until for key, until in cooldown.items() if until > stamp}
                    pair = (src, dst)
                    header = (raw[0] & 15) * 4
                    sequence = int.from_bytes(raw[header + 4:header + 8], "big") if protocol == 6 else 0
                    acknowledgement = int.from_bytes(raw[header + 8:header + 12], "big") if protocol == 6 else 0
                    icmp_type = fields["ICMP Type"]
                    evidence.observe(pair, protocol, sport, dport, flags, stamp, sequence, acknowledgement, icmp_type)
                    candidates = evidence.candidates(pair, protocol, stamp, icmp_type) if stamp >= next_sample else {}
                    values = context.observe(stamp, src, dst, protocol, sport, dport, length, flags, selected=bool(candidates))
                    with self.lock:
                        self.packets += 1
                    if not candidates:
                        continue
                    next_sample = stamp + .025
                    features = {**fields, **dict(zip(CONTEXT, values))}
                    prediction = self.detector.predict(features, explain=False)
                    with self.lock:
                        self.classified += 1
                    label = prediction["prediction"]
                    finding = evidence.corroborate(pair, candidates, stamp, prediction)
                    key = (*pair, label)
                    if finding and stamp >= cooldown.get(key, 0):
                        with self.lock:
                            if self.stop.is_set() or self.investigating:
                                continue
                            self.investigating = True
                        cooldown[key] = stamp + 60
                        Thread(target=self._investigate, args=(features, label, finding),
                               name="aegis-live-investigation", daemon=True).start()
        except (OSError, ValueError, RuntimeError) as error:
            with self.lock:
                self.error = str(error)
        finally:
            self.stop.set()

    def _investigate(self, features, label, finding):
        try:
            case = self.incidents.open_live(features, label, finding, uuid4().hex)
            with self.lock:
                self.events.appendleft({
                    "time": datetime.now(timezone.utc).isoformat(), "prediction": label,
                    "confidence": case["prediction"]["confidence"], "incident": case["id"], "finding": finding,
                })
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as error:
            with self.lock:
                self.error = f"Live investigation could not open: {error}"
        finally:
            with self.lock:
                self.investigating = False
