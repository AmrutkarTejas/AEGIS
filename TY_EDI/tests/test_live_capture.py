from pathlib import Path
import socket
import sys
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from live_capture import LiveCapture, TrafficEvidence, ipv4_observation
from packet_context import CONTEXT, PacketContext


class LiveCaptureTests(unittest.TestCase):
    def tcp_observation(self):
        data = bytearray(40)
        data[0], data[2:4], data[6], data[8], data[9] = 0x45, b"\0\x28", 64, 64, 6
        data[12:16] = socket.inet_aton("192.0.2.10")
        data[16:20] = socket.inet_aton("192.0.2.20")
        data[20:24] = b"\xca\xfe\x01\xbb"
        data[32:36] = b"\x50\x10\x20\x00"
        return bytes(data)

    def test_reads_headers_and_builds_window_features(self):
        *packet, fields = ipv4_observation(self.tcp_observation())
        self.assertEqual(packet, ["192.0.2.10", "192.0.2.20", 6, 51966, 443, 40, 16])
        self.assertIsNone(fields["HTTP Request Method"])
        self.assertEqual(fields["TCP Window Size"], 8192)
        self.assertIsNone(ipv4_observation(self.tcp_observation()[:-1]))
        context = PacketContext()
        first = dict(zip(CONTEXT, context.observe(5, *packet)))
        second = dict(zip(CONTEXT, context.observe(5.2, *packet)))
        restarted = dict(zip(CONTEXT, context.observe(10.2, *packet)))
        self.assertEqual(first["window_packets"], 1)
        self.assertEqual(second["window_packets"], 2)
        self.assertEqual(restarted["window_packets"], 1)

    def test_start_and_pause_manage_the_passive_socket(self):
        detector = Mock()
        capture = LiveCapture(detector, Mock())
        raw_socket = Mock()
        raw_socket.__enter__ = Mock(return_value=raw_socket)
        raw_socket.__exit__ = Mock()
        raw_socket.recv.side_effect = [self.tcp_observation(), OSError("NIC disconnected")]
        interfaces = [{"name": "Lab NIC", "address": "192.0.2.10"}]
        with patch("live_capture.adapters", return_value=interfaces), patch("live_capture.socket.socket", return_value=raw_socket), \
                patch("live_capture.socket.SIO_RCVALL", 1, create=True):
            capture.start("192.0.2.10")
            capture.thread.join(timeout=2)
            capture.pause()
            status = capture.status()
        self.assertFalse(status["running"])
        self.assertEqual((status["packets"], status["classified"]), (1, 0))
        self.assertEqual(status["events"], [])
        detector.predict.assert_not_called()
        capture.incidents.open_live.assert_not_called()

    def test_port_scan_needs_observed_scope_and_matching_predictions(self):
        evidence = TrafficEvidence()
        pair = ("192.0.2.10", "192.0.2.20")
        prediction = {"prediction": "Port Scan", "confidence": 99}
        for port in range(6):
            evidence.observe(pair, 6, 50000, port + 1, 2, 5.1)
        self.assertEqual(evidence.candidates(pair, 6, 5.2), {})
        candidates = evidence.candidates(pair, 6, 6.2)
        self.assertIsNone(evidence.corroborate(pair, candidates, 6.2, prediction))
        self.assertIsNone(evidence.corroborate(pair, candidates, 6.3, prediction))
        self.assertIn("6 distinct ports", evidence.corroborate(pair, candidates, 6.4, prediction))
        self.assertIsNone(evidence.corroborate(pair, candidates, 6.4, {"prediction": "SQL Injection", "confidence": 99}))

    def test_browsing_bursts_with_completed_handshakes_are_not_candidates(self):
        evidence = TrafficEvidence()
        pair = ("192.0.2.10", "192.0.2.20")
        for i in range(64):
            source_port = 50000 + i
            service = 443 if i < 50 else 8000 + i
            evidence.observe(pair, 6, source_port, service, 2, 5.1, sequence=100)
            evidence.observe(pair[::-1], 6, service, source_port, 18, 5.1, sequence=200, acknowledgement=101)
            evidence.observe(pair, 6, source_port, service, 16, 5.1, sequence=101, acknowledgement=201)
        # Even a high model score has no corroboration after ordinary handshakes.
        candidates = evidence.candidates(pair, 6, 7)
        self.assertEqual(candidates, {})
        self.assertIsNone(evidence.corroborate(pair, candidates, 7, {"prediction": "SYN Flood", "confidence": 100}))

    def test_retransmissions_do_not_count_as_distinct_incomplete_connections(self):
        evidence = TrafficEvidence()
        pair = ("192.0.2.10", "192.0.2.20")
        for i in range(50):
            evidence.observe(pair, 6, 50000, 443, 2, 5 + i / 100, sequence=100)
        self.assertEqual(evidence.candidates(pair, 6, 7), {})


if __name__ == "__main__":
    unittest.main()
