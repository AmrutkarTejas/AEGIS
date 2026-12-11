import gzip
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import numpy as np
from sklearn.neighbors import NearestNeighbors

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from evaluate_flow_capture_shift import predict
from evaluate_flow_false_positives import revise
from evaluate_ftp_false_positives import ftp_override, ftp_space
from train_independent_capture_flows import load_berkat, load_darpa, unsw_label


class CaptureGroundTruthTests(unittest.TestCase):
    def test_padded_darpa_addresses_match_dissected_metadata(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            with gzip.open(root / "darpa-w3wed.list.gz", "wt") as labels:
                labels.write("1 06/17/1998 10:00:00 00:00:01 ftp 54321 21 "
                             "192.000.002.001 192.000.002.002 1 ftp-write\n")
            metadata = ("1.00\t192.0.2.1\t192.0.2.2\t54321\t21\t0\n"
                        "1.10\t192.0.2.2\t192.0.2.1\t21\t54321\t0\n")
            with patch("train_independent_capture_flows.subprocess.run",
                       return_value=subprocess.CompletedProcess([], 0, metadata, "")):
                rows, truncated = load_darpa(root, Path("tshark"))
        self.assertFalse(truncated)
        self.assertEqual([label for _, label in rows], ["FTP Exploitation"])
        self.assertEqual(rows[0][0][1:3], (1, 1))

    def test_ftp_fuzzing_is_not_ftp_exploitation(self):
        event = {"Attack category": "Fuzzers", "Attack subcategory": "FTP", "Attack Name": "FTP"}
        self.assertIsNone(unsw_label(event))
        self.assertEqual(unsw_label({**event, "Attack category": "Exploits"}), "FTP Exploitation")

    def test_extra_features_do_not_change_validation_control_selection(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            columns = "Label,Flow Duration,Total Fwd Packets,Total Backward Packets,Destination Port\n"
            for kind, label in (("sqli", "SQL Injection"), ("xss", "XSS")):
                (root / f"capture_{kind}_cleaned.csv").write_text(
                    columns + f"{label},5000,4,4,80\nBENIGN,5000,3,3,80\nBENIGN,5000,2,2,21\n",
                    encoding="utf-8",
                )
            original = load_berkat(root)
            enriched = load_berkat(root, lambda _row, _base: (0.0,))
        self.assertEqual([label for _, label in original], ["SQL Injection", "Benign", "XSS", "Benign"])
        self.assertEqual([(vector[:-1], label) for vector, label in enriched], original)

    def test_ftp_constraint_applies_only_to_unambiguous_web_service(self):
        features = np.array([[1, 2, 3, 0.6, 5, 0, 1], [1, 2, 3, 0.6, 5, 1, 1], [1, 2, 3, 0.6, 5, 1, 0]])
        with patch("evaluate_flow_capture_shift.lgb.Booster") as booster:
            booster.predict.return_value = np.tile([0.1, 0.6, 0.2, 0.1], (3, 1))
            result = predict(booster, None, None, 0, 0, features)
        self.assertEqual(result.tolist(), [2, 1, 1])

    def test_web_filter_preserves_predictions_for_missing_metadata(self):
        original = np.array([1, 2, 3, 2])
        probabilities = np.array([[np.nan, np.nan], [np.nan, np.nan], [0.9, 0.1], [0.2, 0.8]])
        self.assertEqual(revise(original, probabilities, 2, 0.5).tolist(), [1, 2, 0, 2])

    def test_ftp_filter_preserves_alerts_near_an_attack_reference(self):
        flows = np.array([[0.04, 5, 3], [0.7, 5, 3], [0.04, 5, 3]])
        benign = NearestNeighbors().fit(ftp_space(np.repeat(flows[:2], 4, axis=0)))
        attack = NearestNeighbors(n_neighbors=1).fit(ftp_space(flows[1:2]))
        guesses = ftp_override(np.array([1, 1, 2]), flows, benign, attack, 0.1)
        self.assertEqual(guesses.tolist(), [0, 1, 2])


if __name__ == "__main__":
    unittest.main()
