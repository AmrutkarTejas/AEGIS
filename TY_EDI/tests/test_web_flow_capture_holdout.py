import csv
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from train_web_flow_capture_holdout import EXTRA, RICH, read_web


class WebFlowGroundTruthTests(unittest.TestCase):
    def test_attempted_labels_are_excluded_and_directions_preserved(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "capture.csv"
            columns = ["Dst Port", "Protocol", "Flow Duration", "Total Fwd Packet", "Total Bwd packets",
                       "Label", "Attempted Category", *(aliases[0] for aliases in EXTRA.values())]
            shared = [80, 6, 100_000, 7, 5]
            payload = [400, 600, 300, 400, 3, 4, 20_000, 10_000, 12_000, 8_000, 2]
            with path.open("w", encoding="utf-8", newline="") as output:
                writer = csv.writer(output)
                writer.writerow(columns)
                writer.writerow([*shared, "Web Attack - SQL", -1, *payload])
                writer.writerow([*shared, "Web Attack - XSS", 2, *payload])
                writer.writerow([*shared, "Benign", -1, *payload])
            samples = read_web(path)
        self.assertEqual([label for _, label in samples], ["SQL Injection", "Benign"])
        features = dict(zip(RICH, samples[0][0], strict=True))
        self.assertEqual(features["reverse_payload_fraction"], 0.6)
        self.assertEqual(features["forward_iat_mean"], 0.02)


if __name__ == "__main__":
    unittest.main()
