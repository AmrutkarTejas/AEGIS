from pathlib import Path
import sys
import unittest

import numpy as np


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from train_lsnm2024_context import PACKET_DTYPE
from train_lsnm2024_holdout import APPLICATION, ApplicationFeatures


class HoldoutFeatureTests(unittest.TestCase):
    def test_history_excludes_future_packets_and_resets_across_partitions(self):
        packets = np.array([
            (1.0, 1, 2, 6, 1200, 80, 52, 2),
            (2.0, 2, 1, 6, 80, 1200, 60, 16),
            (3.0, 1, 2, 6, 1200, 80, 52, 16),
        ], dtype=PACKET_DTYPE)
        builder = ApplicationFeatures(len(packets))
        builder.packet[1, 0] = 1  # Dissected HTTP
        builder.packet[1, 4] = 8  # TCP payload length
        rows = np.arange(len(packets))
        result = builder.aggregate(packets, rows, rows, np.array([0, 0, 1]))
        history = result[:, len(APPLICATION):]
        np.testing.assert_array_equal(history[:, 0], [1, 2, 1])
        np.testing.assert_array_equal(history[:, 1], [0, 0.5, 0])
        np.testing.assert_array_equal(history[:, 6], [0, 0.5, 0])


if __name__ == "__main__":
    unittest.main()
