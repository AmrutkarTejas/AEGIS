from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from train_http_request_lightgbm import FEATURES, challenge_requests, parse_request


class HttpRequestFeatureTests(unittest.TestCase):
    def test_source_and_header_values_do_not_become_features(self):
        first = parse_request("GET /abc?q=quarterly+report HTTP/1.1\r\nHost: first.test\r\n\r\n")
        second = parse_request("GET /xyz?q=quarterly+report HTTP/1.1\r\nHost: second.test\r\n\r\n")
        self.assertEqual(first, second)
        self.assertEqual(len(first[0]), len(FEATURES))

    def test_published_label_is_read_separately_from_request(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "labeled.txt"
            request = "GET /search?q=reference+material HTTP/1.1\n\n"
            path.write_text(f"Start - Id: 1\nclass: Valid\n{request}End - Id: 1\n"
                            f"Start - Id: 2\nclass: SqlInjection\n{request}End - Id: 2\n",
                            encoding="utf-8")
            rows = list(challenge_requests(path))
        self.assertEqual([row[2] for row in rows], [0, 1])
        self.assertEqual(rows[0][:2], rows[1][:2])

    def test_archive_marker_and_numeric_header_signals(self):
        request = "GET /reference HTTP/1.1\nX-Note: HTML reference\n\nnull\n"
        features, _ = parse_request(request, empty_body_marker="null")
        by_name = dict(zip(FEATURES, features))
        self.assertEqual(by_name["body_length"], 0)
        self.assertEqual(by_name["sql_vocabulary_count"], 0)
        self.assertEqual(by_name["header_web_vocabulary_max"], 1)


if __name__ == "__main__":
    unittest.main()
