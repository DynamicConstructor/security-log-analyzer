import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from triage_prioritizer import prioritize

class PrioritizerTests(unittest.TestCase):
    def test_grouping_deduplication_and_stable_order(self):
        report = {"findings": [
            {"entity": "bob", "severity": "medium", "category": "Spray", "id": "b"},
            {"entity": "alice", "severity": "high", "category": "Success", "id": "a"},
            {"entity": "alice", "severity": "medium", "category": "Burst", "id": "c"},
            {"entity": "alice", "severity": "medium", "category": "Burst", "id": "c"}]}
        queue = prioritize(report)["entities"]
        self.assertEqual([x["entity"] for x in queue], ["alice", "bob"])
        self.assertEqual(queue[0]["finding_ids"], ["a", "c"])
        self.assertEqual(queue[0]["score"], 7)
        self.assertEqual(queue[0]["priority"], "review")
    def test_empty_report(self):
        self.assertEqual(prioritize({"findings": []})["entities"], [])
    def test_reject_invalid_severity(self):
        with self.assertRaises(ValueError): prioritize({"findings": [{"entity": "bob", "severity": "critical"}]})
    def test_reject_non_dict_findings(self):
        with self.assertRaises(ValueError): prioritize({"findings": ["unexpected"]})
    def test_reject_invalid_report(self):
        with self.assertRaises(ValueError): prioritize({"findings": {}})

    def test_replayed_alert_does_not_inflate_risk_score(self):
        finding = {"entity": "alice", "id": "consistent", "category": "Burst", "severity": "high"}
        once = prioritize({"findings": [finding]})["entities"][0]["score"]
        repeated = prioritize({"findings": [finding] * 100})["entities"][0]["score"]
        self.assertEqual(once, repeated)
    def test_conflicting_reused_finding_id_rejected(self):
        first = {"entity": "alice", "id": "one", "category": "Burst", "severity": "medium"}
        second = {**first, "severity": "high"}
        with self.assertRaisesRegex(ValueError, "Conflicting"):
            prioritize({"findings": [first, second]})
