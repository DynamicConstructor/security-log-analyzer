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
        self.assertEqual(queue[0]["score"], 9)
        self.assertEqual(queue[0]["priority"], "urgent review")
    def test_empty_report(self):
        self.assertEqual(prioritize({"findings": []})["entities"], [])
    def test_reject_invalid_severity(self):
        with self.assertRaises(ValueError): prioritize({"findings": [{"entity": "bob", "severity": "critical"}]})
    def test_reject_non_dict_findings(self):
        with self.assertRaises(ValueError): prioritize({"findings": ["unexpected"]})
    def test_reject_invalid_report(self):
        with self.assertRaises(ValueError): prioritize({"findings": {}})
