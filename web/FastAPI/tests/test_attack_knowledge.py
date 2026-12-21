import gzip
import json
import tempfile
import unittest
from pathlib import Path

from app.attack_knowledge import AttackKnowledgeIndex, get_attack_knowledge


class AttackKnowledgeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "attack.json.gz"
        parent = {"id": "T1055", "name": "Process Injection"}
        entries = []
        for identifier, name, domain, kind, parent_value in (
            ("T1055", "Process Injection", "enterprise-attack", "technique", None),
            ("T1055.012", "Process Hollowing", "enterprise-attack", "subtechnique", parent),
            ("TA0004", "Privilege Escalation", "enterprise-attack", "tactic", None),
            ("T1631", "Process Injection", "mobile-attack", "technique", None),
        ):
            entries.append({"id": identifier, "stix_id": "attack-pattern--" + identifier,
                            "name": name, "domain": domain, "type": kind, "parent": parent_value,
                            "tactics": [{"id": "TA0004", "name": "Privilege Escalation"}] if kind != "tactic" else [],
                            "description": "Official description " * 100, "revoked": False,
                            "deprecated": False, "url": "https://attack.mitre.org/"})
        with gzip.open(self.path, "wt", encoding="utf-8") as stream:
            json.dump({"version": "fixture", "entries": entries, "objects": []}, stream)
        self.index = AttackKnowledgeIndex(self.path)

    def test_exact_id_does_not_match_parent_or_invent_unknown_id(self):
        self.assertEqual([entry["id"] for entry in self.index.search("t1055.012是什么？")], ["T1055.012"])
        self.assertEqual(self.index.search("T9999"), [])
        self.assertEqual(self.index.context("T9999")["missing_ids"], ["T9999"])

    def test_name_chinese_alias_and_matrix_filter(self):
        self.assertEqual(self.index.search("进程注入")[0]["id"], "T1055")
        self.assertEqual(self.index.search("Mobile 进程注入")[0]["id"], "T1631")
        self.assertEqual(self.index.search("Process Hollowing")[0]["id"], "T1055.012")
        self.assertEqual(self.index.search("普通无关问题"), [])

    def test_subtechnique_parent_tactic_and_bounded_description(self):
        context = self.index.context("T1055.012的战术和父技术")
        self.assertEqual(context["sources"][0]["parent"]["id"], "T1055")
        self.assertEqual(context["sources"][0]["tactics"][0]["id"], "TA0004")
        self.assertLessEqual(len(context["excerpts"][0]["description"]), 350)
        children = self.index.context("T1055的子技术")
        self.assertEqual(children["child_count"], 1)
        self.assertEqual(children["children"][0]["id"], "T1055.012")

    def test_existing_ids_beyond_limit_are_truncated_instead_of_missing(self):
        context = self.index.context("T1055 T1055.012 TA0004 T1631 T9999")
        self.assertEqual(context["missing_ids"], ["T9999"])
        self.assertTrue(context["truncated"])


class BundledAttackKnowledgeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.index = get_attack_knowledge()

    def test_release_mapping_and_official_parent(self):
        self.assertEqual(self.index.document["version"], "20.1")
        source = self.index.context("T1055")["sources"][0]
        self.assertEqual({item["name"] for item in source["tactics"]},
                         {"Stealth", "Privilege Escalation"})
        child = self.index.context("T1055.012")["sources"][0]
        self.assertEqual(child["parent"]["id"], "T1055")

    def test_all_three_matrices_have_active_tactics_and_techniques(self):
        for domain in ("enterprise-attack", "mobile-attack", "ics-attack"):
            active = [entry for entry in self.index.entries if entry["domain"] == domain
                      and not entry["revoked"] and not entry["deprecated"]]
            self.assertTrue(any(entry["type"] == "tactic" for entry in active))
            self.assertTrue(any(entry["type"] == "technique" for entry in active))
            for entry in active:
                if entry["type"] != "tactic":
                    self.assertTrue(entry["tactics"], entry["id"])
                if entry["type"] == "subtechnique":
                    self.assertIsNotNone(entry["parent"], entry["id"])


if __name__ == "__main__":
    unittest.main()
