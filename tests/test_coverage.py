import unittest

from msgcheck.engine import DIRECTORY_ONLY_2019
from msgcheck.jt1078.signaling import EXTENSIONS
from msgcheck.jt808.schemas import REGISTRY
from tools.coverage_report import (
    CATALOG_1078, CATALOG_2013, CATALOG_2019, build, validate,
)


class CoverageDispositionTests(unittest.TestCase):
    def test_registry_matches_catalog_without_missing_or_extra(self):
        self.assertEqual(len(CATALOG_2013), 65)
        self.assertEqual(len(CATALOG_2019), 71)
        self.assertEqual(len(CATALOG_1078), 19)
        problems = validate(build())
        self.assertEqual(problems, [])

    def test_counts_and_directory_only_state(self):
        entries = build()
        c = {k: sum(e["protocol"] == p and e.get("version") == v for e in entries)
             for k, p, v in (("2013", "jt808", "2013"), ("2019", "jt808", "2019"),
                              ("1078", "jt1078-draft", "2016-draft"))}
        self.assertEqual(c, {"2013": 65, "2019": 71, "1078": 19})
        d = [e for e in entries if e["status"] == "directory_only_no_definition"]
        self.assertEqual({int(e["message_id"], 16) for e in d}, set(DIRECTORY_ONLY_2019))
        self.assertEqual(len(d), 7)
        self.assertEqual(sum(e["status"] == "partial_pending" for e in entries), 4)
        self.assertEqual(sum(e["status"] == "implemented_reference" for e in entries), 19)

    def test_every_entry_has_test_mapping_and_original_profiles_are_separate(self):
        for e in build():
            self.assertTrue(e["test_module"].startswith("tests.test_"))
        self.assertEqual(len([k for k in REGISTRY if k[0] == "2013"]), 65)
        self.assertEqual(len([k for k in REGISTRY if k[0] == "2019"]), 64)
        self.assertEqual(len(EXTENSIONS), 19)
        self.assertFalse(any(mid in EXTENSIONS for mid in (0x0001, 0x8001, 0x0200, 0x8103)))

    def test_markdown_generated_docs_are_current(self):
        from pathlib import Path
        from tools.coverage_report import markdown
        root = Path(__file__).resolve().parents[1]
        self.assertEqual((root / "docs" / "覆盖矩阵.md").read_text(encoding="utf-8"),
                         markdown(build()))


if __name__ == "__main__":
    unittest.main()

