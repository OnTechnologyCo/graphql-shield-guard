import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "cli"))

import graphql_shield_guard  # noqa: E402


class TestGraphqlShieldGuard(unittest.TestCase):
    def test_hardened_schema_scores_100(self) -> None:
        sdl = (ROOT / "samples" / "hardened_schema.graphql").read_text(encoding="utf-8")
        report = graphql_shield_guard.audit_sdl(sdl)
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["grade"], "HARDENED")
        self.assertEqual(report["findingCount"], 0)

    def test_vulnerable_schema_catches_all_8_rules(self) -> None:
        sdl = (ROOT / "samples" / "vulnerable_schema.graphql").read_text(encoding="utf-8")
        report = graphql_shield_guard.audit_sdl(sdl)
        rule_ids = {f["rule_id"] for f in report["findings"]}
        expected = {f"GQL-00{i}" for i in range(1, 9)}
        self.assertEqual(rule_ids, expected)
        self.assertEqual(report["score"], 0)
        self.assertEqual(report["grade"], "VULNERABLE")


if __name__ == "__main__":
    unittest.main(verbosity=2)
