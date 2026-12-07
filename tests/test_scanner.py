import unittest

from validador_publicacion_skills import scan_document


class ScannerTests(unittest.TestCase):
    def test_reports_keys_and_values_without_echoing_value(self) -> None:
        findings = scan_document({"api_token": "ghp_abcdefghijklmnopqrstuv", "visible": "ok"})
        self.assertEqual([finding.kind for finding in findings], ["key", "value"])
        self.assertEqual(findings[0].path, "api_token")
        self.assertEqual(findings[1].path, "api_token")

    def test_accepts_custom_policy(self) -> None:
        findings = scan_document({"project": "interno"}, {"forbidden_key_patterns": [], "forbidden_value_patterns": ["interno"]})
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].kind, "value")


if __name__ == "__main__":
    unittest.main()
