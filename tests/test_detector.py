import sys, pathlib, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
from detector import is_safe_to_share, luhn_valid, redact, scan

class TestDetector(unittest.TestCase):
    def test_detects_cnic_and_phone(self):
        report = scan("CNIC 35202-1234567-1, call 0300-1234567")
        kinds = {f.kind for f in report.findings}
        self.assertEqual(kinds, {"cnic", "pk_phone"})
        self.assertGreaterEqual(report.risk_score, 40)

    def test_luhn_rejects_fake_card_numbers(self):
        self.assertTrue(luhn_valid("4242 4242 4242 4242"))
        self.assertFalse(luhn_valid("1234 5678 9012 3456"))
        report = scan("reference 1234 5678 9012 3456 only")
        self.assertNotIn("card", {f.kind for f in report.findings})

    def test_iban_detected_once_without_overlap(self):
        report = scan("IBAN PK36SCBL0000001123456702 please")
        self.assertEqual([f.kind for f in report.findings], ["iban"])

    def test_redaction_removes_values(self):
        text = "email me at example@example.com or 0321-7654321"
        redacted = redact(text)
        self.assertNotIn("example@example.com", redacted)
        self.assertNotIn("0321", redacted)
        self.assertIn("[REDACTED:EMAIL]", redacted)
        self.assertTrue(is_safe_to_share(redacted))

    def test_clean_text_is_low_risk(self):
        report = scan("The lecture on software testing starts at nine.")
        self.assertEqual(report.findings, [])
        self.assertEqual(report.risk_level, "low")

    def test_masked_values_hide_middle(self):
        report = scan("CNIC 35202-1234567-1")
        self.assertNotIn("1234567", report.findings[0].masked)

if __name__ == "__main__":
    unittest.main()
