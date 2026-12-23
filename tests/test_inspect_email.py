import hashlib
import sys
import unittest
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

from inspect_email import (  # noqa: E402
    analyze_email,
    defang,
    extract_urls,
    format_terminal,
)


class InspectEmailTests(unittest.TestCase):
    def test_synthetic_sample_reports_attachment_hash_and_defanged_url(self):
        sample = (PROJECT_ROOT / "samples" / "synthetic-phishing.eml").read_bytes()
        report = analyze_email(sample)
        attachment = b"Synthetic training attachment; not malicious evidence.\n"

        self.assertIn("Date (UTC): 2026-12-23T10:00:00+00:00", report)
        self.assertIn(
            "Attachment SHA-256 (training-note.txt): "
            + hashlib.sha256(attachment).hexdigest(),
            report,
        )
        self.assertIn("hxxps://portal[.]example[.]test/review", report)

    def test_missing_and_malformed_date_headers_do_not_crash(self):
        without_date = (
            b"From: analyst@example.test\r\n"
            b"Subject: No date\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"No Date header.\r\n"
        )
        malformed_date = (
            b"From: analyst@example.test\r\n"
            b"Date: definitely not a date\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"Malformed Date header.\r\n"
        )

        self.assertIn("Date (UTC): missing", analyze_email(without_date))
        self.assertIn("Date (UTC): invalid", analyze_email(malformed_date))

    def test_empty_input_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "input EML is empty"):
            analyze_email(b"")

    def test_subject_url_is_defanged(self):
        raw = (
            b"From: analyst@example.test\r\n"
            b"Subject: Review HTTPS://Portal.Example.TEST/login now\r\n"
            b"\r\n"
            b"Body text.\r\n"
        )

        report = analyze_email(raw)

        self.assertIn(
            "Subject: Review hxxps://Portal[.]Example[.]TEST/login now",
            report,
        )

    def test_terminal_formatting_has_plain_and_colored_modes(self):
        report = analyze_email(
            (PROJECT_ROOT / "samples" / "simulated-auth-failures.eml").read_bytes()
        )

        plain = format_terminal(report)
        colored = format_terminal(report, color=True)

        self.assertIn("EVIDENCE  |  OFFLINE EML INSPECTION", plain)
        self.assertRegex(plain, r"(?m)^\s+SPF:\s+fail$")
        self.assertNotIn("\033[", plain)
        self.assertIn("\033[1;36m", colored)
        self.assertIn("\033[31mfail\033[0m", colored)

    def test_unknown_mime_charset_is_reported_without_crashing(self):
        malformed_mime = (
            b"From: analyst@example.test\r\n"
            b"Subject: Unknown charset\r\n"
            b'Content-Type: text/plain; charset="not-a-real-charset"\r\n\r\n'
            b"Body text.\r\n"
        )

        report = analyze_email(malformed_mime)

        self.assertIn("Warning: Could not decode a text/plain MIME part:", report)

    def test_mixed_case_http_schemes_are_extracted_and_defanged(self):
        urls = extract_urls(
            "HTTP://Portal.Example.TEST/a HTTPS://Secure.Example.TEST/b "
            "hTtPs://Mixed.Example.TEST/c."
        )

        self.assertEqual(
            {
                "HTTP://Portal.Example.TEST/a",
                "HTTPS://Secure.Example.TEST/b",
                "hTtPs://Mixed.Example.TEST/c",
            },
            urls,
        )
        self.assertEqual(
            "hxxps://Secure[.]Example[.]TEST/b",
            defang("HTTPS://Secure.Example.TEST/b"),
        )
        self.assertEqual(
            "hxxp://Portal[.]Example[.]TEST/a",
            defang("HTTP://Portal.Example.TEST/a"),
        )
        self.assertEqual("mailer@newisty[.]cfd", defang("mailer@newisty[.]cfd"))

    def test_sanitized_case_fixture_preserves_defanged_sender_domain(self):
        sample = (
            PROJECT_ROOT / "samples" / "soc-lab-002-sanitized.eml"
        ).read_bytes()

        report = analyze_email(sample)

        self.assertIn("mailer@newisty[.]cfd", report)
        self.assertNotIn("newisty[[.]]cfd", report)

    def test_simulated_authentication_failures_are_reported(self):
        sample = (
            PROJECT_ROOT / "samples" / "simulated-auth-failures.eml"
        ).read_bytes()
        report = analyze_email(sample)

        self.assertIn("SPF: fail", report)
        self.assertIn("DKIM: fail", report)
        self.assertIn("DMARC: fail", report)


if __name__ == "__main__":
    unittest.main()
