import secrets
import unittest

from src import ctr_mode, gcm_mode
from src.errors import DecryptionError, FormatError

AAD = gcm_mode.build_aad(7, "analyst_notes", "2026-01-01T00:00:00Z", "AMBER", "high")
TEXT = "Phishing domain reported (fictional)"


class TestGcmNegative(unittest.TestCase):
    def setUp(self):
        self.key = secrets.token_bytes(32)
        self.blob = gcm_mode.encrypt_field(self.key, TEXT, AAD)

    def test_modified_nonce_is_rejected(self):
        # byte 0 is the version, bytes 1-12 are the nonce: flip one nonce bit
        bad = self.blob[:1] + bytes([self.blob[1] ^ 1]) + self.blob[2:]
        with self.assertRaises(DecryptionError):
            gcm_mode.decrypt_field(self.key, bad, AAD)

    def test_truncated_ciphertext_is_rejected(self):
        # remove the last byte, so the 16-byte tag is incomplete
        with self.assertRaises(DecryptionError):
            gcm_mode.decrypt_field(self.key, self.blob[:-1], AAD)

    def test_tag_removed_completely_is_rejected(self):
        # keep only version + nonce + 1 byte: shorter than nonce + tag
        with self.assertRaises(FormatError):
            gcm_mode.decrypt_field(self.key, self.blob[:14], AAD)

    def test_unknown_version_is_format_error(self):
        bad = bytes([self.blob[0] + 1]) + self.blob[1:]
        with self.assertRaises(FormatError):
            gcm_mode.decrypt_field(self.key, bad, AAD)


class TestCtrNegative(unittest.TestCase):
    def setUp(self):
        self.key = secrets.token_bytes(32)
        self.blob = ctr_mode.encrypt_field(self.key, TEXT, AAD)

    def test_unknown_version_is_format_error(self):
        bad = bytes([self.blob[0] + 1]) + self.blob[1:]
        with self.assertRaises(FormatError):
            ctr_mode.decrypt_field(self.key, bad, AAD)

    def test_modified_nonce_is_not_detected_but_gives_different_text(self):
        # "not detected" = no error; the returned text is simply wrong
        bad = self.blob[:1] + bytes([self.blob[1] ^ 1]) + self.blob[2:]
        self.assertNotEqual(ctr_mode.decrypt_field(self.key, bad, AAD), TEXT)

    def test_truncated_ciphertext_is_not_detected(self):
        # CTR just returns a shorter result; nothing notices the missing bytes
        result = ctr_mode.decrypt_field(self.key, self.blob[:-1], AAD)
        self.assertEqual(result, TEXT[:-1])


class RoundTripEdgeCases:
    mode = None

    def check(self, text):
        key = secrets.token_bytes(32)
        blob = self.mode.encrypt_field(key, text, AAD)
        self.assertEqual(self.mode.decrypt_field(key, blob, AAD), text)

    def test_empty_text(self):
        self.check("")

    def test_non_ascii_text(self):
        self.check("caf\u00e9 \u2713 \u0443\u0437\u0431\u0435\u043a")


class TestGcmEdgeCases(RoundTripEdgeCases, unittest.TestCase):
    mode = gcm_mode


class TestCtrEdgeCases(RoundTripEdgeCases, unittest.TestCase):
    mode = ctr_mode


if __name__ == "__main__":
    unittest.main()