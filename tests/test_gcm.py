import secrets
import unittest

from src.errors import DecryptionError, FormatError
from src.gcm_mode import build_aad, decrypt_field, encrypt_field

PLAINTEXT = "Phishing domain reported by Example Bank (fictional)"


class TestGcm(unittest.TestCase):
    def setUp(self):
        self.key = secrets.token_bytes(32)
        self.aad = build_aad(5, "analyst_notes", "2026-01-01T00:00:00Z", "AMBER", "high")

    def test_round_trip(self):
        blob = encrypt_field(self.key, PLAINTEXT, self.aad)
        self.assertEqual(decrypt_field(self.key, blob, self.aad), PLAINTEXT)

    def test_same_text_gives_different_blobs(self):
        blob1 = encrypt_field(self.key, PLAINTEXT, self.aad)
        blob2 = encrypt_field(self.key, PLAINTEXT, self.aad)
        self.assertNotEqual(blob1, blob2)

    def test_wrong_key_is_rejected(self):
        blob = encrypt_field(self.key, PLAINTEXT, self.aad)
        other_key = secrets.token_bytes(32)
        with self.assertRaises(DecryptionError):
            decrypt_field(other_key, blob, self.aad)

    def test_changed_ciphertext_is_rejected(self):
        blob = encrypt_field(self.key, PLAINTEXT, self.aad)
        # layout: 1 version + 12 nonce, so index 20 is inside the ciphertext
        tampered = blob[:20] + bytes([blob[20] ^ 1]) + blob[21:]
        with self.assertRaises(DecryptionError):
            decrypt_field(self.key, tampered, self.aad)

    def test_changed_tag_is_rejected(self):
        blob = encrypt_field(self.key, PLAINTEXT, self.aad)
        tampered = blob[:-1] + bytes([blob[-1] ^ 1])
        with self.assertRaises(DecryptionError):
            decrypt_field(self.key, tampered, self.aad)

    def test_other_record_id_is_rejected(self):
        blob = encrypt_field(self.key, PLAINTEXT, self.aad)
        other_aad = build_aad(9, "analyst_notes", "2026-01-01T00:00:00Z", "AMBER", "high")
        with self.assertRaises(DecryptionError):
            decrypt_field(self.key, blob, other_aad)

    def test_changed_severity_is_rejected(self):
        blob = encrypt_field(self.key, PLAINTEXT, self.aad)
        other_aad = build_aad(5, "analyst_notes", "2026-01-01T00:00:00Z", "AMBER", "low")
        with self.assertRaises(DecryptionError):
            decrypt_field(self.key, blob, other_aad)

    def test_short_blob_is_format_error(self):
        blob = encrypt_field(self.key, PLAINTEXT, self.aad)
        with self.assertRaises(FormatError):
            decrypt_field(self.key, blob[:10], self.aad)

    def test_aad_boundaries_are_unambiguous(self):
        one = build_aad("a,b", "c", "d", "e", "f")
        two = build_aad("a", "b,c", "d", "e", "f")
        self.assertNotEqual(one, two)


class TestGcmAadCoverage(unittest.TestCase):
    """Changing ANY value that goes into the associated data must break decryption."""

    BASE = (5, "analyst_notes", "2026-01-01T00:00:00Z", "AMBER", "high")

    def test_every_aad_component_is_authenticated(self):
        key = secrets.token_bytes(32)
        blob = encrypt_field(key, PLAINTEXT, build_aad(*self.BASE))
        changed = {
            "record_id": (6,) + self.BASE[1:],
            "field_name": self.BASE[:1] + ("reporting_org",) + self.BASE[2:],
            "reported_at": self.BASE[:2] + ("2026-01-02T00:00:00Z",) + self.BASE[3:],
            "tlp_level": self.BASE[:3] + ("RED",) + self.BASE[4:],
            "severity": self.BASE[:4] + ("low",),
        }
        for name, values in changed.items():
            with self.subTest(changed=name):
                with self.assertRaises(DecryptionError):
                    decrypt_field(key, blob, build_aad(*values))

    def test_format_version_byte_is_authenticated(self):
        key = secrets.token_bytes(32)
        aad = build_aad(*self.BASE)
        blob = encrypt_field(key, PLAINTEXT, aad)
        wrong_version_aad = bytes([aad[0] ^ 1]) + aad[1:]
        with self.assertRaises(DecryptionError):
            decrypt_field(key, blob, wrong_version_aad)


if __name__ == "__main__":
    unittest.main()