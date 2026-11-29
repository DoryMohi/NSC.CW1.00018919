import secrets
import unittest
from unittest import mock

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from src import ctr_mode
from src.ctr_mode import NONCE_SIZE, decrypt_field, encrypt_field, _crypt
from src.errors import FormatError, MessageTooLongError
from src.gcm_mode import build_aad

PLAINTEXT = "Status: open - phishing domain reported (fictional)"


class TestCtr(unittest.TestCase):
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

    def test_no_length_expansion(self):
        blob = encrypt_field(self.key, PLAINTEXT, self.aad)
        self.assertEqual(len(blob), 1 + NONCE_SIZE + len(PLAINTEXT.encode("utf-8")))

    def test_wrong_key_gives_garbage_without_error(self):
        blob = encrypt_field(self.key, PLAINTEXT, self.aad)
        result = decrypt_field(secrets.token_bytes(32), blob, self.aad)
        self.assertNotEqual(result, PLAINTEXT)

    def test_changed_ciphertext_is_accepted_silently(self):
        blob = encrypt_field(self.key, PLAINTEXT, self.aad)
        tampered = blob[:20] + bytes([blob[20] ^ 1]) + blob[21:]
        result = decrypt_field(self.key, tampered, self.aad)
        self.assertNotEqual(result, PLAINTEXT)

    def test_targeted_edit_is_accepted(self):
        blob = encrypt_field(self.key, PLAINTEXT, self.aad)
        start = 1 + NONCE_SIZE + PLAINTEXT.index("open")
        difference = bytes(a ^ b for a, b in zip(b"open", b"shut"))
        tampered = bytearray(blob)
        for i, d in enumerate(difference):
            tampered[start + i] ^= d
        result = decrypt_field(self.key, bytes(tampered), self.aad)
        self.assertEqual(result, PLAINTEXT.replace("open", "shut"))

    def test_other_record_context_is_not_detected(self):
        blob = encrypt_field(self.key, PLAINTEXT, self.aad)
        other_aad = build_aad(9, "analyst_notes", "2026-01-01T00:00:00Z", "AMBER", "low")
        self.assertEqual(decrypt_field(self.key, blob, other_aad), PLAINTEXT)

    def test_short_blob_is_format_error(self):
        blob = encrypt_field(self.key, PLAINTEXT, self.aad)
        with self.assertRaises(FormatError):
            decrypt_field(self.key, blob[:5], self.aad)

    def test_nonce_reuse_leaks_xor_of_plaintexts(self):
        block = secrets.token_bytes(12) + bytes(4)
        p1, p2 = b"attack at dawn!!", b"retreat at noon!"
        c1 = _crypt(self.key, block, p1)
        c2 = _crypt(self.key, block, p2)
        xor_c = bytes(a ^ b for a, b in zip(c1, c2))
        xor_p = bytes(a ^ b for a, b in zip(p1, p2))
        self.assertEqual(xor_c, xor_p)


class TestCtrCounterLimit(unittest.TestCase):
    """The counter field is 4 bytes, so one message may use at most 2**32 blocks."""

    def setUp(self):
        self.key = secrets.token_bytes(32)

    def test_limit_is_2_to_the_32_blocks_of_16_bytes(self):
        self.assertEqual(ctr_mode.MAX_MESSAGE_BYTES, 2 ** 36)  # 64 GiB

    def test_message_exactly_at_the_limit_is_accepted(self):
        text = "a" * 32
        blob = encrypt_field(self.key, text, max_bytes=32)  # tiny test limit
        self.assertEqual(decrypt_field(self.key, blob), text)

    def test_message_one_byte_over_the_limit_is_refused(self):
        with self.assertRaises(MessageTooLongError):
            encrypt_field(self.key, "a" * 33, max_bytes=32)

    def test_limit_counts_utf8_bytes_not_characters(self):
        with self.assertRaises(MessageTooLongError):
            encrypt_field(self.key, "\u00e9" * 17, max_bytes=32)  # 17 chars = 34 bytes

    def test_check_happens_before_any_encryption(self):
        with mock.patch.object(ctr_mode, "_crypt") as crypt:
            with self.assertRaises(MessageTooLongError):
                encrypt_field(self.key, "a" * 33, max_bytes=32)
            crypt.assert_not_called()

    def test_why_the_limit_exists_library_carries_into_the_nonce(self):
        # Fixed values: this is a test of the library, not real key material.
        key = bytes(range(32))
        nonce = bytes(range(12))
        start = nonce + b"\xff\xff\xff\xff"  # last value of the 4-byte counter

        def aes_block(block):
            e = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
            return e.update(block) + e.finalize()

        stream = Cipher(algorithms.AES(key), modes.CTR(start)).encryptor().update(bytes(32))
        carried = (int.from_bytes(start, "big") + 1).to_bytes(16, "big")
        self.assertEqual(stream[16:], aes_block(carried))        # carries ...
        self.assertNotEqual(stream[16:], aes_block(nonce + bytes(4)))  # ... does not wrap
        self.assertNotEqual(carried[:12], nonce)  # the nonce itself changed


if __name__ == "__main__":
    unittest.main()