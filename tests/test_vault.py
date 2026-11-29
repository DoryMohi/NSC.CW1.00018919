import os
import secrets
import sqlite3
import tempfile
import unittest
from unittest import mock

from src import ctr_mode, gcm_mode
from src.errors import DatabaseMismatchError, DecryptionError, NonceReuseError
from src.synthetic import generate_records
from src.vault import Vault


class VaultTestBase(unittest.TestCase):
    mode = None

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "test.db")
        self.key = secrets.token_bytes(32)
        self.vault = Vault(self.db_path, self.mode, self.key)
        self.records = generate_records(5)
        for record in self.records:
            self.vault.add_record(record)

    def tearDown(self):
        self.vault.close()
        self.tmp.cleanup()

    def raw(self, sql, params=()):
        conn = sqlite3.connect(self.db_path)
        with conn:
            result = conn.execute(sql, params).fetchall()
        conn.close()
        return result


class CommonTests:
    def test_records_round_trip(self):
        for record in self.records:
            self.assertEqual(self.vault.get_record(record["record_id"]), record)

    def test_file_does_not_contain_sensitive_text(self):
        with open(self.db_path, "rb") as f:
            content = f.read()
        for record in self.records:
            self.assertNotIn(record["reporting_org"].encode(), content)
            self.assertNotIn(record["indicator_value"].encode(), content)
            self.assertNotIn(record["analyst_notes"].encode(), content)

    def test_all_nonces_are_unique_and_recorded(self):
        count = self.raw("SELECT COUNT(*) FROM used_nonces")[0][0]
        self.assertEqual(count, 1 + 5 * 3)  # 1 key-check marker + 5 records x 3 fields

    def test_registering_a_used_nonce_is_refused(self):
        blob = self.raw("SELECT analyst_notes FROM incidents WHERE record_id = 1")[0][0]
        with self.assertRaises(NonceReuseError):
            self.vault._register_nonce(blob)

    def test_update_uses_new_nonces(self):
        self.vault.update_severity(1, "critical")
        count = self.raw("SELECT COUNT(*) FROM used_nonces")[0][0]
        self.assertEqual(count, 1 + 5 * 3 + 3)
        self.assertEqual(self.vault.get_record(1)["severity"], "critical")


    # --- nonce guard tested through the public API (add_record / update_severity) ---
    # We temporarily replace the random-nonce function with one that returns a
    # chosen value. This FORCES a repeat, which random nonces would almost never do.

    def _nonce_of(self, record_id, column="analyst_notes"):
        blob = self.raw("SELECT %s FROM incidents WHERE record_id = ?" % column,
                        (record_id,))[0][0]
        return blob[1:1 + self.mode.NONCE_SIZE]

    def _new_record(self, record_id=100):
        record = dict(self.records[0])
        record["record_id"] = record_id
        return record

    def test_add_record_rejects_nonce_already_in_database(self):
        used = self._nonce_of(1)
        before = self.raw("SELECT COUNT(*) FROM used_nonces")[0][0]
        with mock.patch.object(self.mode.secrets, "token_bytes", return_value=used):
            with self.assertRaises(NonceReuseError):
                self.vault.add_record(self._new_record())
        # the failed insert is rolled back: no half-written record, no extra nonces
        with self.assertRaises(KeyError):
            self.vault.get_record(100)
        self.assertEqual(self.raw("SELECT COUNT(*) FROM used_nonces")[0][0], before)

    def test_add_record_rejects_nonce_repeated_within_one_record(self):
        fixed = bytes(range(self.mode.NONCE_SIZE))
        with mock.patch.object(self.mode.secrets, "token_bytes", return_value=fixed):
            with self.assertRaises(NonceReuseError):
                self.vault.add_record(self._new_record())

    def test_update_rejects_reused_nonce_and_keeps_old_record(self):
        used = self._nonce_of(2)
        original = self.vault.get_record(1)
        with mock.patch.object(self.mode.secrets, "token_bytes", return_value=used):
            with self.assertRaises(NonceReuseError):
                self.vault.update_severity(1, "critical")
        self.assertEqual(self.vault.get_record(1), original)

    def test_update_gives_every_field_a_fresh_nonce(self):
        columns = ["reporting_org", "indicator_value", "analyst_notes"]
        old = {self._nonce_of(1, c) for c in columns}
        self.vault.update_severity(1, "critical")
        new = {self._nonce_of(1, c) for c in columns}
        self.assertEqual(len(old), 3)
        self.assertEqual(len(new), 3)
        self.assertTrue(old.isdisjoint(new))


    # --- limits of the design: rollback and deletion are NOT protected ---

    def _row(self, record_id):
        return self.raw("SELECT * FROM incidents WHERE record_id = ?", (record_id,))[0]

    def _restore(self, row):
        self.raw("UPDATE incidents SET reported_at=?, tlp_level=?, severity=?, "
                 "reporting_org=?, indicator_value=?, analyst_notes=? "
                 "WHERE record_id=?", row[1:] + (row[0],))

    def test_rollback_to_older_valid_copy_is_not_detected(self):
        # An attacker who saved the old row can put it back. Every part of the old
        # row was valid when written, so neither mode can tell it is out of date.
        old_row = self._row(1)
        old_record = self.vault.get_record(1)
        self.vault.update_severity(1, "critical" if old_record["severity"] != "critical" else "low")
        self.assertNotEqual(self.vault.get_record(1)["severity"], old_record["severity"])
        self._restore(old_row)
        self.assertEqual(self.vault.get_record(1), old_record)  # accepted, no error

    def test_deleted_record_is_not_detected(self):
        self.raw("DELETE FROM incidents WHERE record_id = 3")
        with self.assertRaises(KeyError):  # looks like "no such record", not an alarm
            self.vault.get_record(3)
        self.assertEqual(self.raw("SELECT COUNT(*) FROM incidents")[0][0], 4)


class TestVaultGcm(CommonTests, VaultTestBase):
    mode = gcm_mode

    def test_changed_ciphertext_is_detected(self):
        blob = self.raw("SELECT analyst_notes FROM incidents WHERE record_id = 2")[0][0]
        bad = blob[:20] + bytes([blob[20] ^ 1]) + blob[21:]
        self.raw("UPDATE incidents SET analyst_notes = ? WHERE record_id = 2", (bad,))
        with self.assertRaises(DecryptionError):
            self.vault.get_record(2)

    def test_changed_severity_is_detected(self):
        current = self.vault.get_record(2)["severity"]
        other = "low" if current != "low" else "high"
        self.raw("UPDATE incidents SET severity = ? WHERE record_id = 2", (other,))
        with self.assertRaises(DecryptionError):
            self.vault.get_record(2)

    def test_swapped_notes_are_detected(self):
        n1 = self.raw("SELECT analyst_notes FROM incidents WHERE record_id = 1")[0][0]
        self.raw("UPDATE incidents SET analyst_notes = ? WHERE record_id = 2", (n1,))
        with self.assertRaises(DecryptionError):
            self.vault.get_record(2)

    def test_wrong_key_is_refused_when_opening(self):
        # the key check (see tests/test_binding.py) refuses the database before any read
        with self.assertRaises(DatabaseMismatchError):
            Vault(self.db_path, self.mode, secrets.token_bytes(32))


    def test_changed_reported_at_is_detected(self):
        self.raw("UPDATE incidents SET reported_at = '2030-01-01T00:00:00Z' "
                 "WHERE record_id = 2")
        with self.assertRaises(DecryptionError):
            self.vault.get_record(2)

    def test_changed_tlp_level_is_detected(self):
        current = self.vault.get_record(2)["tlp_level"]
        other = "RED" if current != "RED" else "GREEN"
        self.raw("UPDATE incidents SET tlp_level = ? WHERE record_id = 2", (other,))
        with self.assertRaises(DecryptionError):
            self.vault.get_record(2)

    def _two_records_with_same_metadata(self):
        # Only record_id differs, so a detected swap can ONLY be due to record_id.
        for record_id, notes in ((101, "First fictional note."), (102, "Second fictional note.")):
            record = dict(self.records[0])
            record.update(record_id=record_id, analyst_notes=notes)
            self.vault.add_record(record)

    def test_same_field_moved_to_other_record_is_detected_by_record_id_alone(self):
        self._two_records_with_same_metadata()
        notes_101 = self.raw("SELECT analyst_notes FROM incidents WHERE record_id = 101")[0][0]
        self.raw("UPDATE incidents SET analyst_notes = ? WHERE record_id = 102", (notes_101,))
        with self.assertRaises(DecryptionError):
            self.vault.get_record(102)

    def test_ciphertext_moved_to_a_different_field_is_detected_by_field_name_alone(self):
        # Same record, so record_id and all metadata match; only the field name differs.
        org_blob = self.raw("SELECT reporting_org FROM incidents WHERE record_id = 2")[0][0]
        self.raw("UPDATE incidents SET analyst_notes = ? WHERE record_id = 2", (org_blob,))
        with self.assertRaises(DecryptionError):
            self.vault.get_record(2)


class TestVaultCtr(CommonTests, VaultTestBase):
    mode = ctr_mode

    def test_changed_ciphertext_is_not_detected(self):
        blob = self.raw("SELECT analyst_notes FROM incidents WHERE record_id = 2")[0][0]
        bad = blob[:20] + bytes([blob[20] ^ 1]) + blob[21:]
        self.raw("UPDATE incidents SET analyst_notes = ? WHERE record_id = 2", (bad,))
        result = self.vault.get_record(2)
        self.assertNotEqual(result["analyst_notes"], self.records[1]["analyst_notes"])

    def test_changed_severity_is_not_detected(self):
        current = self.vault.get_record(2)["severity"]
        other = "low" if current != "low" else "high"
        self.raw("UPDATE incidents SET severity = ? WHERE record_id = 2", (other,))
        self.assertEqual(self.vault.get_record(2)["severity"], other)

    def test_swapped_notes_are_not_detected(self):
        n1 = self.raw("SELECT analyst_notes FROM incidents WHERE record_id = 1")[0][0]
        self.raw("UPDATE incidents SET analyst_notes = ? WHERE record_id = 2", (n1,))
        self.assertEqual(self.vault.get_record(2)["analyst_notes"],
                         self.records[0]["analyst_notes"])


    # In CTR tests, "not detected" means decryption finished without any error.
    # It does NOT mean the returned plaintext is correct or valid.

    def test_changed_reported_at_is_not_detected(self):
        self.raw("UPDATE incidents SET reported_at = '2030-01-01T00:00:00Z' "
                 "WHERE record_id = 2")
        self.assertEqual(self.vault.get_record(2)["reported_at"], "2030-01-01T00:00:00Z")

    def test_changed_tlp_level_is_not_detected(self):
        current = self.vault.get_record(2)["tlp_level"]
        other = "RED" if current != "RED" else "GREEN"
        self.raw("UPDATE incidents SET tlp_level = ? WHERE record_id = 2", (other,))
        self.assertEqual(self.vault.get_record(2)["tlp_level"], other)

    def test_ciphertext_moved_to_a_different_field_is_not_detected(self):
        org_blob = self.raw("SELECT reporting_org FROM incidents WHERE record_id = 2")[0][0]
        self.raw("UPDATE incidents SET analyst_notes = ? WHERE record_id = 2", (org_blob,))
        # no error: the organisation name now appears where the notes should be
        self.assertEqual(self.vault.get_record(2)["analyst_notes"],
                         self.records[1]["reporting_org"])


if __name__ == "__main__":
    unittest.main()