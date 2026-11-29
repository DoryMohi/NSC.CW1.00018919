import os
import secrets
import sqlite3
import tempfile
import unittest
from unittest import mock

from src import ctr_mode, gcm_mode
from src.errors import DatabaseMismatchError
from src.synthetic import generate_records
from src.vault import Vault


class BindingTests:
    mode = None
    other_mode = None

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "bound.db")
        self.key = secrets.token_bytes(32)
        vault = Vault(self.db_path, self.mode, self.key)
        self.records = generate_records(3)
        for record in self.records:
            vault.add_record(record)
        vault.close()

    def tearDown(self):
        self.tmp.cleanup()

    def test_reopening_with_same_mode_and_key_works(self):
        vault = Vault(self.db_path, self.mode, self.key)
        self.assertEqual(vault.get_record(2), self.records[1])
        vault.close()

    def test_different_key_is_refused(self):
        with self.assertRaises(DatabaseMismatchError):
            Vault(self.db_path, self.mode, secrets.token_bytes(32))

    def test_different_mode_with_the_same_key_bytes_is_refused(self):
        with self.assertRaises(DatabaseMismatchError):
            Vault(self.db_path, self.other_mode, self.key)

    def test_stored_mode_name_must_match_even_with_the_right_key(self):
        # Isolates the mode comparison: the key is correct, only the stored name differs.
        conn = sqlite3.connect(self.db_path)
        with conn:
            conn.execute("UPDATE db_info SET value = ? WHERE name = 'mode'", (b"AES-XYZ",))
        conn.close()
        with self.assertRaises(DatabaseMismatchError):
            Vault(self.db_path, self.mode, self.key)

    def test_refused_open_closes_the_database_connection(self):
        # a refused open must not leave the database file open
        real_connect = sqlite3.connect
        opened = []

        def spy(*args, **kwargs):
            conn = real_connect(*args, **kwargs)
            opened.append(conn)
            return conn

        with mock.patch("src.vault.sqlite3.connect", side_effect=spy):
            with self.assertRaises(DatabaseMismatchError):
                Vault(self.db_path, self.mode, secrets.token_bytes(32))
        with self.assertRaises(sqlite3.ProgrammingError):  # a closed connection
            opened[0].execute("SELECT 1")

    def test_marker_nonce_is_recorded(self):
        conn = sqlite3.connect(self.db_path)
        count = conn.execute("SELECT COUNT(*) FROM used_nonces").fetchone()[0]
        conn.close()
        self.assertEqual(count, 1 + 3 * 3)  # marker + 3 records x 3 fields

    def test_records_without_marker_are_refused(self):
        conn = sqlite3.connect(self.db_path)
        with conn:
            conn.execute("DELETE FROM db_info")
        conn.close()
        with self.assertRaises(DatabaseMismatchError):
            Vault(self.db_path, self.mode, self.key)

    def test_missing_key_check_is_refused(self):
        conn = sqlite3.connect(self.db_path)
        with conn:
            conn.execute("DELETE FROM db_info WHERE name = 'key_check'")
        conn.close()
        with self.assertRaises(DatabaseMismatchError):
            Vault(self.db_path, self.mode, self.key)


class TestGcmBinding(BindingTests, unittest.TestCase):
    mode = gcm_mode
    other_mode = ctr_mode


class TestCtrBinding(BindingTests, unittest.TestCase):
    mode = ctr_mode
    other_mode = gcm_mode


if __name__ == "__main__":
    unittest.main()
