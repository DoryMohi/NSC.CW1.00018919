import os
import secrets
import tempfile
import unittest

from src import ctr_mode, gcm_mode
from src.synthetic import generate_records
from src.vault import Vault

N = 100_000  # number of encryptions per mode in the direct test


class NonceScaleTests:
    mode = None

    def test_100000_encryptions_give_100000_different_nonces(self):
        key = secrets.token_bytes(32)
        aad = gcm_mode.build_aad(1, "analyst_notes", "2026-01-01T00:00:00Z", "AMBER", "high")
        size = self.mode.NONCE_SIZE
        nonces = [self.mode.encrypt_field(key, "x", aad)[1:1 + size] for _ in range(N)]
        self.assertTrue(all(len(n) == size for n in nonces))
        self.assertEqual(len(set(nonces)), N)

    def test_vault_stores_only_distinct_nonces_after_adds_and_updates(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = Vault(os.path.join(tmp, "scale.db"), self.mode, secrets.token_bytes(32))
            for record in generate_records(1000):
                vault.add_record(record)
            for record_id in range(1, 101):
                vault.update_severity(record_id, "critical")
            size = self.mode.NONCE_SIZE
            # every nonce ever used is recorded: 1 marker + 1000*3 at creation + 100*3 for updates
            registered = vault.conn.execute("SELECT COUNT(*) FROM used_nonces").fetchone()[0]
            self.assertEqual(registered, 3301)  # 1 key-check marker + 3000 + 300
            # the nonces actually present in the stored rows are all different
            rows = vault.conn.execute(
                "SELECT reporting_org, indicator_value, analyst_notes FROM incidents").fetchall()
            stored = [blob[1:1 + size] for row in rows for blob in row]
            self.assertEqual(len(stored), 3000)
            self.assertEqual(len(set(stored)), 3000)
            vault.close()


class TestGcmNonceScale(NonceScaleTests, unittest.TestCase):
    mode = gcm_mode


class TestCtrNonceScale(NonceScaleTests, unittest.TestCase):
    mode = ctr_mode


if __name__ == "__main__":
    unittest.main()