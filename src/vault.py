import sqlite3

from src.errors import (DatabaseMismatchError, DecryptionError, FormatError,
                        NonceReuseError)
from src.gcm_mode import build_aad

ENCRYPTED_FIELDS = ["reporting_org", "indicator_value", "analyst_notes"]
CHECK_TEXT = "vault key check"  # known text, encrypted once, used to recognise the key


# One encrypted database of incident reports, created with a mode (gcm_mode or ctr_mode) and a key.
# Three fields are encrypted; the others stay readable. A database made with another mode or key
# is refused when it is opened.
class Vault:
    # Opens (or creates) the database file and its three tables, then checks the mode and key
    # (see _bind_or_verify). If that check fails, the file is closed again before the error is raised.
    def __init__(self, db_path, mode, key):
        self.mode = mode  # the module gcm_mode or ctr_mode
        self.key = key
        self.conn = sqlite3.connect(db_path)
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS incidents ("
            "record_id INTEGER PRIMARY KEY, "
            "reported_at TEXT NOT NULL, "
            "tlp_level TEXT NOT NULL, "
            "severity TEXT NOT NULL, "
            "reporting_org BLOB NOT NULL, "
            "indicator_value BLOB NOT NULL, "
            "analyst_notes BLOB NOT NULL)"
        )
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS used_nonces (nonce BLOB PRIMARY KEY)"
        )
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS db_info (name TEXT PRIMARY KEY, value BLOB NOT NULL)"
        )
        self.conn.commit()
        try:
            self._bind_or_verify()
        except Exception:
            self.conn.close()  # do not leave the database file open if opening is refused
            raise

    # The associated data used only for the key-check text (record number 0 is never a real record).
    def _check_aad(self):
        return build_aad(0, "vault_check", "", "", "")  # record_id 0 is never a real record

    # Makes sure this database is only used with the mode and key it was created with.
    # First time: it saves the mode name and a known text encrypted with the key.
    # Later: it decrypts that text and compares it. This is what makes the nonce guard valid, because
    # all nonces in the database were made with the same key and mode. It is not a defence against
    # someone who can edit the file (they could replace the marker, which only stops the database opening).
    def _bind_or_verify(self):
        info = dict(self.conn.execute("SELECT name, value FROM db_info").fetchall())
        if not info:
            if self.conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] != 0:
                raise DatabaseMismatchError("database has records but no mode/key marker")
            with self.conn:
                blob = self.mode.encrypt_field(self.key, CHECK_TEXT, self._check_aad())
                self._register_nonce(blob)
                self.conn.execute("INSERT INTO db_info VALUES ('mode', ?)",
                                  (self.mode.MODE_NAME.encode(),))
                self.conn.execute("INSERT INTO db_info VALUES ('key_check', ?)", (blob,))
            return
        if info.get("mode") != self.mode.MODE_NAME.encode():
            raise DatabaseMismatchError("database was created with a different mode")
        if "key_check" not in info:
            raise DatabaseMismatchError("database has no key check value")
        try:
            text = self.mode.decrypt_field(self.key, info["key_check"], self._check_aad())
        except (DecryptionError, FormatError):
            raise DatabaseMismatchError("wrong key for this database")
        if text != CHECK_TEXT:  # AES-CTR cannot raise an error, so we compare the text
            raise DatabaseMismatchError("wrong key for this database")

    # Closes the database file.
    def close(self):
        self.conn.close()

    # Builds the GCM associated data for one field of one record from the record's readable details.
    def _aad(self, record_id, field, meta):
        return build_aad(record_id, field, meta["reported_at"],
                         meta["tlp_level"], meta["severity"])

    # Saves a nonce in the used_nonces table. If it is already there, raises NonceReuseError.
    # This is a safety net against programming mistakes (for example a broken random generator).
    # The table is in the same database file, so it does not protect against someone who can edit the file.
    # It covers this one database only, which is bound to one mode and one key.
    def _register_nonce(self, blob):
        nonce = blob[1:1 + self.mode.NONCE_SIZE]
        try:
            self.conn.execute("INSERT INTO used_nonces (nonce) VALUES (?)", (nonce,))
        except sqlite3.IntegrityError:
            raise NonceReuseError("nonce was already used")

    # Encrypts the three protected fields of a record, each with its own new nonce, and registers every
    # nonce. For GCM, the associated data ties each field to its record ID, field name and readable details.
    # Returns the encrypted fields.
    def _seal(self, record_id, meta, values):
        sealed = {}
        for field in ENCRYPTED_FIELDS:
            blob = self.mode.encrypt_field(
                self.key, values[field], self._aad(record_id, field, meta))
            self._register_nonce(blob)
            sealed[field] = blob
        return sealed

    # Adds a new record. Everything runs in one transaction ("with self.conn"), so if any step fails
    # (for example a repeated nonce) nothing is saved: no half-written record and no nonce rows.
    def add_record(self, record):
        with self.conn:
            sealed = self._seal(record["record_id"], record, record)
            self.conn.execute(
                "INSERT INTO incidents VALUES (?, ?, ?, ?, ?, ?, ?)",
                (record["record_id"], record["reported_at"], record["tlp_level"],
                 record["severity"], sealed["reporting_org"],
                 sealed["indicator_value"], sealed["analyst_notes"]))

    # Reads one record and decrypts its three protected fields. With GCM, any change to the stored data
    # raises DecryptionError. With CTR the change is not detected and wrong text may be returned.
    def get_record(self, record_id):
        row = self.conn.execute(
            "SELECT reported_at, tlp_level, severity, reporting_org, "
            "indicator_value, analyst_notes FROM incidents WHERE record_id = ?",
            (record_id,)).fetchone()
        if row is None:
            raise KeyError(record_id)
        record = {"record_id": record_id, "reported_at": row[0],
                  "tlp_level": row[1], "severity": row[2]}
        for field, blob in zip(ENCRYPTED_FIELDS, row[3:]):
            record[field] = self.mode.decrypt_field(
                self.key, blob, self._aad(record_id, field, record))
        return record

    # Changes the severity of a record. Severity is part of the GCM associated data, so all three
    # encrypted fields are decrypted, then re-encrypted with new nonces, in one transaction.
    def update_severity(self, record_id, new_severity):
        record = self.get_record(record_id)  # also verifies the old data (GCM)
        record["severity"] = new_severity
        with self.conn:
            sealed = self._seal(record_id, record, record)
            self.conn.execute(
                "UPDATE incidents SET severity = ?, reporting_org = ?, "
                "indicator_value = ?, analyst_notes = ? WHERE record_id = ?",
                (new_severity, sealed["reporting_org"], sealed["indicator_value"],
                 sealed["analyst_notes"], record_id))