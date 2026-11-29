import os
import sqlite3

from src import ctr_mode, gcm_mode
from src.errors import DecryptionError
from src.keys import generate_key_file, load_key
from src.synthetic import generate_records
from src.vault import Vault

KEY_DIR = "keys"
DATA_DIR = "data"
VICTIM = 2


# Loads the key for a mode from the keys folder, creating a new random key the first time.
def ensure_key(path):
    if not os.path.exists(path):
        generate_key_file(path)
    return load_key(path)


# Runs one SQL command directly on the database file, without the vault and without any key.
# This is what an attacker with a copy of the file could do. Returns the rows found.
def run_sql(db_path, sql, params=()):
    conn = sqlite3.connect(db_path)
    with conn:
        rows = conn.execute(sql, params).fetchall()
    conn.close()
    return rows


# Attack 1: changes one bit inside the encrypted notes of the victim record.
def attack_flip_bit(db_path, donor_id):
    blob = run_sql(db_path, "SELECT analyst_notes FROM incidents WHERE record_id = ?",
                   (VICTIM,))[0][0]
    bad = blob[:20] + bytes([blob[20] ^ 1]) + blob[21:]
    run_sql(db_path, "UPDATE incidents SET analyst_notes = ? WHERE record_id = ?",
            (bad, VICTIM))


# Attack 2: edits a readable (not encrypted) column. GCM authenticates it as associated data;
# CTR does not.
def attack_change_severity(db_path, donor_id):
    run_sql(db_path, "UPDATE incidents SET severity = 'low' WHERE record_id = ?",
            (VICTIM,))


# Attack 3: copies the encrypted notes of another record into the victim record.
def attack_swap_notes(db_path, donor_id):
    blob = run_sql(db_path, "SELECT analyst_notes FROM incidents WHERE record_id = ?",
                   (donor_id,))[0][0]
    run_sql(db_path, "UPDATE incidents SET analyst_notes = ? WHERE record_id = ?",
            (blob, VICTIM))


# Each attack is a (description, function) pair, run against a fresh database.
ATTACKS = [
    ("Flip one bit in the encrypted notes of record %d" % VICTIM, attack_flip_bit),
    ("Change the plaintext severity of record %d to 'low'" % VICTIM, attack_change_severity),
    ("Copy another record's encrypted notes into record %d" % VICTIM, attack_swap_notes),
]


# Runs the three attacks against one mode and prints whether each one was detected.
# For each attack the demo rebuilds the database from the same fictional records, applies the
# attack, then tries to read the victim record normally.
def run_mode(label, mode, key_name):
    key = ensure_key(os.path.join(KEY_DIR, key_name))
    print("=" * 70)
    print("MODE:", label)
    print("=" * 70)
    for title, attack in ATTACKS:
        db_path = os.path.join(DATA_DIR, "demo_%s.db" % label.lower().replace("-", "_"))
        if os.path.exists(db_path):
            os.remove(db_path)
        vault = Vault(db_path, mode, key)
        records = generate_records(5)
        for record in records:
            vault.add_record(record)
        original = records[VICTIM - 1]
        # donor = a record whose notes differ from the victim's, so a swap is visible
        donor = next(r for r in records
                     if r["analyst_notes"] != original["analyst_notes"])
        attack(db_path, donor["record_id"])
        print("\nAttack:", title)
        try:
            # GCM raises DecryptionError if anything was changed; CTR returns data
            # (possibly wrong) without any error.
            result = vault.get_record(VICTIM)
            print("  Result: NOT DETECTED - the program accepted the data.")
            print("  severity :", result["severity"], "(original: %s)" % original["severity"])
            print("  notes    :", repr(result["analyst_notes"]))
            print("  original :", repr(original["analyst_notes"]))
            if attack is attack_swap_notes:
                print("  donor    :", repr(donor["analyst_notes"]), "(record %d)" % donor["record_id"])
        except DecryptionError as error:
            print("  Result: DETECTED - %s. No data was returned." % error)
        vault.close()
    print()


# Creates the keys and data folders, then runs the demo for AES-GCM and for AES-CTR.
def main():
    os.makedirs(KEY_DIR, exist_ok=True)
    os.makedirs(DATA_DIR, exist_ok=True)
    run_mode("AES-GCM", gcm_mode, "gcm.key")
    run_mode("AES-CTR", ctr_mode, "ctr.key")


if __name__ == "__main__":
    main()