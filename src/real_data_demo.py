import os

from src import ctr_mode, gcm_mode
from src.demo import ATTACKS, DATA_DIR, KEY_DIR, VICTIM, ensure_key
from src.errors import DecryptionError
from src.real_data import REAL_CSV, load_real_records
from src.vault import Vault


# Creates a new, empty database for one mode and stores every real record in it.
def build_vault(db_path, mode, key, records):
    if os.path.exists(db_path):
        os.remove(db_path)
    vault = Vault(db_path, mode, key)
    for record in records:
        vault.add_record(record)
    return vault


# Runs three checks on the real records for one mode:
# 1) every record decrypts back to exactly the original,
# 2) no real IP address can be found as readable text in the database file,
# 3) the three attacks from demo.py, each on a freshly built database.
def run_mode(label, mode, key_name, records):
    key = ensure_key(os.path.join(KEY_DIR, key_name))
    db_path = os.path.join(DATA_DIR, "real_%s.db" % label.lower().replace("-", "_"))
    print("=" * 70)
    print("MODE:", label, "-", len(records), "real records from", REAL_CSV)
    print("=" * 70)

    # Check 1: store all records, then read them back and compare.
    vault = build_vault(db_path, mode, key, records)
    same = all(vault.get_record(r["record_id"]) == r for r in records)
    vault.close()
    print("Round trip (all records decrypt to the original):", "PASS" if same else "FAIL")

    # Check 2: search the raw database file for each real IP address.
    with open(db_path, "rb") as f:
        raw = f.read()
    found = [r for r in records if r["indicator_value"].split(":")[1].encode() in raw]
    print("Real IP addresses readable in the database file: %d of %d"
          % (len(found), len(records)))

    # Check 3: the same three attacks as demo.py, on real record number VICTIM.
    original = records[VICTIM - 1]
    donor = next(r for r in records if r["analyst_notes"] != original["analyst_notes"])
    for title, attack in ATTACKS:
        vault = build_vault(db_path, mode, key, records)
        attack(db_path, donor["record_id"])
        print("\nAttack:", title)
        try:
            result = vault.get_record(VICTIM)
            print("  Result: NOT DETECTED - the program accepted the data.")
            print("  severity :", result["severity"], "(original: %s)" % original["severity"])
            print("  notes    :", repr(result["analyst_notes"]))
            print("  original :", repr(original["analyst_notes"]))
        except DecryptionError as error:
            print("  Result: DETECTED - %s. No data was returned." % error)
        vault.close()
    print()


# Loads the saved real data, then runs the checks for AES-GCM and for AES-CTR.
def main():
    os.makedirs(KEY_DIR, exist_ok=True)
    os.makedirs(DATA_DIR, exist_ok=True)
    records = load_real_records()
    run_mode("AES-GCM", gcm_mode, "gcm.key", records)
    run_mode("AES-CTR", ctr_mode, "ctr.key", records)


if __name__ == "__main__":
    main()