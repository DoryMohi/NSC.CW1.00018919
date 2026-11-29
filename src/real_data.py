import csv
import os

REAL_CSV = os.path.join("data", "feodo_ipblocklist.csv")
SOURCE_NAME = "abuse.ch Feodo Tracker"


# Reads the saved Feodo Tracker CSV and returns its rows as dictionaries.
# In this file, lines that start with "#" are comments, so they are skipped.
def read_feodo_rows(path=REAL_CSV):
    with open(path, newline="", encoding="utf-8") as f:
        lines = [line for line in f if not line.startswith("#")]
    return list(csv.DictReader(lines))


# Turns one Feodo Tracker row into a record with the same fields the vault uses.
# TLP and severity are not in the source data, so I set them with my own rule:
# the list is public (TLP CLEAR), and a server that is still online is rated "high".
def row_to_record(record_id, row):
    return {
        "record_id": record_id,
        "reported_at": row["first_seen_utc"].replace(" ", "T") + "Z",
        "tlp_level": "CLEAR",
        "severity": "high" if row["c2_status"] == "online" else "medium",
        "reporting_org": SOURCE_NAME,
        "indicator_value": "ip:%s:%s" % (row["dst_ip"], row["dst_port"]),
        "analyst_notes": "Botnet C2 server for %s; status %s; last online %s." % (
            row["malware"], row["c2_status"], row["last_online"]),
    }


# Loads every real record from the saved CSV, numbered from 1.
def load_real_records(path=REAL_CSV):
    rows = read_feodo_rows(path)
    return [row_to_record(i, row) for i, row in enumerate(rows, start=1)]