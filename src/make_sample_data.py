import csv
import os

from src.synthetic import generate_records

OUT_PATH = os.path.join("data", "sample_records.csv")


# Writes 20 fictional records to data/sample_records.csv so a reader can see what the data looks like.
def main():
    os.makedirs("data", exist_ok=True)
    records = generate_records(20)
    with open(OUT_PATH, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(records[0].keys()))
        writer.writeheader()
        writer.writerows(records)
    print("wrote", len(records), "fictional records to", OUT_PATH)


if __name__ == "__main__":
    main()