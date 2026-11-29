import csv
import glob
import os
import statistics
import sys

PREFIX = sys.argv[1] if len(sys.argv) > 1 else "results_run"
OUT = os.path.join("benchmarks", sys.argv[2] if len(sys.argv) > 2 else "combined_results.md")
MIB = 1024 * 1024


# Combines several benchmark runs into one table. For each case it takes the median of the run
# medians, shows the lowest and highest run, and computes throughput. The folder prefix and the
# output file name can be given on the command line.
def main():
    folders = sorted(glob.glob(os.path.join("benchmarks", PREFIX + "*")))
    if not folders:
        raise SystemExit("no %s* folders found" % PREFIX)
    cases = {}
    for folder in folders:
        with open(os.path.join(folder, "summary.csv"), newline="") as f:
            for row in csv.DictReader(f):
                key = (row["mode"], row["operation"], int(row["size_bytes"]))
                cases.setdefault(key, []).append(float(row["median_ms"]))

    lines = ["Runs combined: %d" % len(folders), "",
             "| mode | operation | size_bytes | median of run medians (ms) | "
             "lowest run (ms) | highest run (ms) | throughput (MiB/s) |",
             "|---|---|---|---|---|---|---|"]
    for (mode, op, size), medians in cases.items():
        mid = statistics.median(medians)
        lines.append("| %s | %s | %d | %.6f | %.6f | %.6f | %.2f |" % (
            mode, op, size, mid, min(medians), max(medians), size / MIB / (mid / 1000)))
    with open(OUT, "w") as f:
        f.write("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()