import csv
import gc
import os
import platform
import random
import secrets
import statistics
import sys
import time
from importlib.metadata import version

from src import ctr_mode, gcm_mode
from src.gcm_mode import build_aad

SIZES = [64, 1024, 64 * 1024, 1024 * 1024, 10 * 1024 * 1024]  # bytes
TRIALS = 30
WARMUP = 3
MODES = {"AES-GCM": gcm_mode, "AES-CTR": ctr_mode}
OUT_DIR = os.path.join("benchmarks", "results")
MIB = 1024 * 1024


# Makes a fixed text of "size" ASCII characters (1 character = 1 byte) from a seeded generator,
# so every run times exactly the same input.
def make_text(size):
    rng = random.Random(2026)
    letters = "abcdefghijklmnopqrstuvwxyz0123456789 "
    return "".join(rng.choices(letters, k=size))  # ASCII: 1 char = 1 byte


# Times one function: a few warm-up calls first (caches and lazy setup), then TRIALS timed calls with
# perf_counter_ns, a high-resolution clock meant for measuring durations. Returns the times in seconds.
# Timings of tiny inputs mostly measure call overhead, not AES itself.
def time_calls(func):
    for _ in range(WARMUP):
        func()
    gc.collect()
    timings = []
    for _ in range(TRIALS):
        start = time.perf_counter_ns()
        func()
        end = time.perf_counter_ns()
        timings.append((end - start) / 1e9)
    return timings


# Runs the first benchmark (the vault functions as the program uses them). For each size and mode it
# checks that decryption works, times encrypt and decrypt, and writes raw_timings.csv, summary.csv,
# results_table.md and run_info.txt to benchmarks/results/.
def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    aad = build_aad(1, "analyst_notes", "2026-01-01T00:00:00Z", "AMBER", "high")
    raw_rows = []
    summary_rows = []

    for size in SIZES:
        text = make_text(size)
        for name, mode in MODES.items():
            key = secrets.token_bytes(32)
            blob = mode.encrypt_field(key, text, aad)
            assert mode.decrypt_field(key, blob, aad) == text  # correctness check

            operations = {
                "encrypt": lambda: mode.encrypt_field(key, text, aad),
                "decrypt": lambda: mode.decrypt_field(key, blob, aad),
            }
            for op, func in operations.items():
                timings = time_calls(func)
                for trial, seconds in enumerate(timings, start=1):
                    raw_rows.append([name, op, size, trial, "%.9f" % seconds])
                median = statistics.median(timings)
                summary_rows.append([
                    name, op, size,
                    "%.6f" % (median * 1000),
                    "%.6f" % (statistics.mean(timings) * 1000),
                    "%.6f" % (statistics.stdev(timings) * 1000),
                    "%.2f" % (size / MIB / median),
                ])
            print("done:", name, size, "bytes")

    with open(os.path.join(OUT_DIR, "raw_timings.csv"), "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["mode", "operation", "size_bytes", "trial", "seconds"])
        writer.writerows(raw_rows)

    header = ["mode", "operation", "size_bytes", "median_ms", "mean_ms",
              "stdev_ms", "throughput_MiB_per_s_median"]
    with open(os.path.join(OUT_DIR, "summary.csv"), "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(header)
        writer.writerows(summary_rows)

    with open(os.path.join(OUT_DIR, "results_table.md"), "w") as f:
        f.write("| " + " | ".join(header) + " |\n")
        f.write("|" + "---|" * len(header) + "\n")
        for row in summary_rows:
            f.write("| " + " | ".join(str(x) for x in row) + " |\n")

    with open(os.path.join(OUT_DIR, "run_info.txt"), "w") as f:
        f.write("python: %s\n" % sys.version.split()[0])
        f.write("cryptography: %s\n" % version("cryptography"))
        f.write("platform: %s\n" % platform.platform())
        f.write("machine: %s\n" % platform.machine())
        f.write("sizes_bytes: %s\n" % SIZES)
        f.write("trials_per_case: %d (after %d warm-up runs)\n" % (TRIALS, WARMUP))
        f.write("timer: time.perf_counter_ns\n")


if __name__ == "__main__":
    main()