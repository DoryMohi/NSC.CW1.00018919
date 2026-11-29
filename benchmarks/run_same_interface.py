import csv
import gc
import os
import platform
import secrets
import statistics
import sys
import time
from importlib.metadata import version

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SIZES = [64, 1024, 64 * 1024, 1024 * 1024, 10 * 1024 * 1024]  # bytes
TRIALS = 30
WARMUP = 3
MIB = 1024 * 1024
AAD = b"fixed associated data for timing only"


# AES-GCM through the Cipher interface (the same interface as CTR below).
# Returns nonce + ciphertext + 16-byte tag. The fixed AAD is only there for timing.
def gcm_encrypt(key, data):
    nonce = secrets.token_bytes(12)
    enc = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    enc.authenticate_additional_data(AAD)
    ct = enc.update(data) + enc.finalize()
    return nonce + ct + enc.tag          # layout: nonce | ciphertext | 16-byte tag


# Reverses gcm_encrypt. finalize() checks the tag and raises an error if it does not match.
def gcm_decrypt(key, blob):
    nonce, ct, tag = blob[:12], blob[12:-16], blob[-16:]
    dec = Cipher(algorithms.AES(key), modes.GCM(nonce, tag)).decryptor()
    dec.authenticate_additional_data(AAD)
    return dec.update(ct) + dec.finalize()   # finalize() checks the tag


# AES-CTR through the Cipher interface. Returns nonce + ciphertext (no tag).
def ctr_encrypt(key, data):
    nonce = secrets.token_bytes(12)
    enc = Cipher(algorithms.AES(key), modes.CTR(nonce + bytes(4))).encryptor()
    return nonce + enc.update(data) + enc.finalize()


# Reverses ctr_encrypt.
def ctr_decrypt(key, blob):
    dec = Cipher(algorithms.AES(key), modes.CTR(blob[:12] + bytes(4))).decryptor()
    return dec.update(blob[12:]) + dec.finalize()


# Before timing, checks that each mode decrypts its own output, and that this GCM output also opens
# with the AESGCM interface, which shows it is standard GCM.
def check_correctness(key, data):
    blob = gcm_encrypt(key, data)
    assert gcm_decrypt(key, blob) == data
    # the same bytes must also be readable through the other GCM interface (AESGCM)
    assert AESGCM(key).decrypt(blob[:12], blob[12:], AAD) == data
    assert ctr_decrypt(key, ctr_encrypt(key, data)) == data


def time_pair(funcs, order_flip):
    """Time each function once; the order alternates between trials."""
    names = list(funcs)
    if order_flip:
        names.reverse()
    result = {}
    for name in names:
        start = time.perf_counter_ns()
        funcs[name]()
        result[name] = (time.perf_counter_ns() - start) / 1e9
    return result


# For each size, times encrypt and decrypt for GCM and CTR (30 trials, order alternating), then writes
# raw_timings.csv, summary.csv and run_info.txt to benchmarks/results_same_interface_run<N>/.
# The run number N is the first command-line argument.
def main():
    run = sys.argv[1] if len(sys.argv) > 1 else "1"
    out_dir = os.path.join("benchmarks", "results_same_interface_run" + run)
    os.makedirs(out_dir, exist_ok=True)
    raw_rows, summary_rows = [], []

    for size in SIZES:
        data = secrets.token_bytes(size)
        key = secrets.token_bytes(32)
        check_correctness(key, data)
        gcm_blob = gcm_encrypt(key, data)
        ctr_blob = ctr_encrypt(key, data)
        ops = {
            "encrypt": {"AES-GCM": lambda: gcm_encrypt(key, data),
                        "AES-CTR": lambda: ctr_encrypt(key, data)},
            "decrypt": {"AES-GCM": lambda: gcm_decrypt(key, gcm_blob),
                        "AES-CTR": lambda: ctr_decrypt(key, ctr_blob)},
        }
        for op, funcs in ops.items():
            for _ in range(WARMUP):
                for f in funcs.values():
                    f()
            gc.collect()
            timings = {name: [] for name in funcs}
            for trial in range(TRIALS):
                one = time_pair(funcs, order_flip=(trial % 2 == 1))
                for name, seconds in one.items():
                    timings[name].append(seconds)
            for name, values in timings.items():
                for trial, seconds in enumerate(values, start=1):
                    raw_rows.append([name, op, size, trial, "%.9f" % seconds])
                median = statistics.median(values)
                summary_rows.append([
                    name, op, size, "%.6f" % (median * 1000),
                    "%.6f" % (statistics.mean(values) * 1000),
                    "%.6f" % (statistics.stdev(values) * 1000),
                    "%.2f" % (size / MIB / median)])
        print("done:", size, "bytes")

    header = ["mode", "operation", "size_bytes", "median_ms", "mean_ms",
              "stdev_ms", "throughput_MiB_per_s_median"]
    with open(os.path.join(out_dir, "raw_timings.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["mode", "operation", "size_bytes", "trial", "seconds"])
        w.writerows(raw_rows)
    with open(os.path.join(out_dir, "summary.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(summary_rows)
    with open(os.path.join(out_dir, "run_info.txt"), "w") as f:
        f.write("python: %s\n" % sys.version.split()[0])
        f.write("cryptography: %s\n" % version("cryptography"))
        f.write("platform: %s\n" % platform.platform())
        f.write("machine: %s\n" % platform.machine())
        f.write("variant: same interface (Cipher + mode for both), bytes input, alternating order\n")
        f.write("sizes_bytes: %s\n" % SIZES)
        f.write("trials_per_case: %d (after %d warm-up runs)\n" % (TRIALS, WARMUP))
        f.write("timer: time.perf_counter_ns\n")


if __name__ == "__main__":
    main()