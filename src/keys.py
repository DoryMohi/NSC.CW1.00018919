import os
import secrets

KEY_SIZE = 32  

# Creates a new random AES-256 key (32 bytes) and saves it to a file.
# - secrets.token_bytes uses the operating system's secure random generator.
# - O_EXCL means "fail if the file already exists", so a key is never overwritten by accident.
# - 0o600 means only the owner of the file can read and write it.
def generate_key_file(path):
    key = secrets.token_bytes(KEY_SIZE)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key)

# Reads a saved key from a file and checks that it is exactly 32 bytes (AES-256).
# A different length means the file is damaged or is not a key, so we stop with an error.
def load_key(path):
    with open(path, "rb") as f:
        key = f.read()
    if len(key) != KEY_SIZE:
        raise ValueError("key file has wrong length")
    return key