import struct
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from src.errors import FormatError, DecryptionError

MODE_NAME = "AES-GCM"
VERSION = 1
NONCE_SIZE = 12
TAG_SIZE = 16


# Builds the "associated data" (AAD): the readable details of a record that must not be changed.
# GCM does not encrypt the AAD, but it mixes it into the tag, so if any detail is changed later,
# decryption fails. Each value is stored with its 4-byte length in front, so different
# combinations such as ("ab", "c") and ("a", "bc") can never give the same bytes.
def build_aad(record_id, field_name, reported_at, tlp_level, severity):
    parts = [record_id, field_name, reported_at, tlp_level, severity]
    aad = bytes([VERSION])
    for part in parts:
        data = str(part).encode("utf-8")
        aad += struct.pack(">I", len(data)) + data
    return aad


# Encrypts one text value with AES-GCM and returns one block of bytes:
# version (1 byte) + nonce (12 bytes) + ciphertext + tag (16 bytes).
# A new random 96-bit nonce is made on every call, including updates.
# The aad is not stored; it is rebuilt from the record when decrypting.
def encrypt_field(key, plaintext, aad):
    nonce = secrets.token_bytes(NONCE_SIZE)
    ct_and_tag = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), aad)
    return bytes([VERSION]) + nonce + ct_and_tag


# Reverses encrypt_field. It checks the size and version first, then AES-GCM checks the tag.
# If the key, the ciphertext or the aad is wrong, it raises DecryptionError and returns no data.
def decrypt_field(key, blob, aad):
    if len(blob) < 1 + NONCE_SIZE + TAG_SIZE:
        raise FormatError("encrypted value is too short")
    if blob[0] != VERSION:
        raise FormatError("unknown format version")
    nonce = blob[1:1 + NONCE_SIZE]
    ct_and_tag = blob[1 + NONCE_SIZE:]
    # decrypt() verifies the tag first and only then returns plaintext. A wrong
    # key, changed ciphertext, or changed AAD all give the same InvalidTag error.
    try:
        plaintext = AESGCM(key).decrypt(nonce, ct_and_tag, aad)
    except InvalidTag:
        raise DecryptionError("authentication failed")
    return plaintext.decode("utf-8")