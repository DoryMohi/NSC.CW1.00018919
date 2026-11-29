import secrets

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from src.errors import FormatError, MessageTooLongError

MODE_NAME = "AES-CTR"
VERSION = 1
NONCE_SIZE = 12

# The 4-byte counter allows 2**32 blocks of 16 bytes per message.
# Longer messages could make the counter run into the nonce portion.
BLOCK_SIZE = 16
MAX_MESSAGE_BYTES = (2**32) * BLOCK_SIZE


# Apply AES-CTR to bytes. CTR uses the same operation for encryption and decryption.
def _crypt(key, counter_block, data):
    cipher = Cipher(algorithms.AES(key), modes.CTR(counter_block))
    ctx = cipher.encryptor()
    return ctx.update(data) + ctx.finalize()


# Enforce the real maximum; a smaller limit can be supplied for tests.
def _check_message_length(size, test_limit=MAX_MESSAGE_BYTES):
    limit = min(test_limit, MAX_MESSAGE_BYTES)
    if size > limit:
        raise MessageTooLongError("message is longer than the CTR counter allows")


# Encrypt text and store its version, nonce and ciphertext. CTR does not authenticate data.
def encrypt_field(key, plaintext, aad=None, max_bytes=MAX_MESSAGE_BYTES):
    data = plaintext.encode("utf-8")
    _check_message_length(len(data), max_bytes)

    nonce = secrets.token_bytes(NONCE_SIZE)
    counter_block = nonce + bytes(4)
    ciphertext = _crypt(key, counter_block, data)
    return bytes([VERSION]) + nonce + ciphertext


# Decrypt a stored value. CTR cannot detect if the key or ciphertext is wrong.
def decrypt_field(key, blob, aad=None, max_bytes=MAX_MESSAGE_BYTES):
    if len(blob) < 1 + NONCE_SIZE:
        raise FormatError("encrypted value is too short")
    if blob[0] != VERSION:
        raise FormatError("unknown format version")

    nonce = blob[1:1 + NONCE_SIZE]
    ciphertext = blob[1 + NONCE_SIZE:]
    _check_message_length(len(ciphertext), max_bytes)

    plaintext = _crypt(key, nonce + bytes(4), ciphertext)
    return plaintext.decode("utf-8", errors="replace")