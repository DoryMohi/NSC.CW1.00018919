class FormatError(Exception):
    """The stored value is not in the expected layout."""


class DecryptionError(Exception):
    """Authentication failed: wrong key or the data was changed."""


class NonceReuseError(Exception):
    """A nonce was about to be used a second time."""


class MessageTooLongError(Exception):
    """The message is longer than AES-CTR can safely encrypt under one nonce."""


class DatabaseMismatchError(Exception):
    """The database was created with a different mode or key, or has no valid marker."""
