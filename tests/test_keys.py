import os
import tempfile
import unittest

from src.keys import generate_key_file, load_key, KEY_SIZE


class TestKeys(unittest.TestCase):
    def test_key_file_has_correct_length(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "test.key")
            generate_key_file(path)
            self.assertEqual(len(load_key(path)), KEY_SIZE)

    def test_two_keys_are_different(self):
        with tempfile.TemporaryDirectory() as d:
            path1 = os.path.join(d, "one.key")
            path2 = os.path.join(d, "two.key")
            generate_key_file(path1)
            generate_key_file(path2)
            self.assertNotEqual(load_key(path1), load_key(path2))

    def test_existing_key_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "test.key")
            generate_key_file(path)
            with self.assertRaises(FileExistsError):
                generate_key_file(path)

    def test_wrong_length_key_is_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "short.key")
            with open(path, "wb") as f:
                f.write(b"short key!")
            with self.assertRaises(ValueError):
                load_key(path)
if __name__ == "__main__":
    unittest.main()