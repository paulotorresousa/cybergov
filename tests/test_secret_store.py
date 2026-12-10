import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
import secret_store


class SecretStoreTests(unittest.TestCase):
    def test_reads_only_named_bounded_secret_file(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(secret_store, 'SECRET_DIRECTORY', Path(directory)):
            (Path(directory) / 'postgres_password').write_text('safe-value\n', encoding='utf-8')
            self.assertEqual(secret_store.read_secret('postgres_password'), 'safe-value')
            with self.assertRaisesRegex(secret_store.SecretError, 'invalid_secret_name'):
                secret_store.read_secret('../outside')

    def test_missing_optional_secret_is_empty_but_required_secret_fails(self):
        with tempfile.TemporaryDirectory() as directory, \
             patch.object(secret_store, 'SECRET_DIRECTORY', Path(directory)):
            self.assertEqual(secret_store.read_secret('optional_secret', required=False), '')
            with self.assertRaisesRegex(secret_store.SecretError, 'required_secret_missing'):
                secret_store.read_secret('required_secret')


if __name__ == '__main__':
    unittest.main()
