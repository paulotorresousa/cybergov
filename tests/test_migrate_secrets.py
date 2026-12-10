import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('migrate_secrets', ROOT / 'security' / 'migrate_secrets.py')
migration = importlib.util.module_from_spec(spec)
spec.loader.exec_module(migration)


class SecretMigrationTests(unittest.TestCase):
    def test_migration_removes_values_from_env_and_preserves_exact_secret(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory) / 'project'
            secret_directory = Path(directory) / 'protected'
            project.mkdir()
            env = project / '.env'
            env.write_text(
                "POSTGRES_DB=cybergov\nPOSTGRES_PASSWORD='db$value'\n"
                "GRAFANA_ADMIN_USER=admin\n"
                "CYBERGOV_CONNECTOR_KEY=connector-value\n"
                "WAZUH_INDEXER_PASSWORD=indexer-value\nWAZUH_API_PASSWORD=api-value\n"
                "CYBERGOV_IDENTITY_BOOTSTRAP_PASSWORD=bootstrap-value\nUNCHANGED=yes\n",
                encoding='utf-8',
            )
            with patch.object(migration.os, 'geteuid', return_value=0, create=True):
                migrated = migration.migrate(project, secret_directory)
            content = env.read_text(encoding='utf-8')
            self.assertNotIn('POSTGRES_PASSWORD=', content)
            self.assertNotIn('WAZUH_API_PASSWORD=', content)
            self.assertNotIn('GRAFANA_ADMIN_USER=', content)
            self.assertIn('UNCHANGED=yes', content)
            stored_directory = next(
                line.split('=', 1)[1] for line in content.splitlines()
                if line.startswith('CYBERGOV_SECRETS_DIR=')
            )
            self.assertEqual(Path(stored_directory).resolve(), secret_directory.resolve())
            self.assertEqual((secret_directory / 'postgres_password').read_text(encoding='utf-8'), 'db$value')
            self.assertIn('connector_key', migrated)

    def test_existing_different_secret_fails_before_env_is_sanitized(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory) / 'project'
            secret_directory = Path(directory) / 'protected'
            project.mkdir()
            secret_directory.mkdir()
            (secret_directory / 'postgres_password').write_text('old-value', encoding='utf-8')
            env = project / '.env'
            env.write_text('POSTGRES_PASSWORD=new-value\n', encoding='utf-8')
            with patch.object(migration.os, 'geteuid', return_value=0, create=True), \
                 self.assertRaisesRegex(RuntimeError, 'já existe com outro valor'):
                migration.migrate(project, secret_directory)
            self.assertIn('POSTGRES_PASSWORD=new-value', env.read_text(encoding='utf-8'))

    def test_secret_directory_inside_project_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory) / 'project'
            project.mkdir()
            (project / '.env').write_text('POSTGRES_PASSWORD=value\n', encoding='utf-8')
            with patch.object(migration.os, 'geteuid', return_value=0, create=True), \
                 self.assertRaisesRegex(RuntimeError, 'fora do projeto'):
                migration.migrate(project, project / 'secrets')


if __name__ == '__main__':
    unittest.main()
