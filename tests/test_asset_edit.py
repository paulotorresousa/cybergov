import importlib.util
import os
import sys
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch


HAS_RUNTIME = all(importlib.util.find_spec(name) for name in ('flask', 'psycopg', 'prometheus_client'))
if HAS_RUNTIME:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
    import main


class Cursor:
    def __init__(self, row):
        self.row = row
        self.executions = []
    def __enter__(self): return self
    def __exit__(self, *unused): return False
    def execute(self, query, parameters=None): self.executions.append((query, parameters))
    def fetchone(self): return self.row


class Connection:
    def __init__(self, row):
        self.cursor_value = Cursor(row)
        self.committed = False
    def __enter__(self): return self
    def __exit__(self, *unused): return False
    def cursor(self): return self.cursor_value
    def commit(self): self.committed = True


@unittest.skipUnless(HAS_RUNTIME, 'Dependências da API não instaladas')
class AssetEditTests(unittest.TestCase):
    def setUp(self):
        self.asset_id = uuid.uuid4()
        self.client = main.app.test_client()
        self.headers = {'X-Admin-Token': 'admin-test-token'}
        self.environment = {'CYBERGOV_ADMIN_TOKEN': 'admin-test-token'}
        self.authorization = patch.object(main, 'admin_authorized', return_value=True)
        self.authorization.start()
        self.addCleanup(self.authorization.stop)

    def test_admin_updates_only_display_name_and_owner(self):
        connection = Connection((self.asset_id, 'Firewall principal', 'Redes'))
        with patch.dict(os.environ, self.environment, clear=False), \
             patch.object(main, 'database_connection', return_value=connection), \
             patch.object(main, 'sync_asset_targets') as sync:
            response = self.client.patch(
                f'/assets/{self.asset_id}', headers=self.headers,
                json={'name': 'Firewall principal', 'owner': 'Redes'},
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['name'], 'Firewall principal')
        self.assertEqual(connection.cursor_value.executions[0][1],
                         ('Firewall principal', 'Redes', self.asset_id))
        self.assertTrue(connection.committed)
        sync.assert_called_once_with()

    def test_update_requires_admin_token(self):
        with patch.object(main, 'admin_authorized', return_value=False):
            response = self.client.patch(
                f'/assets/{self.asset_id}', json={'name': 'Servidor', 'owner': 'Infra'},
            )
        self.assertEqual(response.status_code, 401)

    def test_update_rejects_target_or_collection_changes(self):
        with patch.dict(os.environ, self.environment, clear=False):
            response = self.client.patch(
                f'/assets/{self.asset_id}', headers=self.headers,
                json={'name': 'Servidor', 'owner': 'Infra', 'target': '192.0.2.20'},
            )
        self.assertEqual(response.status_code, 400)
        self.assertIn('Somente', response.json['message'])

    def test_update_returns_not_found_without_syncing_targets(self):
        connection = Connection(None)
        with patch.dict(os.environ, self.environment, clear=False), \
             patch.object(main, 'database_connection', return_value=connection), \
             patch.object(main, 'sync_asset_targets') as sync:
            response = self.client.patch(
                f'/assets/{self.asset_id}', headers=self.headers,
                json={'name': 'Servidor', 'owner': 'Infra'},
            )
        self.assertEqual(response.status_code, 404)
        sync.assert_not_called()


if __name__ == '__main__':
    unittest.main()
