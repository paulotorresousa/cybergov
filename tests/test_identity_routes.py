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


@unittest.skipUnless(HAS_RUNTIME, 'Dependências da API não instaladas')
class IdentityRouteTests(unittest.TestCase):
    def setUp(self):
        self.client = main.app.test_client()
        self.connector_id = uuid.uuid4()
        self.environment = {
            'CYBERGOV_ALLOW_INSECURE_IDENTITY_OPERATIONS': 'false',
        }
        self.authorization = patch.object(main, 'admin_authorized', return_value=True)
        self.authorization.start()
        self.addCleanup(self.authorization.stop)

    def test_identity_routes_require_authenticated_session(self):
        with patch.object(main, 'admin_authorized', return_value=False):
            response = self.client.get('/identity/connectors')
        self.assertEqual(response.status_code, 401)

    def test_account_action_requires_https(self):
        with patch.dict(os.environ, self.environment, clear=False):
            response = self.client.post(
                f'/identity/connectors/{self.connector_id}/users/action',
                json={},
            )
        self.assertEqual(response.status_code, 426)
        self.assertEqual(response.json['error'], 'https_required')

    def test_automatic_mode_requires_trusted_wazuh_agent(self):
        connector = {'verification_status': 'ready'}
        payload = {
            'mode': 'automatic', 'failure_threshold': 8, 'window_minutes': 10,
            'minimum_rule_level': 8, 'cooldown_minutes': 60,
            'max_actions_per_hour': 3, 'dry_run': True,
            'protected_accounts': ['administrator'], 'trusted_agent_names': [],
        }
        with patch.dict(os.environ, self.environment, clear=False), \
             patch.object(main, 'ensure_assets'), \
             patch.object(main, '_load_identity_connector', return_value=connector):
            response = self.client.put(
                f'/identity/connectors/{self.connector_id}/policy',
                json=payload,
            )
        self.assertEqual(response.status_code, 409)
        self.assertIn('agente Wazuh confiável', response.json['message'])


if __name__ == '__main__':
    unittest.main()
