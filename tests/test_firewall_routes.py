import importlib.util
import os
import sys
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

HAS_RUNTIME = all(importlib.util.find_spec(name) for name in ('flask','psycopg','prometheus_client'))
if HAS_RUNTIME:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
    import main


@unittest.skipUnless(HAS_RUNTIME, 'Dependências da API não instaladas')
class FirewallRouteTests(unittest.TestCase):
    def setUp(self):
        self.client = main.app.test_client()
        self.connector_id = uuid.uuid4()
        self.authorization = patch.object(main, 'admin_authorized', return_value=True)
        self.authorization.start()
        self.addCleanup(self.authorization.stop)

    def test_routes_require_authenticated_session(self):
        with patch.object(main, 'admin_authorized', return_value=False):
            response = self.client.get('/firewall/connectors')
        self.assertEqual(response.status_code, 401)

    def test_real_action_requires_https_or_explicit_lab_override(self):
        with patch.dict(os.environ, {'CYBERGOV_ALLOW_INSECURE_FIREWALL_OPERATIONS':'false'}, clear=False):
            response = self.client.post(f'/firewall/connectors/{self.connector_id}/actions', json={})
        self.assertEqual(response.status_code, 426)
        self.assertEqual(response.json['error'], 'https_required')

    def test_api_image_includes_firewall_connector(self):
        dockerfile = (Path(__file__).resolve().parents[1] / 'app' / 'Dockerfile').read_text()
        self.assertIn('firewall_connector.py', dockerfile)


if __name__ == '__main__':
    unittest.main()
