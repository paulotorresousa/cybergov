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


class FakeCursor:
    def __init__(self, rows):
        self.rows = iter(rows)
        self.executions = []
    def __enter__(self): return self
    def __exit__(self, *unused): return False
    def execute(self, query, parameters=None): self.executions.append((query, parameters))
    def fetchone(self): return next(self.rows)
    def fetchall(self): return next(self.rows)


class FakeConnection:
    def __init__(self, rows): self.cursor_value = FakeCursor(rows)
    def __enter__(self): return self
    def __exit__(self, *unused): return False
    def cursor(self): return self.cursor_value


@unittest.skipUnless(HAS_RUNTIME, 'Dependências da API não instaladas')
class EnrollmentRouteTests(unittest.TestCase):
    def setUp(self):
        self.client = main.app.test_client()
        self.asset_id = uuid.uuid4()
        self.environment = {'CYBERGOV_ADMIN_TOKEN': 'admin-test-token'}

    def test_admin_issues_short_lived_one_use_enrollment(self):
        connection = FakeConnection([(self.asset_id,)])
        with patch.dict(os.environ, self.environment, clear=False), patch.object(main, 'ensure_assets'), \
             patch.object(main, 'database_connection', return_value=connection):
            response = self.client.post(f'/assets/{self.asset_id}/enrollment',
                headers={'X-Admin-Token':'admin-test-token'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['expires_in_seconds'], 900)
        self.assertGreaterEqual(len(response.json['token']), 40)
        query = connection.cursor_value.executions[0][0]
        self.assertIn("INTERVAL '15 minutes'", query)
        self.assertNotEqual(connection.cursor_value.executions[0][1][0], response.json['token'])

    def test_unified_enrollment_binds_both_credentials(self):
        connection = FakeConnection([('Servidor', None)])
        security = {'id':'007', 'key':'k' * 80, 'manager':'manager.local',
                    'name':f'cybergov-{str(self.asset_id)[:8]}-host-one'}
        with patch.object(main, 'ensure_assets'), patch.object(main, 'database_connection', return_value=connection), \
             patch.object(main, 'manager_create_agent', return_value=security), patch.object(main, 'clear_agent_metrics'):
            response = self.client.post('/agent/enroll', json={'asset_id':str(self.asset_id),'hostname':'host-one'},
                headers={'Authorization':'Bearer ' + 'x' * 43})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['security']['agent_id'], '007')
        self.assertGreaterEqual(len(response.json['telemetry_token']), 40)
        self.assertNotIn('x' * 43, response.get_data(as_text=True))
        update = connection.cursor_value.executions[1]
        self.assertIn('wazuh_agent_id=%s', update[0])
        self.assertEqual(update[1][1], '007')

    def test_invalid_or_expired_enrollment_is_rejected(self):
        connection = FakeConnection([None])
        with patch.object(main, 'ensure_assets'), patch.object(main, 'database_connection', return_value=connection), \
             patch.object(main, 'manager_create_agent') as create:
            response = self.client.post('/agent/enroll', json={'asset_id':str(self.asset_id),'hostname':'host-one'},
                headers={'Authorization':'Bearer ' + 'x' * 43})
            self.assertEqual(response.status_code, 401)

    def test_security_enrollment_reports_bounded_reason(self):
        with patch.object(main, 'ensure_assets'), \
             patch.object(main, '_bootstrap_authorization', return_value='digest'), \
             patch.object(main, 'database_connection', return_value=FakeConnection(
                 [('Server', None)]
             )), \
             patch.object(main, 'manager_create_agent', side_effect=main.WazuhError('authentication_failed')):
            response = self.client.post('/agent/enroll', json={
                'asset_id': str(self.asset_id), 'hostname': 'host-one'
            }, headers={'Authorization': 'Bearer ' + 'x' * 32})
            self.assertEqual(response.status_code, 503)
            self.assertEqual(response.get_json()['reason'], 'authentication_failed')
        create.assert_not_called()

    def test_security_readiness_reports_each_component_without_credentials(self):
        with patch.dict(os.environ, self.environment, clear=False), patch.object(main, 'manager_status',
                side_effect=main.WazuhError('manager_unavailable')), patch.object(main, 'indexer_status',
                return_value={'available': True, 'status': 'yellow'}):
            response = self.client.get('/security/readiness',
                headers={'X-Admin-Token':'admin-test-token'})
        self.assertEqual(response.status_code, 503)
        self.assertFalse(response.json['ready'])
        self.assertEqual(response.json['manager']['reason'], 'manager_unavailable')
        self.assertTrue(response.json['indexer']['available'])

    def test_security_query_includes_official_agent_status(self):
        connection = FakeConnection([[(self.asset_id, 'Servidor', 'Infra', '007')]])
        agent = {'id':'007', 'name':'cybergov-host', 'status':'active',
                 'last_keepalive':'2026-10-06T22:00:00+00:00', 'version':'Wazuh v4.14.7', 'os':'Ubuntu'}
        findings = {'vulnerabilities_total':0, 'truncated':False, 'vulnerabilities':[], 'alerts':[]}
        with patch.dict(os.environ, self.environment, clear=False), patch.object(main, 'ensure_assets'), \
             patch.object(main, 'database_connection', return_value=connection), \
             patch.object(main, 'manager_agent_status', return_value=agent), \
             patch.object(main, 'asset_findings', return_value=findings):
            response = self.client.get(f'/security/assets?asset_id={self.asset_id}',
                headers={'X-Admin-Token':'admin-test-token'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['assets'][0]['security_agent']['status'], 'active')


if __name__ == '__main__':
    unittest.main()
