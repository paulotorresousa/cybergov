import importlib.util
import os
import sys
import unittest
import uuid
from datetime import date, datetime, timezone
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
        self.authorization = patch.object(main, 'admin_authorized', return_value=True)
        self.authorization.start()
        self.addCleanup(self.authorization.stop)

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
        connection = FakeConnection([[(self.asset_id, 'Servidor', 'Infra', '007', 'server', '10.0.0.2', 'agent')]])
        agent = {'id':'007', 'name':'cybergov-host', 'status':'active',
                 'last_keepalive':'2026-10-06T22:00:00+00:00', 'version':'Wazuh v4.14.7', 'os':'Ubuntu'}
        findings = {'vulnerabilities_total':0, 'truncated':False, 'vulnerabilities':[], 'alerts':[]}
        with patch.dict(os.environ, self.environment, clear=False), patch.object(main, 'ensure_assets'), \
             patch.object(main, 'database_connection', return_value=connection), \
             patch.object(main, 'manager_agent_status', return_value=agent), \
             patch.object(main, 'asset_findings', return_value=findings), \
             patch.object(main, 'record_vulnerability_snapshot') as record:
            response = self.client.get(f'/security/assets?asset_id={self.asset_id}',
                headers={'X-Admin-Token':'admin-test-token'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['assets'][0]['security_agent']['status'], 'active')
        record.assert_not_called()

    def test_security_events_route_queries_agent_with_selected_period(self):
        connection = FakeConnection([('Servidor', 'Infra', '10.0.0.2', 'agent', '007')])
        events = {'events_total': 1, 'events_truncated': False,
                  'event_summary': {'categories': {'file_integrity': 1}},
                  'alerts': [{'category': 'file_integrity', 'file_path': '/etc/test'}]}
        with patch.dict(os.environ, self.environment, clear=False), patch.object(main, 'ensure_assets'), \
             patch.object(main, 'database_connection', return_value=connection), \
             patch.object(main, 'asset_alerts', return_value=events) as alerts:
            response = self.client.get(f'/security/assets/{self.asset_id}/events?period=30d',
                headers={'X-Admin-Token':'admin-test-token'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['alerts'][0]['file_path'], '/etc/test')
        alerts.assert_called_once_with('007', 'now-30d')

    def test_security_events_route_rejects_invalid_period(self):
        with patch.dict(os.environ, self.environment, clear=False), patch.object(main, 'ensure_assets'):
            response = self.client.get(f'/security/assets/{self.asset_id}/events?period=90d',
                headers={'X-Admin-Token':'admin-test-token'})
        self.assertEqual(response.status_code, 400)

    def test_vulnerability_page_returns_unique_cve_contract(self):
        connection = FakeConnection([('Servidor', 'Infra', '007')])
        page = {'vulnerabilities': [{'cve': 'CVE-2026-0001'}], 'total': 666,
                'has_more': True, 'next_after': 'CVE-2026-0001',
                'page_size': 25, 'counting_method': 'unique_cve'}
        with patch.object(main, 'ensure_assets'), \
             patch.object(main, 'database_connection', return_value=connection), \
             patch.object(main, 'asset_vulnerability_page', return_value=page) as query:
            response = self.client.get(
                f'/security/assets/{self.asset_id}/vulnerabilities?severity=High&size=25')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['total'], 666)
        self.assertEqual(response.json['counting_method'], 'unique_cve')
        query.assert_called_once_with('007', 'High', after=None, size=25)

    def test_vulnerability_page_rejects_invalid_severity_before_database(self):
        with patch.object(main, 'ensure_assets'), patch.object(main, 'database_connection') as database:
            response = self.client.get(
                f'/security/assets/{self.asset_id}/vulnerabilities?severity=Urgent')
        self.assertEqual(response.status_code, 400)
        database.assert_not_called()

    def test_explicit_vulnerability_query_records_snapshot(self):
        connection = FakeConnection([[(self.asset_id, 'Servidor', 'Infra', '007', 'server', '10.0.0.2', 'agent')]])
        findings = {'vulnerability_coverage':True, 'vulnerabilities_total':4,
                    'severity_counts':{'Critical':1,'High':2,'Medium':1,'Low':0,'Unknown':0},
                    'truncated':False, 'vulnerabilities':[], 'alerts':[]}
        with patch.dict(os.environ, self.environment, clear=False), patch.object(main, 'ensure_assets'), \
             patch.object(main, 'database_connection', return_value=connection), \
             patch.object(main, 'manager_agent_status', return_value={'id':'007','status':'active'}), \
             patch.object(main, 'asset_findings', return_value=findings), \
             patch.object(main, 'record_vulnerability_snapshot') as record:
            response = self.client.get(
                f'/security/assets?asset_id={self.asset_id}&record_snapshot=1',
                headers={'X-Admin-Token':'admin-test-token'})
        self.assertEqual(response.status_code, 200)
        record.assert_called_once()

    def test_vulnerability_history_returns_ordered_snapshots_and_trend(self):
        rows = [[
            (datetime(2026, 10, 27, 10, tzinfo=timezone.utc), 12, 2, 4, 3, 2, 1),
            (datetime(2026, 10, 28, 10, tzinfo=timezone.utc), 9, 1, 3, 3, 1, 1),
        ]]
        connection = FakeConnection(rows)
        with patch.dict(os.environ, self.environment, clear=False), patch.object(main, 'ensure_assets'), \
             patch.object(main, 'database_connection', return_value=connection):
            response = self.client.get(
                f'/security/assets/{self.asset_id}/vulnerability-history?period=30d',
                headers={'X-Admin-Token':'admin-test-token'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.json['points']), 2)
        self.assertEqual(response.json['trend'], {'delta': -3, 'direction': 'decreased'})
        self.assertIn("ORDER BY captured_at ASC", connection.cursor_value.executions[0][0])

    def test_incomplete_vulnerability_source_is_not_persisted(self):
        connection = FakeConnection([])
        with patch.object(main, 'database_connection', return_value=connection):
            main.record_vulnerability_snapshot(self.asset_id, {'vulnerability_coverage': False})
        self.assertEqual(connection.cursor_value.executions, [])

    def test_risk_center_ranks_assets_and_preserves_unassessed_state(self):
        assessed_id, unassessed_id, uncovered_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
        captured = datetime(2026, 10, 28, 12, tzinfo=timezone.utc)
        asset_rows = [
            (assessed_id, 'Servidor crítico', 'server', 'agent', 'critical', 'Infra', '10.0.0.2',
             captured, 12, 1, 3, 4, 3, 1, 15),
            (unassessed_id, 'Servidor novo', 'server', 'agent', 'high', 'Infra', '10.0.0.3',
             None, None, None, None, None, None, None, None),
            (uncovered_id, 'Firewall', 'network', 'syslog', 'high', 'Infra', '10.0.0.1',
             None, None, None, None, None, None, None, None),
        ]
        timeline_rows = [(date(2026, 10, 28), 12, 1, 3, 4, 3, 1, 1)]
        connection = FakeConnection([asset_rows, timeline_rows])
        with patch.dict(os.environ, self.environment, clear=False), patch.object(main, 'ensure_assets'), \
             patch.object(main, 'database_connection', return_value=connection):
            response = self.client.get('/security/risk-center',
                headers={'X-Admin-Token':'admin-test-token'})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['coverage'], {'eligible': 2, 'assessed': 1})
        self.assertEqual(response.json['assets'][0]['asset_id'], str(assessed_id))
        self.assertEqual(response.json['assets'][0]['trend'], 'decreased')
        self.assertEqual(response.json['assets'][1]['risk_level'], 'unassessed')
        self.assertEqual(response.json['assets'][2]['risk_level'], 'not_covered')


if __name__ == '__main__':
    unittest.main()
