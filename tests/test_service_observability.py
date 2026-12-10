import importlib.util
import os
import sys
import time
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
HAS_RUNTIME = all(importlib.util.find_spec(name) for name in ('flask', 'psycopg', 'prometheus_client'))
if HAS_RUNTIME:
    sys.path.insert(0, str(ROOT / 'app'))
    import main


class Cursor:
    def __init__(self, row): self.row = row
    def __enter__(self): return self
    def __exit__(self, *unused): return False
    def execute(self, query, parameters=None): self.query, self.parameters = query, parameters
    def fetchone(self): return self.row


class Connection:
    def __init__(self, row): self.cursor_value = Cursor(row)
    def __enter__(self): return self
    def __exit__(self, *unused): return False
    def cursor(self): return self.cursor_value


def instant(value, timestamp=1_700_000_000, labels=None):
    return [{'metric': labels or {}, 'value': [timestamp, str(value)]}]


def history(values):
    return [{'values': [[1_700_000_000 + index * 60, str(value)]
                        for index, value in enumerate(values)]}]


@unittest.skipUnless(HAS_RUNTIME, 'Dependências da API não instaladas')
class ServiceObservabilityTests(unittest.TestCase):
    def setUp(self):
        self.asset_id = uuid.uuid4()
        self.client = main.app.test_client()
        self.headers = {'X-Admin-Token': 'observability-test-token'}
        self.environment = patch.dict(os.environ, {'CYBERGOV_ADMIN_TOKEN': 'observability-test-token'}, clear=False)
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.authorization = patch.object(main, 'admin_authorized', return_value=True)
        self.authorization.start()
        self.addCleanup(self.authorization.stop)

    def test_api_combines_external_and_internal_observability(self):
        asset = ('API acadêmica', 'api', 'http://api:8000/health', 'http')
        expiry = int(time.time()) + 45 * 86400
        instant_results = [
            instant(1), instant(0.025), instant(200), instant(expiry),
            instant(320, labels={'endpoint': '/academic/summary'}),
        ]
        range_results = [
            history([1, 0, 1]), history([0.010, 0.020, 0.030]),
            history([10, 12, 14]), history([0, 1, 0]), history([100, 120, 140]),
        ]
        with patch.object(main, 'ensure_assets'), \
             patch.object(main, 'database_connection', return_value=Connection(asset)), \
             patch.object(main, 'prometheus_query', side_effect=instant_results), \
             patch.object(main, 'prometheus_query_range', side_effect=range_results), \
             patch.object(main, 'scalar', side_effect=[12.5, 120, 4, 2, 1.5, 230, 1]):
            response = self.client.get(
                f'/assets/{self.asset_id}/service-observability?period=1h', headers=self.headers)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['external']['availability_percent'], 66.67)
        self.assertEqual(response.json['external']['average_latency_ms'], 20)
        self.assertEqual(response.json['external']['http_status_code'], 200)
        self.assertTrue(response.json['application']['applicable'])
        self.assertEqual(response.json['application']['requests_per_minute'], 12.5)
        self.assertEqual(response.json['application']['p95_latency_ms'], 230)
        self.assertTrue(response.json['application']['database_available'])
        self.assertEqual(response.json['application']['slow_endpoints'][0]['endpoint'],
                         '/academic/summary')

    def test_web_service_keeps_internal_metrics_explicitly_not_applicable(self):
        asset = ('Portal acadêmico', 'web', 'http://portal/', 'http')
        with patch.object(main, 'ensure_assets'), \
             patch.object(main, 'database_connection', return_value=Connection(asset)), \
             patch.object(main, 'prometheus_query', side_effect=[instant(1), instant(0.004), instant(200), []]), \
             patch.object(main, 'prometheus_query_range', side_effect=[history([1, 1]), history([0.004, 0.005])]):
            response = self.client.get(
                f'/assets/{self.asset_id}/service-observability?period=6h', headers=self.headers)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json['external']['available'])
        self.assertFalse(response.json['application']['applicable'])
        self.assertEqual(response.json['application']['status'], 'not_applicable')

    def test_unbounded_period_is_rejected(self):
        with patch.object(main, 'ensure_assets'):
            response = self.client.get(
                f'/assets/{self.asset_id}/service-observability?period=all', headers=self.headers)
        self.assertEqual(response.status_code, 400)


if __name__ == '__main__':
    unittest.main()
