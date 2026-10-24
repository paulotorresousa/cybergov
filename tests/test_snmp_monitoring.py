import importlib.util
import json
import os
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

HAS_RUNTIME = all(importlib.util.find_spec(name) for name in ('flask', 'psycopg', 'prometheus_client'))
if HAS_RUNTIME:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
    import main


class Cursor:
    def __init__(self, rows): self.rows = rows
    def __enter__(self): return self
    def __exit__(self, *unused): return False
    def execute(self, query, parameters=None): self.query, self.parameters = query, parameters
    def fetchone(self): return self.rows[0] if self.rows else None
    def fetchall(self): return self.rows


class Connection:
    def __init__(self, rows): self.value = Cursor(rows)
    def __enter__(self): return self
    def __exit__(self, *unused): return False
    def cursor(self): return self.value
    def commit(self): pass


@unittest.skipUnless(HAS_RUNTIME, 'Dependências da API não instaladas')
class SnmpMonitoringTests(unittest.TestCase):
    def setUp(self):
        self.asset_id = uuid.uuid4()
        self.client = main.app.test_client()

    def test_network_asset_accepts_snmp_as_complementary_collection(self):
        values = main.validate_asset({
            'name': 'Firewall', 'asset_type': 'network', 'target': '192.0.2.1',
            'monitor_profile': 'syslog', 'protection_profile': 'network',
            'criticality': 'high', 'owner': 'Infra', 'snmp_enabled': 'true',
        })
        self.assertTrue(values[-1])

    def test_target_sync_writes_separate_snmp_discovery(self):
        rows = [(self.asset_id, 'Firewall', 'network', '192.0.2.1', 'syslog',
                 'high', True, 'if_mib', 'public_v2')]
        with tempfile.TemporaryDirectory() as directory, \
             patch.dict(os.environ, {'TARGETS_DIRECTORY': directory}), \
             patch.object(main, 'database_connection', return_value=Connection(rows)):
            main.sync_asset_targets()
            snmp = json.loads(Path(directory, 'snmp.json').read_text(encoding='utf-8'))
            blackbox = json.loads(Path(directory, 'blackbox.json').read_text(encoding='utf-8'))
        self.assertEqual(snmp[0]['targets'], ['192.0.2.1'])
        self.assertEqual(snmp[0]['labels']['asset_id'], str(self.asset_id))
        self.assertEqual(blackbox, [])

    def test_native_chart_endpoint_returns_bounded_series(self):
        history = [{'values': [[1000, '10.5'], [1060, '20']]}]
        with patch.object(main, 'ensure_assets'), \
             patch.object(main, 'database_connection', return_value=Connection([('Firewall', '192.0.2.1', True)])), \
             patch.object(main, 'prometheus_query_range', return_value=history), \
             patch.object(main, 'scalar', side_effect=[1, 3600, 3, 1]):
            response = self.client.get(f'/assets/{self.asset_id}/snmp?period=1h')
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json['available'])
        self.assertEqual(response.json['interfaces_up'], 3)
        self.assertEqual(len(response.json['series']['in_bps']), 2)

    def test_native_chart_endpoint_rejects_unbounded_period(self):
        with patch.object(main, 'ensure_assets'):
            response = self.client.get(f'/assets/{self.asset_id}/snmp?period=all')
        self.assertEqual(response.status_code, 400)


if __name__ == '__main__':
    unittest.main()
