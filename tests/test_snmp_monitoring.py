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
        self.headers = {'X-Admin-Token': 'snmp-test-token'}
        self.environment = patch.dict(os.environ, {'CYBERGOV_ADMIN_TOKEN': 'snmp-test-token'}, clear=False)
        self.environment.start()
        self.addCleanup(self.environment.stop)
        self.authorization = patch.object(main, 'admin_authorized', return_value=True)
        self.authorization.start()
        self.addCleanup(self.authorization.stop)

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
        history = [{'values': [[1000, '10.5'], [1020, '-Inf'], [1030, '+Inf'], [1040, 'NaN'], [1060, '20']]}]
        admin = [
            {'metric': {'ifIndex': '1', 'ifName': 'vtnet0', 'ifDescr': 'vtnet0'}, 'value': [1060, '1']},
            {'metric': {'ifIndex': '2', 'ifName': 'vtnet1', 'ifDescr': 'vtnet1'}, 'value': [1060, '2']},
            {'metric': {'ifIndex': '3', 'ifName': 'vtnet2', 'ifDescr': 'vtnet2'}, 'value': [1060, '1']},
        ]
        oper = [
            {'metric': {'ifIndex': '1', 'ifName': 'vtnet0', 'ifDescr': 'vtnet0'}, 'value': [1060, '1']},
            {'metric': {'ifIndex': '2', 'ifName': 'vtnet1', 'ifDescr': 'vtnet1'}, 'value': [1060, '2']},
            {'metric': {'ifIndex': '3', 'ifName': 'vtnet2', 'ifDescr': 'vtnet2'}, 'value': [1060, '2']},
        ]
        with patch.object(main, 'ensure_assets'), \
             patch.object(main, 'database_connection', return_value=Connection([('Firewall', '192.0.2.1', True)])), \
             patch.object(main, 'prometheus_query_range', return_value=history), \
             patch.object(main, 'prometheus_query', side_effect=[admin, oper]), \
             patch.object(main, 'scalar', side_effect=[1, 3600, 20, 1000, 600, 45]):
            response = self.client.get(f'/assets/{self.asset_id}/snmp?period=1h', headers=self.headers)
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json['available'])
        self.assertEqual(response.json['interfaces_up'], 1)
        self.assertEqual(response.json['interfaces'][0]['state'], 'up')
        self.assertEqual(response.json['interfaces'][1]['state'], 'admin_down')
        self.assertEqual(response.json['interfaces'][2]['state'], 'link_down')
        self.assertEqual(response.json['cpu_percent'], 20)
        self.assertEqual(response.json['memory_percent'], 40)
        self.assertEqual(response.json['storage_percent'], 45)
        self.assertEqual(len(response.json['series']['in_bps']), 2)
        self.assertNotIn('Infinity', response.get_data(as_text=True))
        self.assertNotIn('NaN', response.get_data(as_text=True))
        parsed = json.loads(
            response.get_data(as_text=True),
            parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)),
        )
        self.assertEqual(len(parsed['series']['in_bps']), 2)

    def test_scalar_replaces_non_finite_prometheus_values(self):
        for raw_value in ('+Inf', '-Inf', 'NaN'):
            with self.subTest(raw_value=raw_value), \
                 patch.object(main, 'prometheus_query', return_value=[{'value': [1000, raw_value]}]):
                self.assertEqual(main.scalar('test_metric', default=-1), -1)

    def test_endpoint_maps_non_finite_instant_metrics_to_null(self):
        history = [{'values': [[1000, '1'], [1060, '2']]}]
        instant_results = [
            [{'value': [1060, '1']}],
            [{'value': [1060, '+Inf']}],
            [{'value': [1060, '-Inf']}],
            [{'value': [1060, 'NaN']}],
            [{'value': [1060, '+Inf']}],
            [{'value': [1060, 'NaN']}],
            [{'value': [1060, '-Inf']}],
            [],
            [],
        ]
        with patch.object(main, 'ensure_assets'), \
             patch.object(main, 'database_connection', return_value=Connection([('Firewall', '192.0.2.1', True)])), \
             patch.object(main, 'prometheus_query_range', return_value=history), \
             patch.object(main, 'prometheus_query', side_effect=instant_results):
            response = self.client.get(f'/assets/{self.asset_id}/snmp?period=1h', headers=self.headers)
        self.assertEqual(response.status_code, 200)
        for field in ('uptime_seconds', 'cpu_percent', 'memory_percent', 'memory_total_bytes',
                      'memory_used_bytes', 'storage_percent'):
            self.assertIsNone(response.json[field])
        json.loads(
            response.get_data(as_text=True),
            parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)),
        )

    def test_pfsense_module_collects_interfaces_and_host_resources(self):
        for module in ('if_mib', 'hrSystem', 'hrStorage', 'ucd_memory', 'ucd_system_stats'):
            self.assertIn(module, main.PFSENSE_SNMP_MODULES)

    def test_native_chart_endpoint_rejects_unbounded_period(self):
        with patch.object(main, 'ensure_assets'):
            response = self.client.get(f'/assets/{self.asset_id}/snmp?period=all', headers=self.headers)
        self.assertEqual(response.status_code, 400)


if __name__ == '__main__':
    unittest.main()
