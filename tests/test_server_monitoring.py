import importlib.util
import json
import os
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
HAS_RUNTIME = all(importlib.util.find_spec(name) for name in ('flask', 'psycopg', 'prometheus_client'))
if HAS_RUNTIME:
    sys.path.insert(0, str(ROOT / 'app'))
    import main
    import agent_protocol


def load_agent():
    spec = importlib.util.spec_from_file_location('cybergov_agent_test', ROOT / 'portal' / 'agent' / 'cybergov_agent.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Cursor:
    def __init__(self, results): self.results = iter(results)
    def __enter__(self): return self
    def __exit__(self, *unused): return False
    def execute(self, *unused): return None
    def fetchone(self): return next(self.results)
    def fetchall(self): return next(self.results)


class Connection:
    def __init__(self, results): self.cursor_value = Cursor(results)
    def __enter__(self): return self
    def __exit__(self, *unused): return False
    def cursor(self): return self.cursor_value
    def commit(self): return None


@unittest.skipUnless(HAS_RUNTIME, 'Dependências da API não instaladas')
class ServerMonitoringTests(unittest.TestCase):
    def test_http_and_tcp_checks_are_strict(self):
        self.assertEqual(main.validate_service_check({
            'name': 'HTTPS', 'check_type': 'http', 'target': 'https://server.test/health'
        })[1], 'http')
        self.assertEqual(main.validate_service_check({
            'name': 'SSH', 'check_type': 'tcp', 'target': 'server.test:22'
        })[1], 'tcp')
        with self.assertRaises(ValueError):
            main.validate_service_check({'name': 'Bad', 'check_type': 'http', 'target': 'https://u:p@server.test'})

    def test_agent_policy_rejects_commands(self):
        with self.assertRaisesRegex(ValueError, 'sem comandos'):
            main.validate_agent_policy({'services': ['nginx; reboot'], 'processes': []})

    def test_agent_policy_endpoint_returns_json_after_saving(self):
        asset_id = uuid.uuid4()
        client = main.app.test_client()
        with patch.dict(os.environ, {'CYBERGOV_ADMIN_TOKEN': 'test-admin-token'}), \
             patch.object(main, 'admin_authorized', return_value=True), \
             patch.object(main, 'ensure_assets'), \
             patch.object(main, 'database_connection', return_value=Connection([(1,)])):
            response = client.put(f'/assets/{asset_id}/agent-policy',
                headers={'X-Admin-Token': 'test-admin-token'}, json={
                    'collect_network': True, 'collect_partitions': True,
                    'services': ['ssh'], 'processes': ['sshd'],
                })
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['services'], ['ssh'])
        self.assertIn('próximo heartbeat', response.json['message'])

    def test_service_checks_are_published_to_blackbox(self):
        asset_id, check_id = uuid.uuid4(), uuid.uuid4()
        assets = [(asset_id, 'Server', 'server', '192.0.2.10', 'agent', 'high', False, 'if_mib', 'public_v2')]
        checks = [(check_id, asset_id, 'SSH', 'tcp', '192.0.2.10:22', 'Server', 'server', 'high')]
        with tempfile.TemporaryDirectory() as directory, \
             patch.dict(os.environ, {'TARGETS_DIRECTORY': directory}), \
             patch.object(main, 'database_connection', return_value=Connection([assets, checks])):
            main.sync_asset_targets()
            payload = json.loads(Path(directory, 'blackbox.json').read_text(encoding='utf-8'))
        self.assertEqual(len(payload), 1)
        self.assertEqual(payload[0]['labels']['check_id'], str(check_id))
        self.assertEqual(payload[0]['labels']['module'], 'tcp_connect')

    def test_extended_snapshot_is_validated(self):
        snapshot = agent_protocol.validate_snapshot({
            'metrics': {'cpu_percent': 1, 'memory_percent': 2, 'disk_percent': 3,
                        'uptime_seconds': 100, 'load_1m': .1, 'load_5m': .2,
                        'load_15m': .3, 'network_rx_bytes': 10, 'network_tx_bytes': 20},
            'partitions': [{'mount': '/', 'filesystem': '/dev/sda1', 'percent': 3}],
            'services': [{'name': 'nginx', 'state': 'active'}],
            'processes': [{'name': 'nginx', 'state': 'running'}],
        })
        self.assertEqual(snapshot['services'][0]['state'], 'active')
        self.assertEqual(snapshot['partitions'][0]['mount'], '/')

    def test_agent_service_collection_never_uses_shell(self):
        agent = load_agent()
        completed = type('Completed', (), {'stdout': 'active\n'})()
        with patch.object(agent.subprocess, 'run', return_value=completed) as run:
            result = agent.collect_service_states(['nginx', 'bad;command'])
        self.assertEqual(result, [{'name': 'nginx', 'state': 'active'}])
        run.assert_called_once()
        self.assertEqual(run.call_args.args[0], ['systemctl', 'is-active', 'nginx'])
        self.assertNotIn('shell', run.call_args.kwargs)


if __name__ == '__main__':
    unittest.main()
