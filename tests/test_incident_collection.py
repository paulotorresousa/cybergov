import importlib.util
import sys
import unittest
from pathlib import Path
from unittest.mock import patch


HAS_RUNTIME = all(importlib.util.find_spec(name) for name in ('flask', 'psycopg', 'prometheus_client'))
if HAS_RUNTIME:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
    import main


@unittest.skipUnless(HAS_RUNTIME, 'Dependências da API não instaladas')
class IncidentSignalCollectionTests(unittest.TestCase):
    asset = {'id': '00000000-0000-4000-8000-000000000001', 'monitor_profile': 'http'}

    def test_authentication_counter_does_not_collide_with_prometheus_counter(self):
        alerts = [
            {'category': 'authentication_failure', 'source_ip': '203.0.113.10',
             'level': 5, 'timestamp': '2026-10-29T12:00:00Z'}
            for _ in range(5)
        ]
        asset = {'monitor_profile': 'agent', 'wazuh_agent_id': '007', 'target': '192.0.2.10'}
        diagnostics = []
        with patch.object(main, 'asset_alerts', return_value={'alerts': alerts, 'events_total': 5}):
            signals = main._collect_wazuh_signals(asset, diagnostics)
        self.assertEqual(len(signals), 1)
        self.assertEqual(signals[0]['kind'], 'mass_auth_failure')
        self.assertEqual(signals[0]['value'], 5)
        self.assertEqual(diagnostics[0]['state'], 'queried')

    def test_sustained_http_outage_opens_incident_without_a_firing_alert(self):
        diagnostics = []
        with patch.object(main, 'scalar', side_effect=[0, 0, 5]) as query:
            signals = main._collect_prometheus_signals(self.asset, diagnostics)
        self.assertEqual([item['kind'] for item in signals], ['service_down_sustained'])
        self.assertEqual(diagnostics[-1]['failed_samples'], 5)
        history_query = query.call_args.args[0]
        self.assertIn('count_over_time(', history_query)
        self.assertIn('max_over_time(', history_query)
        self.assertIn('timestamp(', history_query)
        self.assertIn('== 0', history_query)
        incident, = main.correlate_signals(self.asset, signals)
        self.assertEqual(incident['title'], 'Indisponibilidade confirmada do serviço')
        self.assertEqual(incident['severity'], 'high')

    def test_failure_with_insufficient_history_stays_a_signal(self):
        with patch.object(main, 'scalar', side_effect=[0, 0, 4]):
            signals = main._collect_prometheus_signals(self.asset, [])
        self.assertEqual([item['kind'] for item in signals], ['service_down'])
        self.assertEqual(main.correlate_signals(self.asset, signals), [])

    def test_missing_probe_data_does_not_create_an_outage(self):
        diagnostics = []
        with patch.object(main, 'scalar', side_effect=[0, -1]) as query:
            self.assertEqual(main._collect_prometheus_signals(self.asset, diagnostics), [])
        self.assertEqual(query.call_count, 2)
        self.assertEqual(diagnostics[-1]['state'], 'no_data')


if __name__ == '__main__':
    unittest.main()
