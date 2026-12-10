import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
from trigger_worker import collect_value
import wazuh_connector


class TriggerWorkerTests(unittest.TestCase):
    def test_counts_only_authentication_failures(self):
        rule = {'condition_type':'authentication_failures','window_minutes':10}
        asset = {'id':'asset','monitor_profile':'agent','wazuh_agent_id':'007','target':'host'}
        events = {'alerts':[{'category':'authentication_failure','source_ip':'10.0.0.1'},
                            {'category':'authentication_success','source_ip':'10.0.0.1'},
                            {'category':'authentication_failure','source_ip':'10.0.0.2'}]}
        with patch('trigger_worker.asset_alerts', return_value=events) as query:
            value, evidence = collect_value(rule, asset)
        self.assertEqual(value, 2)
        self.assertEqual(evidence['source_ips'], ['10.0.0.1','10.0.0.2'])
        query.assert_called_once_with('007', 'now-10m')

    def test_reads_recent_agent_resource(self):
        rule = {'condition_type':'cpu_percent','window_minutes':5}
        asset = {'id':'asset','monitor_profile':'agent','wazuh_agent_id':'007','target':'host',
                 'agent_last_seen':datetime.now(timezone.utc)-timedelta(seconds=20),
                 'agent_snapshot':{'metrics':{'cpu_percent':91.5}}}
        value, evidence = collect_value(rule, asset)
        self.assertEqual(value, 91.5)
        self.assertEqual(evidence['source'], 'Agente CyberGov')

    def test_offline_rule_uses_heartbeat_age(self):
        rule = {'condition_type':'agent_offline_minutes','window_minutes':5}
        asset = {'id':'asset','monitor_profile':'agent','wazuh_agent_id':'007','target':'host',
                 'agent_last_seen':datetime.now(timezone.utc)-timedelta(minutes=12),
                 'agent_snapshot':{}}
        value, _ = collect_value(rule, asset)
        self.assertGreaterEqual(value, 11.9)

    def test_wazuh_accepts_bounded_trigger_window(self):
        response = {'hits': {'total': {'value': 0}, 'hits': []}}
        with patch('wazuh_connector.indexer_query', return_value=response) as query:
            result = wazuh_connector.asset_alerts('007', 'now-10m')
        self.assertEqual(result['events_total'], 0)
        range_filter = query.call_args.args[1]['query']['bool']['filter'][1]
        self.assertEqual(range_filter['range']['timestamp']['gte'], 'now-10m')

    def test_wazuh_rejects_unbounded_trigger_window(self):
        with self.assertRaises(wazuh_connector.WazuhError):
            wazuh_connector.asset_alerts('007', 'now-999m')


if __name__ == '__main__':
    unittest.main()
