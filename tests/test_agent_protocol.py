import importlib.util
import pathlib
import base64
import unittest
import argparse
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('protocol', ROOT / 'app' / 'agent_protocol.py')
protocol = importlib.util.module_from_spec(spec)
spec.loader.exec_module(protocol)
agent_spec = importlib.util.spec_from_file_location('agent', ROOT / 'portal' / 'agent' / 'cybergov_agent.py')
agent = importlib.util.module_from_spec(agent_spec)
agent_spec.loader.exec_module(agent)


class ProtocolTests(unittest.TestCase):
    def test_valid_snapshot(self):
        result = protocol.validate_snapshot({'metrics': {'cpu_percent': 1, 'memory_percent': 20, 'disk_percent': 35}, 'inventory': {'hostname': 'a' * 300}})
        self.assertEqual(result['metrics']['cpu_percent'], 1)
        self.assertEqual(len(result['inventory']['hostname']), 160)

    def test_rejects_invalid_values(self):
        for value in (-1, 101, float('nan'), float('inf'), True, '5', None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                protocol.validate_snapshot({'metrics': {'cpu_percent': value, 'memory_percent': 20, 'disk_percent': 35}})

    def test_missing_metrics(self):
        with self.assertRaises(ValueError):
            protocol.validate_snapshot({})

    def test_transport_policy(self):
        self.assertEqual(agent.validate_server('https://example.test/'), 'https://example.test')
        with self.assertRaises(ValueError):
            agent.validate_server('http://example.test')
        self.assertEqual(agent.validate_server('http://example.test', True), 'http://example.test')
        with self.assertRaises(ValueError):
            agent.validate_server('https://user:secret@example.test')

    def test_wazuh_identity_must_match_enrollment(self):
        line = '007 cybergov-abcd-host any ' + 'a' * 64
        security = {'manager':'wazuh.manager','agent_id':'007','agent_name':'cybergov-abcd-host',
                    'agent_key':base64.b64encode(line.encode()).decode()}
        self.assertEqual(agent.validate_wazuh_identity(security), ('wazuh.manager', line))
        security['agent_id'] = '008'
        with self.assertRaises(ValueError):
            agent.validate_wazuh_identity(security)

    def test_updates_wazuh_multi_root_configuration(self):
        source = '''<ossec_config>
  <client><server><address>old-manager</address></server></client>
</ossec_config>
<ossec_config>
  <localfile><location>/var/log/syslog</location></localfile>
</ossec_config>
'''
        updated = agent.update_wazuh_config_text(source, '192.0.2.80')
        self.assertIn('<address>192.0.2.80</address>', updated)
        self.assertNotIn('old-manager', updated)
        self.assertIn('<location>/var/log/syslog</location>', updated)
        self.assertIn('cybergov-security-monitoring-v1', updated)
        self.assertIn('realtime="yes">/etc</directories>', updated)
        self.assertNotIn('report_changes', updated)

    def test_adds_client_to_fragmented_wazuh_configuration(self):
        source = '<ossec_config><global><jsonout_output>yes</jsonout_output></global></ossec_config>\n<ossec_config><rootcheck /></ossec_config>\n'
        updated = agent.update_wazuh_config_text(source, 'manager.example')
        self.assertIn('<address>manager.example</address>', updated)
        self.assertEqual(updated.count('<ossec_config>'), 3)

    def test_security_monitoring_fragment_is_idempotent_and_collects_journald(self):
        source = '<ossec_config><client><server><address>old</address></server></client></ossec_config>'
        first = agent.update_wazuh_config_text(source, 'manager.example')
        second = agent.update_wazuh_config_text(first, 'manager.example')
        self.assertEqual(second.count('cybergov-security-monitoring-v1'), 1)
        self.assertEqual(second.count('<location>journald</location>'), 1)
        self.assertIn('<scan_on_start>yes</scan_on_start>', second)

    def test_unified_installer_links_security_and_telemetry(self):
        args = argparse.Namespace(server='https://cybergov.test', asset_id='asset-id', allow_insecure_http=False)
        enrollment = {'asset_id':'asset-id', 'telemetry_token':'t' * 43,
                      'security':{'manager':'manager','agent_id':'007','agent_name':'name','agent_key':'k' * 80}}
        with patch.object(agent.platform, 'system', return_value='Linux'), \
             patch.object(agent.os.path, 'isdir', return_value=True), \
             patch.object(agent.os, 'geteuid', return_value=0, create=True), \
             patch.object(agent, 'install_wazuh_package') as package, \
             patch.object(agent.getpass, 'getpass', return_value='e' * 43), \
             patch.object(agent, 'request_enrollment', return_value=enrollment) as enroll, \
             patch.object(agent, 'configure_wazuh') as configure, \
             patch.object(agent, 'install_service') as service, patch('builtins.print'):
            agent.unified_install(args)
        package.assert_called_once()
        enroll.assert_called_once()
        configure.assert_called_once_with(enrollment['security'])
        service.assert_called_once()


if __name__ == '__main__':
    unittest.main()
