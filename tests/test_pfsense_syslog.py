import importlib.util
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    'configure_pfsense_syslog', ROOT / 'security' / 'configure-pfsense-syslog.py')
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class PfSenseSyslogTests(unittest.TestCase):
    def test_adds_restricted_listener_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / 'wazuh_manager.conf'
            config.write_text('<ossec_config><global><jsonout_output>yes</jsonout_output></global></ossec_config>',
                              encoding='utf-8')
            self.assertTrue(MODULE.configure_remote_syslog(config, '192.168.1.1'))
            self.assertFalse(MODULE.configure_remote_syslog(config, '192.168.1.1'))
            content = config.read_text(encoding='utf-8')
            self.assertEqual(content.count('<connection>syslog</connection>'), 1)
            self.assertIn('<allowed-ips>192.168.1.1</allowed-ips>', content)

    def test_rejects_non_ip_source(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / 'wazuh_manager.conf'
            config.write_text('<ossec_config />', encoding='utf-8')
            with self.assertRaises(ValueError):
                MODULE.configure_remote_syslog(config, 'pfsense.example')

    def test_supports_official_multi_root_configuration(self):
        source = '''<ossec_config><global><jsonout_output>yes</jsonout_output></global></ossec_config>
<ossec_config><alerts><log_alert_level>3</log_alert_level></alerts></ossec_config>
'''
        updated, created = MODULE.update_remote_syslog_text(source, '172.16.41.73')
        self.assertTrue(created)
        self.assertEqual(updated.count('<ossec_config>'), 3)
        self.assertIn('<allowed-ips>172.16.41.73</allowed-ips>', updated)
        repeated, created_again = MODULE.update_remote_syslog_text(updated, '172.16.41.73')
        self.assertFalse(created_again)
        self.assertEqual(repeated.count('<allowed-ips>172.16.41.73</allowed-ips>'), 1)

    @patch.object(MODULE.time, 'sleep')
    @patch.object(MODULE.subprocess, 'run')
    def test_recreates_manager_and_confirms_active_listener(self, run, _sleep):
        run.side_effect = [unittest.mock.Mock(returncode=0), unittest.mock.Mock(returncode=0)]
        MODULE.apply_manager_config('/opt/cybergov-wazuh/single-node', '172.16.41.73')
        recreate = run.call_args_list[0]
        self.assertIn('--force-recreate', recreate.args[0])
        check = run.call_args_list[1]
        self.assertIn('<allowed-ips>172.16.41.73</allowed-ips>', check.args[0])

    def test_custom_pfsense_decoder_and_rule_are_valid_fragments(self):
        integration = ROOT / 'security' / 'wazuh'
        decoder = (integration / 'pfsense_decoders.xml').read_text(encoding='utf-8')
        rules = (integration / 'pfsense_rules.xml').read_text(encoding='utf-8')
        ET.fromstring(f'<root>{decoder}</root>')
        ET.fromstring(f'<root>{rules}</root>')
        self.assertIn('Successful login', decoder)
        self.assertIn('offset="after_prematch"', decoder)
        self.assertIn('authentication_success', rules)

    def test_requires_decoder_rule_and_alert_in_logtest_validation(self):
        valid = """name: 'cybergov-pfsense-webgui-success'\nid: '100510'\n**Alert to be generated."""
        self.assertTrue(MODULE._pfsense_logtest_ok(valid))
        self.assertFalse(MODULE._pfsense_logtest_ok('No decoder matched.'))


if __name__ == '__main__':
    unittest.main()
