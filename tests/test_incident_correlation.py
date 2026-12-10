import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
from correlation_engine import correlate_signals


def signal(domain, kind, severity='high'):
    return {'domain': domain, 'kind': kind, 'severity': severity, 'source': 'test',
            'title': kind, 'detail': 'evidence', 'timestamp': '2026-10-29T12:00:00Z'}


class IncidentCorrelationTests(unittest.TestCase):
    asset = {'owner': 'SOC'}

    def test_security_and_cpu_become_one_incident(self):
        result = correlate_signals(self.asset, [
            signal('security', 'mass_auth_failure'), signal('infrastructure', 'cpu_high')])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]['rule_key'], 'security_operational_degradation')
        self.assertIn(result[0]['severity'], {'high', 'critical'})

    def test_network_and_availability_form_multisignal_incident(self):
        result = correlate_signals(self.asset, [
            signal('network', 'interface_link_down'), signal('availability', 'service_down')])
        self.assertEqual(result[0]['rule_key'], 'multi_signal_degradation')

    def test_single_ordinary_metric_is_not_an_incident(self):
        self.assertEqual(correlate_signals(self.asset, [signal('infrastructure', 'cpu_high')]), [])

    def test_confirmed_outage_keeps_its_incident_key_as_the_alert_changes(self):
        confirmed = signal('availability', 'service_down_sustained')
        firing = signal('telemetry', 'prometheus_alert')
        incident, = correlate_signals(self.asset, [confirmed])
        enriched, = correlate_signals(self.asset, [firing, confirmed])
        self.assertEqual(incident['rule_key'], enriched['rule_key'])
        self.assertEqual(enriched['signals'], [confirmed, firing])

    def test_mass_authentication_alone_is_an_incident(self):
        result = correlate_signals(self.asset, [signal('security', 'mass_auth_failure')])
        self.assertEqual(result[0]['rule_key'], 'mass_authentication_activity')

    def test_intrusion_alone_is_a_triage_incident(self):
        result = correlate_signals(self.asset, [signal('security', 'intrusion', 'critical')])
        self.assertEqual(result[0]['rule_key'], 'critical_security_alert')
        self.assertEqual(result[0]['severity'], 'critical')


if __name__ == '__main__':
    unittest.main()
