import sys
from pathlib import Path
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
from operational_alerts import normalize_active_alerts


class OperationalAlertTests(unittest.TestCase):
    def test_alert_details_explain_rule_target_and_reason(self):
        result = normalize_active_alerts([{
            'state': 'firing',
            'activeAt': '2026-11-18T20:00:00Z',
            'labels': {
                'alertname': 'ServicoIndisponivel',
                'severity': 'critical',
                'instance': 'http://portal/',
            },
            'annotations': {
                'summary': 'Serviço indisponível: http://portal/',
                'description': 'O teste externo falhou por mais de um minuto.',
            },
        }, {'state': 'pending', 'labels': {'alertname': 'AindaPendente'}}])
        self.assertEqual(result['total'], 1)
        self.assertEqual(result['alerts'][0]['title'], 'Serviço indisponível')
        self.assertEqual(result['alerts'][0]['target'], 'http://portal/')
        self.assertIn('mais de um minuto', result['alerts'][0]['description'])

    def test_result_is_bounded_without_losing_total(self):
        alerts = [{'state': 'firing', 'labels': {'alertname': f'Alerta{index}'}}
                  for index in range(3)]
        result = normalize_active_alerts(alerts, limit=2)
        self.assertEqual(result['total'], 3)
        self.assertEqual(len(result['alerts']), 2)
        self.assertTrue(result['truncated'])


if __name__ == '__main__':
    unittest.main()
