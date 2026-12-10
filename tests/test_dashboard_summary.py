import importlib.util
import sys
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
HAS_RUNTIME = all(importlib.util.find_spec(name) for name in ('flask', 'psycopg', 'prometheus_client'))
if HAS_RUNTIME:
    sys.path.insert(0, str(ROOT / 'app'))
    import main


@unittest.skipUnless(HAS_RUNTIME, 'Dependências da API não instaladas')
class DashboardSummaryTests(unittest.TestCase):
    def test_summary_exposes_operational_alert_details(self):
        probes = [{'metric': {
            'instance': 'http://portal/', 'check_name': 'Portal acadêmico',
            'asset_id': 'asset-1', 'asset_type': 'web', 'criticality': 'high',
        }, 'value': [1_700_000_000, '0']}]
        latencies = [{'metric': {'instance': 'http://portal/'},
                      'value': [1_700_000_000, '0.01']}]
        alerts = [{
            'state': 'firing',
            'activeAt': '2026-11-18T20:00:00Z',
            'labels': {'alertname': 'ServicoIndisponivel', 'severity': 'critical',
                       'instance': 'http://portal/'},
            'annotations': {'summary': 'Serviço indisponível: http://portal/',
                            'description': 'Falha contínua por mais de um minuto.'},
        }]
        with patch.object(main, 'admin_authorized', return_value=True), \
             patch.object(main, 'ensure_assets'), \
             patch.object(main, 'prometheus_query', side_effect=[probes, latencies]), \
             patch.object(main, 'prometheus_alerts', return_value=alerts):
            response = main.app.test_client().get('/dashboard/summary')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['active_alerts'], 1)
        self.assertEqual(response.json['active_alert_details'][0]['target'], 'http://portal/')
        self.assertEqual(response.json['active_alert_details'][0]['title'], 'Serviço indisponível')


if __name__ == '__main__':
    unittest.main()
