from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class NginxConfigTests(unittest.TestCase):
    def test_proxies_use_docker_dns_runtime_resolution(self):
        for relative in ('portal/default.conf', 'education-portal/default.conf'):
            with self.subTest(relative=relative):
                configuration = (ROOT / relative).read_text(encoding='utf-8')
                self.assertIn('resolver 127.0.0.11 valid=10s ipv6=off;', configuration)
                self.assertIn('set $api_upstream http://api:8000;', configuration)
                self.assertIn('rewrite ^/api/(.*)$ /$1 break;', configuration)
                self.assertIn('proxy_pass $api_upstream;', configuration)

    def test_api_keeps_wazuh_network_on_regular_recreate(self):
        compose = (ROOT / 'docker-compose.yml').read_text(encoding='utf-8')
        api = compose.split('  api:', 1)[1].split('\n  postgres:', 1)[0]
        self.assertIn('wazuh_security', api)
        self.assertIn('name: ${WAZUH_DOCKER_NETWORK:-cybergov-wazuh_default}', compose)


if __name__ == '__main__':
    unittest.main()
