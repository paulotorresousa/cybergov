import unittest
from pathlib import Path


class TriggerDeploymentTests(unittest.TestCase):
    def test_worker_is_persistent_internal_and_has_required_secrets(self):
        compose = Path('docker-compose.yml').read_text(encoding='utf-8')
        dockerfile = Path('app/Dockerfile').read_text(encoding='utf-8')
        worker = compose.split('  trigger-worker:', 1)[1].split('\n  postgres:', 1)[0]
        self.assertIn('restart: unless-stopped', worker)
        self.assertIn('command: ["python", "trigger_worker.py"]', worker)
        self.assertIn('- postgres_password', worker)
        self.assertIn('- wazuh_indexer_password', worker)
        self.assertIn('- connector_key', worker)
        self.assertIn('./security/certs:/app/security-certs:ro', worker)
        self.assertNotIn('ports:', worker)
        self.assertIn('trigger_engine.py', dockerfile)
        self.assertIn('trigger_worker.py', dockerfile)

    def test_lab_deployer_starts_trigger_worker(self):
        deployer = Path('security/deploy-lab.py').read_text(encoding='utf-8')
        self.assertIn("'trigger-worker'", deployer)


if __name__ == '__main__':
    unittest.main()
