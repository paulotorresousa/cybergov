from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class IdentityDeploymentTests(unittest.TestCase):
    def test_worker_is_persistent_and_not_published(self):
        compose = (ROOT / 'docker-compose.yml').read_text(encoding='utf-8')
        worker = compose.split('  identity-worker:', 1)[1].split('\n  postgres:', 1)[0]
        self.assertIn('restart: unless-stopped', worker)
        self.assertIn('identity_worker.py', worker)
        self.assertIn('condition: service_healthy', worker)
        self.assertNotIn('ports:', worker)

    def test_ldaps_dependencies_and_secret_files_are_declared(self):
        requirements = (ROOT / 'app' / 'requirements.txt').read_text(encoding='utf-8')
        compose = (ROOT / 'docker-compose.yml').read_text(encoding='utf-8')
        self.assertIn('ldap3==', requirements)
        self.assertIn('cryptography==', requirements)
        self.assertIn('connector_key:', compose)
        self.assertIn('identity_bootstrap_password:', compose)
        self.assertNotIn('CYBERGOV_CONNECTOR_KEY:', compose)
        self.assertIn('IDENTITY_ALLOWED_NETWORKS', compose)

    def test_lab_deployer_starts_worker(self):
        deployer = (ROOT / 'security' / 'deploy-lab.py').read_text(encoding='utf-8')
        self.assertIn("'identity-worker'", deployer)
        self.assertIn("'wazuh_api_password'", deployer)
        self.assertIn('sanitize_env', deployer)

    def test_compose_does_not_inject_secret_values_as_environment(self):
        compose = (ROOT / 'docker-compose.yml').read_text(encoding='utf-8')
        example = (ROOT / '.env.example').read_text(encoding='utf-8')
        for forbidden in (
            'PGPASSWORD:', 'POSTGRES_PASSWORD:', 'WAZUH_INDEXER_PASSWORD:',
            'WAZUH_API_PASSWORD:', 'CYBERGOV_CONNECTOR_KEY:',
            'CYBERGOV_IDENTITY_BOOTSTRAP_PASSWORD:',
        ):
            self.assertNotIn(forbidden, compose)
            self.assertNotIn(forbidden, example)
        self.assertIn('/run/secrets/postgres_password', compose)
        self.assertIn('wazuh_indexer_password:', compose)
        self.assertIn('wazuh_api_password:', compose)

    def test_manual_unlock_is_audited_and_does_not_reuse_enable_semantics(self):
        main = (ROOT / 'app' / 'main.py').read_text(encoding='utf-8')
        connector = (ROOT / 'app' / 'identity_connector.py').read_text(encoding='utf-8')
        self.assertIn("'disable','enable','unlock'", main)
        self.assertIn('previous_locked', main)
        self.assertIn('resulting_locked', main)
        self.assertIn('def unlock_directory_user', connector)
        self.assertIn('"lockoutTime": [(MODIFY_REPLACE, ["0"])]', connector)


if __name__ == '__main__':
    unittest.main()
