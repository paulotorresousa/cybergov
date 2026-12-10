import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('deploy_lab', ROOT / 'security' / 'deploy-lab.py')
deploy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(deploy)


class DeployLabTests(unittest.TestCase):
    def test_container_environment_is_parsed_without_printing(self):
        values = deploy.parse_container_environment([
            'INDEXER_USERNAME=admin', 'INDEXER_PASSWORD=value=with=equals',
            'API_USERNAME=wazuh-wui', 'INVALID'
        ])
        self.assertEqual(values['INDEXER_PASSWORD'], 'value=with=equals')
        self.assertEqual(values['API_USERNAME'], 'wazuh-wui')
        self.assertNotIn('INVALID', values)

    def test_compose_environment_supports_mapping_and_inactive_service(self):
        configuration = {'services': {'wazuh.dashboard': {'environment': {
            'API_USERNAME': 'wazuh-wui', 'API_PASSWORD': 'hidden'
        }}}}
        values = deploy.extract_compose_environment(configuration, 'wazuh.dashboard')
        self.assertEqual(values['API_USERNAME'], 'wazuh-wui')
        self.assertEqual(values['API_PASSWORD'], 'hidden')

    def test_only_missing_password_is_requested(self):
        prompts = []
        values = deploy.complete_missing_passwords({
            'INDEXER_USERNAME': 'admin', 'INDEXER_PASSWORD': '',
            'API_USERNAME': 'wazuh-wui', 'API_PASSWORD': 'already-set',
        }, lambda prompt: prompts.append(prompt) or 'typed-securely')
        self.assertEqual(values['INDEXER_PASSWORD'], 'typed-securely')
        self.assertEqual(values['API_PASSWORD'], 'already-set')
        self.assertEqual(len(prompts), 1)

    def test_current_compose_credentials_override_stale_container(self):
        values = deploy.merge_wazuh_credentials(
            {'API_USERNAME': 'wazuh-wui', 'API_PASSWORD': 'dashboard-fallback'},
            {'INDEXER_USERNAME': 'admin', 'INDEXER_PASSWORD': 'old-container'},
            {'INDEXER_USERNAME': 'admin', 'INDEXER_PASSWORD': 'current-compose'},
        )
        self.assertEqual(values['INDEXER_PASSWORD'], 'current-compose')
        self.assertEqual(values['API_PASSWORD'], 'dashboard-fallback')

    def test_light_profile_resource_limits(self):
        self.assertEqual(deploy.required_free_gib(False), 30)
        self.assertEqual(deploy.required_free_gib(True), 20)
        self.assertEqual(deploy.RECOMMENDED_FREE_GIB, 50)

if __name__ == '__main__':
    unittest.main()
