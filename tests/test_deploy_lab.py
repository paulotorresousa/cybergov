import importlib.util
from pathlib import Path
import tempfile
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

    def test_secret_literal_prevents_compose_dollar_expansion(self):
        self.assertEqual(deploy.secret_literal('A$b!'), "'A$b!'")
        with self.assertRaises(RuntimeError):
            deploy.secret_literal('line\nbreak')

    def test_env_update_preserves_existing_values(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / '.env'
            path.write_text('POSTGRES_DB=cybergov\nUNCHANGED=yes\nWAZUH_API_URL=old\n', encoding='utf-8')
            deploy.write_env(path, {'WAZUH_API_URL':'https://manager:55000','NEW_KEY':'value'})
            values, _ = deploy.read_env(path)
        self.assertEqual(values['POSTGRES_DB'], 'cybergov')
        self.assertEqual(values['UNCHANGED'], 'yes')
        self.assertEqual(values['WAZUH_API_URL'], 'https://manager:55000')
        self.assertEqual(values['NEW_KEY'], 'value')


if __name__ == '__main__':
    unittest.main()
