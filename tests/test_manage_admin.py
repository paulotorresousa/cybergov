import importlib.util
import sys
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch


HAS_RUNTIME = all(importlib.util.find_spec(name) for name in ('flask', 'psycopg', 'prometheus_client'))
if HAS_RUNTIME:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
    import main
    import manage_admin


class Cursor:
    def __init__(self, results=()):
        self.results = iter(results)
        self.executions = []
    def __enter__(self): return self
    def __exit__(self, *unused): return False
    def execute(self, query, parameters=None): self.executions.append((query, parameters))
    def fetchone(self): return next(self.results)
    def fetchall(self): return list(self.results)


class Connection:
    def __init__(self, results=()):
        self.cursor_value = Cursor(results)
        self.committed = False
    def __enter__(self): return self
    def __exit__(self, *unused): return False
    def cursor(self): return self.cursor_value
    def commit(self): self.committed = True


@unittest.skipUnless(HAS_RUNTIME, 'Dependências da API não instaladas')
class ManageAdminTests(unittest.TestCase):
    def test_create_admin_persists_only_hash(self):
        connection = Connection()
        with patch.object(manage_admin, 'prompt_username', return_value=('secadmin', 'secadmin')), \
             patch.object(manage_admin, 'prompt_password', return_value='Very-Long-Secret-Value'), \
             patch.object(manage_admin, 'generate_password_hash', return_value='scrypt:stored-hash'), \
             patch.object(manage_admin, 'database_connection', return_value=connection):
            manage_admin.create_admin()
        parameters = connection.cursor_value.executions[0][1]
        self.assertEqual(parameters[1:3], ('secadmin', 'secadmin'))
        self.assertEqual(parameters[3], 'scrypt:stored-hash')
        self.assertNotIn('Very-Long-Secret-Value', parameters)
        self.assertTrue(connection.committed)

    def test_reset_password_revokes_existing_sessions(self):
        user_id = uuid.uuid4()
        connection = Connection([(user_id,)])
        with patch.object(manage_admin, 'prompt_username', return_value=('secadmin', 'secadmin')), \
             patch.object(manage_admin, 'prompt_password', return_value='Another-Long-Secret'), \
             patch.object(manage_admin, 'generate_password_hash', return_value='scrypt:new-hash'), \
             patch.object(manage_admin, 'database_connection', return_value=connection):
            manage_admin.reset_password()
        self.assertTrue(any('UPDATE web_sessions SET revoked_at' in query
                            for query, _ in connection.cursor_value.executions))

    def test_last_active_admin_cannot_be_disabled(self):
        connection = Connection([(uuid.uuid4(), True), (1,)])
        with patch.object(manage_admin, 'prompt_username', return_value=('secadmin', 'secadmin')), \
             patch.object(manage_admin, 'database_connection', return_value=connection):
            with self.assertRaisesRegex(ValueError, 'último administrador'):
                manage_admin.set_active(False)

    def test_password_cannot_be_supplied_as_command_argument(self):
        with patch.object(sys, 'argv', ['manage_admin.py', 'create-admin', 'leaked-password']), \
             self.assertRaises(SystemExit) as error:
            manage_admin.main()
        self.assertEqual(error.exception.code, 2)

    def test_password_policy_rejects_short_and_username_based_values(self):
        with self.assertRaises(ValueError):
            main.validate_web_password('short', 'secadmin')
        with self.assertRaises(ValueError):
            main.validate_web_password('secadmin-very-long-password', 'secadmin')

    def test_setup_code_is_printed_once_but_only_its_digest_is_persisted(self):
        connection = Connection([(0,)])
        code = 'single-use-activation-code-value'
        with patch.object(manage_admin.secrets, 'token_urlsafe', return_value=code), \
             patch.object(manage_admin, 'database_connection', return_value=connection), \
             patch('builtins.print') as output:
            manage_admin.issue_setup_code()
        serialized = repr(connection.cursor_value.executions)
        self.assertNotIn(code, serialized)
        self.assertIn(main._auth_digest(code), serialized)
        output.assert_called_once_with(code)
        self.assertTrue(connection.committed)


if __name__ == '__main__':
    unittest.main()
