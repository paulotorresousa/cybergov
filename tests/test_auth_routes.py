import importlib.util
import os
import sys
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch


HAS_RUNTIME = all(importlib.util.find_spec(name) for name in ('flask', 'psycopg', 'prometheus_client'))
if HAS_RUNTIME:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
    import main


class Cursor:
    def __init__(self, results=()):
        self.results = iter(results)
        self.executions = []
    def __enter__(self): return self
    def __exit__(self, *unused): return False
    def execute(self, query, parameters=None): self.executions.append((query, parameters))
    def fetchone(self): return next(self.results)


class Connection:
    def __init__(self, results=()):
        self.cursor_value = Cursor(results)
        self.committed = False
    def __enter__(self): return self
    def __exit__(self, *unused): return False
    def cursor(self): return self.cursor_value
    def commit(self): self.committed = True


@unittest.skipUnless(HAS_RUNTIME, 'Dependências da API não instaladas')
class AuthenticationRouteTests(unittest.TestCase):
    def setUp(self):
        self.client = main.app.test_client()

    def test_valid_login_creates_http_only_same_site_session(self):
        expires = datetime.now(timezone.utc) + timedelta(hours=8)
        user = {'id': uuid.uuid4(), 'username': 'secadmin', 'role': 'admin'}
        with patch.object(main, 'ensure_assets'), \
             patch.object(main, '_login_retry_after', return_value=0), \
             patch.object(main, '_record_login_result') as record, \
             patch.object(main, 'authenticate_web_user', return_value=user), \
             patch.object(main, '_create_web_session', return_value=('opaque-session', 'csrf-value', expires)):
            response = self.client.post('/auth/login', json={
                'username': 'secadmin', 'password': 'long-admin-password',
            })
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json['authenticated'])
        self.assertEqual(response.json['csrf_token'], 'csrf-value')
        cookie = response.headers['Set-Cookie']
        self.assertIn('HttpOnly', cookie)
        self.assertIn('SameSite=Strict', cookie)
        record.assert_called_once()
        self.assertEqual(len(record.call_args.args[0]), 64)
        self.assertTrue(record.call_args.args[1])

    def test_invalid_login_uses_generic_message(self):
        with patch.object(main, 'ensure_assets'), \
             patch.object(main, '_login_retry_after', return_value=0), \
             patch.object(main, '_record_login_result') as record, \
             patch.object(main, 'authenticate_web_user', return_value=None):
            response = self.client.post('/auth/login', json={
                'username': 'admin', 'password': 'wrong-password',
            })
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json['message'], 'Usuário ou senha inválidos.')
        record.assert_called_once()
        self.assertEqual(len(record.call_args.args[0]), 64)
        self.assertFalse(record.call_args.args[1])

    def test_rate_limited_login_returns_retry_after(self):
        with patch.object(main, 'ensure_assets'), \
             patch.object(main, '_login_retry_after', return_value=120):
            response = self.client.post('/auth/login', json={
                'username': 'admin', 'password': 'anything',
            })
        self.assertEqual(response.status_code, 429)
        self.assertEqual(response.headers['Retry-After'], '120')

    def test_session_refresh_keeps_session_bound_csrf_token(self):
        expires = datetime.now(timezone.utc) + timedelta(hours=1)
        session = {'id': uuid.uuid4(), 'username': 'admin', 'csrf_token': 'new-csrf',
                   'expires_at': expires}
        with patch.object(main, 'ensure_assets'), patch.object(main, '_web_session', return_value=session):
            response = self.client.get('/auth/session')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['csrf_token'], 'new-csrf')
        self.assertEqual(main._csrf_for_session('opaque-session'),
                         main._csrf_for_session('opaque-session'))

    def test_idle_timeout_defaults_to_one_hour_and_cannot_exceed_absolute_limit(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop('CYBERGOV_SESSION_IDLE_SECONDS', None)
            self.assertEqual(main._auth_session_idle_seconds(), 3600)
        with patch.dict(os.environ, {
            'CYBERGOV_SESSION_SECONDS': '1800',
            'CYBERGOV_SESSION_IDLE_SECONDS': '7200',
        }, clear=False):
            self.assertEqual(main._auth_session_idle_seconds(), 1800)

    def test_activity_endpoint_updates_only_authenticated_session(self):
        session_id = uuid.uuid4()
        absolute_expiry = datetime.now(timezone.utc) + timedelta(hours=8)
        connection = Connection([(absolute_expiry,)])
        def authorize():
            main.g.auth_session_id = session_id
            return True
        with patch.object(main, 'admin_authorized', side_effect=authorize), \
             patch.object(main, 'database_connection', return_value=connection):
            response = self.client.post('/auth/activity')
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json['idle_timeout_seconds'], 3600)
        self.assertTrue(any('last_activity_at=NOW()' in query
                            for query, _ in connection.cursor_value.executions))
        self.assertTrue(connection.committed)

    def test_dashboard_api_requires_authentication(self):
        with patch.object(main, 'admin_authorized', return_value=False):
            response = self.client.get('/assets')
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json['error'], 'authentication_required')

    def test_legacy_environment_token_cannot_authenticate(self):
        with patch.dict(os.environ, {
            'CYBERGOV_ADMIN_USERNAME': 'admin',
            'CYBERGOV_ADMIN_PASSWORD': 'old-password',
            'CYBERGOV_ADMIN_PASSWORD_HASH': 'old-hash',
            'CYBERGOV_ADMIN_TOKEN': 'old-token',
        }, clear=False):
            response = self.client.get('/assets', headers={'X-Admin-Token': 'old-token'})
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json['error'], 'authentication_required')

    def test_session_post_requires_matching_csrf(self):
        stored = main._auth_digest('expected-csrf')
        session = {'id': uuid.uuid4(), 'username': 'admin', 'user_id': uuid.uuid4(), 'csrf_hash': stored}
        with main.app.test_request_context('/assets', method='POST'):
            with patch.object(main, '_web_session', return_value=session):
                self.assertFalse(main.admin_authorized())
        with main.app.test_request_context('/assets', method='POST', headers={'X-CSRF-Token': 'expected-csrf'}):
            with patch.object(main, '_web_session', return_value=session):
                self.assertTrue(main.admin_authorized())

    def test_first_access_requires_https_by_default(self):
        with patch.object(main, 'ensure_assets'), \
             patch.object(main, '_auth_setup_transport_allowed', return_value=False):
            response = self.client.post('/auth/setup', json={
                'activation_code': 'x' * 32, 'username': 'secadmin',
                'password': 'Strong-Password-Value-2026!',
                'password_confirmation': 'Strong-Password-Value-2026!',
            })
        self.assertEqual(response.status_code, 426)
        self.assertEqual(response.json['error'], 'https_required')

    def test_first_access_consumes_single_use_code_and_stores_only_hash(self):
        code = 'activation-code-with-high-entropy'
        future = datetime.now(timezone.utc) + timedelta(minutes=30)
        connection = Connection([(0,), (main._auth_digest(code), future, 0, None)])
        password = 'Strong-Password-Value-2026!'
        with patch.object(main, 'database_connection', return_value=connection), \
             patch.object(main, 'generate_password_hash', return_value='scrypt:stored-hash'):
            user = main.consume_web_setup_challenge(code, 'secadmin', password)
        self.assertEqual(user['username'], 'secadmin')
        serialized = repr(connection.cursor_value.executions)
        self.assertNotIn(password, serialized)
        self.assertNotIn(code, serialized)
        self.assertIn('scrypt:stored-hash', serialized)
        self.assertTrue(any('consumed_at=NOW()' in query
                            for query, _ in connection.cursor_value.executions))
        self.assertTrue(connection.committed)

    def test_first_access_is_blocked_after_an_admin_exists(self):
        connection = Connection([(1,)])
        with patch.object(main, 'database_connection', return_value=connection):
            with self.assertRaisesRegex(ValueError, 'já foi concluída'):
                main.consume_web_setup_challenge(
                    'activation-code-with-high-entropy', 'secadmin',
                    'Strong-Password-Value-2026!',
                )

    def test_change_password_revokes_every_session_and_never_persists_plaintext(self):
        user_id = uuid.uuid4()
        connection = Connection([('scrypt:old-hash',)])
        new_password = 'Another-Strong-Password-2026!'
        def authorize():
            main.g.auth_actor = 'secadmin'
            main.g.auth_user_id = user_id
            return True
        with patch.object(main, 'admin_authorized', side_effect=authorize), \
             patch.object(main, 'database_connection', return_value=connection), \
             patch.object(main, 'check_password_hash', side_effect=(True, False)), \
             patch.object(main, 'generate_password_hash', return_value='scrypt:new-hash'):
            response = self.client.post('/auth/password', json={
                'current_password': 'Current-Strong-Password!',
                'new_password': new_password,
                'new_password_confirmation': new_password,
            })
        self.assertEqual(response.status_code, 200)
        serialized = repr(connection.cursor_value.executions)
        self.assertNotIn(new_password, serialized)
        self.assertIn('scrypt:new-hash', serialized)
        self.assertTrue(any('UPDATE web_sessions SET revoked_at' in query
                            for query, _ in connection.cursor_value.executions))
        self.assertIn('Max-Age=0', response.headers['Set-Cookie'])


if __name__ == '__main__':
    unittest.main()
