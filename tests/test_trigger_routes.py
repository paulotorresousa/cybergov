import importlib.util
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

HAS_RUNTIME = all(importlib.util.find_spec(name) for name in ('flask','psycopg','prometheus_client'))
if HAS_RUNTIME:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
    import main


class FakeCursor:
    def __init__(self, rows): self.rows=iter(rows)
    def __enter__(self): return self
    def __exit__(self,*unused): return False
    def execute(self,*unused): return None
    def fetchall(self): return next(self.rows)


class FakeConnection:
    def __init__(self, rows): self.rows=rows
    def __enter__(self): return self
    def __exit__(self,*unused): return False
    def cursor(self): return FakeCursor(self.rows)


@unittest.skipUnless(HAS_RUNTIME, 'Dependências da API não instaladas')
class TriggerRouteTests(unittest.TestCase):
    def setUp(self):
        self.client=main.app.test_client()
        self.authorization=patch.object(main,'admin_authorized',return_value=True)
        self.authorization.start();self.addCleanup(self.authorization.stop)

    def test_channel_list_never_returns_ciphertext(self):
        now=datetime.now(timezone.utc)
        rows=[[(__import__('uuid').uuid4(),'SOC','soc@example.com','cybergov@example.com',
                'smtp.example.com',587,'starttls','svc','encrypted-secret',True,'ready',now,now,now)]]
        with patch.object(main,'ensure_assets'),patch.object(main,'database_connection',return_value=FakeConnection(rows)):
            response=self.client.get('/notification-channels')
        self.assertEqual(response.status_code,200)
        payload=response.get_json()['channels'][0]
        self.assertTrue(payload['has_password'])
        self.assertNotIn('secret_ciphertext',payload)
        self.assertNotIn('encrypted-secret',response.get_data(as_text=True))

    def test_password_registration_requires_protected_transport(self):
        payload={'name':'SOC','recipient_email':'soc@example.com','sender_email':'cybergov@example.com',
                 'smtp_host':'smtp.example.com','smtp_port':587,'security':'starttls',
                 'smtp_username':'svc','password':'secret','enabled':True}
        with patch.object(main,'ensure_assets'),patch.object(main,'_notification_secret_transport_allowed',return_value=False):
            response=self.client.post('/notification-channels',json=payload)
        self.assertEqual(response.status_code,426)

    def test_smtp_authentication_failure_has_actionable_message(self):
        now=datetime.now(timezone.utc)
        channel_id=__import__('uuid').uuid4()
        row=(channel_id,'SOC','soc@example.com','cybergov@example.com','smtp.gmail.com',587,
             'starttls','soc@example.com','encrypted-secret',True,'untested',None,now,now)
        connection=FakeConnection([])
        connection.execute=lambda *unused: None
        connection.commit=lambda: None
        with patch.object(main,'ensure_assets'), \
             patch.object(main,'_load_notification_channel',return_value=row), \
             patch.object(main,'decrypt_secret',return_value='app-password'), \
             patch.object(main,'send_email',side_effect=main.TriggerError('smtp_authentication_failed')), \
             patch.object(main,'database_connection',return_value=connection):
            response=self.client.post(f'/notification-channels/{channel_id}/test')
        self.assertEqual(response.status_code,503)
        self.assertIn('senha de app',response.get_json()['message'].lower())


if __name__=='__main__':
    unittest.main()
