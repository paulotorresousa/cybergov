import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
from trigger_engine import (TriggerError, build_message, send_email,
                            validate_channel_payload, validate_trigger_payload)


class TriggerEngineTests(unittest.TestCase):
    def test_channel_requires_tls_and_valid_email(self):
        base = {'name':'SOC','recipient_email':'soc@example.com','sender_email':'cybergov@example.com',
                'smtp_host':'smtp.example.com','smtp_port':587,'security':'starttls',
                'smtp_username':'cybergov','enabled':True}
        result = validate_channel_payload(base)
        self.assertEqual(result['security'], 'starttls')
        with self.assertRaises(ValueError):
            validate_channel_payload({**base, 'security':'plaintext'})
        with self.assertRaises(ValueError):
            validate_channel_payload({**base, 'recipient_email':'invalid'})

    def test_trigger_bounds_and_references_are_validated(self):
        import uuid
        base = {'name':'Falhas de login','asset_id':str(uuid.uuid4()),
                'channel_id':str(uuid.uuid4()),'condition_type':'authentication_failures',
                'threshold':5,'window_minutes':10,'cooldown_minutes':60,
                'severity':'high','enabled':True}
        result = validate_trigger_payload(base)
        self.assertEqual(result['threshold'], 5)
        with self.assertRaises(ValueError):
            validate_trigger_payload({**base, 'threshold':101})
        with self.assertRaises(ValueError):
            validate_trigger_payload({**base, 'window_minutes':7})

    def test_email_uses_starttls_before_authentication(self):
        channel = {'recipient_email':'soc@example.com','sender_email':'cybergov@example.com',
                   'smtp_host':'smtp.example.com','smtp_port':587,'security':'starttls',
                   'smtp_username':'svc'}
        client = MagicMock()
        client.__enter__.return_value = client
        with patch('trigger_engine.smtplib.SMTP', return_value=client):
            send_email(channel, 'secret', 'Subject', 'Body')
        client.starttls.assert_called_once()
        client.login.assert_called_once_with('svc', 'secret')
        client.send_message.assert_called_once()

    def test_authenticated_channel_never_sends_without_password(self):
        channel = {'recipient_email':'soc@example.com','sender_email':'cybergov@example.com',
                   'smtp_host':'smtp.example.com','smtp_port':465,'security':'ssl',
                   'smtp_username':'svc'}
        client = MagicMock(); client.__enter__.return_value = client
        with patch('trigger_engine.smtplib.SMTP_SSL', return_value=client):
            with self.assertRaisesRegex(TriggerError, 'smtp_password_missing'):
                send_email(channel, '', 'Subject', 'Body')
        client.send_message.assert_not_called()

    def test_message_explains_rule_asset_and_observed_value(self):
        rule = {'name':'Cinco falhas','condition_type':'authentication_failures',
                'threshold':5,'window_minutes':10,'severity':'high'}
        subject, body = build_message(rule, {'name':'Servidor AD'}, 7, '2026-11-19T10:00:00Z')
        self.assertIn('Cinco falhas', subject)
        self.assertIn('Servidor AD', body)
        self.assertIn('7 tentativas', body)
        self.assertIn('5 tentativas', body)


if __name__ == '__main__':
    unittest.main()
