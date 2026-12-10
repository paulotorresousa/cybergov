import os
import sys
import types
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
from identity_connector import (
    ACCOUNTDISABLE, LOCKOUT, IdentityError, account_enabled, account_locked,
    protection_reason, unlock_directory_user, updated_user_account_control,
    validate_connector_payload, _assert_allowed_destination,
)


class IdentityConnectorTests(unittest.TestCase):
    def payload(self, **changes):
        value = {
            'name': 'AD CyberGov', 'provider': 'active_directory',
            'host': '192.0.2.76', 'port': 636, 'domain': 'example.test',
            'base_dn': 'DC=example,DC=test',
            'bind_username': 'svc-cybergov@example.test',
            'ca_file': 'ad-ca.pem', 'certificate_name': 'dc01.example.test',
            'enabled': True,
        }
        value.update(changes)
        return value

    def test_connector_is_normalized_for_ldaps(self):
        result = validate_connector_payload(self.payload())
        self.assertEqual(result['host'], '192.0.2.76')
        self.assertEqual(result['port'], 636)
        self.assertEqual(result['domain'], 'example.test')

    def test_url_and_ca_path_are_rejected(self):
        with self.assertRaisesRegex(ValueError, 'host'):
            validate_connector_payload(self.payload(host='ldap://192.0.2.76'))
        with self.assertRaisesRegex(ValueError, 'ca_file'):
            validate_connector_payload(self.payload(ca_file='../private.key'))

    def test_base_dn_must_belong_to_domain(self):
        with self.assertRaisesRegex(ValueError, 'base_dn'):
            validate_connector_payload(self.payload(base_dn='DC=attacker,DC=local'))

    def test_accountdisable_preserves_other_flags(self):
        normal_with_password_never_expires = 0x0200 | 0x10000
        disabled = updated_user_account_control(normal_with_password_never_expires, False)
        self.assertEqual(disabled, normal_with_password_never_expires | ACCOUNTDISABLE)
        self.assertFalse(account_enabled(disabled))
        self.assertEqual(updated_user_account_control(disabled, True), normal_with_password_never_expires)

    def test_computed_lockout_state_is_authoritative(self):
        self.assertTrue(account_locked(0, LOCKOUT))
        self.assertFalse(account_locked(123456, 0))
        self.assertTrue(account_locked(123456, None))

    def test_unlock_clears_lockout_and_verifies_state(self):
        connector = {'bind_username':'svc-cybergov@example.test'}
        locked = {
            'distinguishedName':'CN=teste,OU=CyberGov-Managed,DC=example,DC=test',
            'sAMAccountName':'teste','userPrincipalName':'teste@example.test',
            'displayName':'Teste','userAccountControl':512,'memberOf':[],
            'adminCount':0,'lockoutTime':123456,
            'msDS-User-Account-Control-Computed':LOCKOUT,
        }
        unlocked = {**locked, 'lockoutTime':0, 'msDS-User-Account-Control-Computed':0}

        class Entry:
            entry_dn = locked['distinguishedName']
            def __init__(self, attributes): self.entry_attributes_as_dict = attributes

        class Connection:
            result = {'result':0}
            entries = [Entry(locked)]
            def search(self, *unused, **ignored): return True
            def modify(self, *unused, **ignored):
                self.entries = [Entry(unlocked)]
                return True

        fake_ldap3 = types.SimpleNamespace(BASE='BASE', MODIFY_REPLACE='REPLACE')
        connection = Connection()
        with patch.dict(sys.modules, {'ldap3':fake_ldap3}), \
             patch('identity_connector.ldap_connection', return_value=nullcontext(connection)):
            result = unlock_directory_user(connector, 'secret', locked['distinguishedName'])
        self.assertTrue(result['changed'])
        self.assertTrue(result['previous_locked'])
        self.assertFalse(result['locked'])

    def test_technical_and_privileged_accounts_are_protected(self):
        connector = {'bind_username': 'svc-cybergov@example.test'}
        self.assertEqual(protection_reason({'username': 'svc-cybergov', 'member_of': []}, connector),
                         'connector_account')
        self.assertEqual(protection_reason({
            'username': 'analista', 'member_of': ['CN=Domain Admins,CN=Users,DC=example,DC=test']
        }, connector), 'privileged_group')

    @patch('identity_connector.socket.getaddrinfo')
    def test_destination_must_stay_in_allowlist(self, getaddrinfo):
        getaddrinfo.return_value = [(2, 1, 6, '', ('192.0.2.76', 0))]
        with patch.dict(os.environ, {'IDENTITY_ALLOWED_NETWORKS': '192.0.2.0/24'}):
            _assert_allowed_destination('dc01.example.test')
        getaddrinfo.return_value = [(2, 1, 6, '', ('169.254.169.254', 0))]
        with patch.dict(os.environ, {'IDENTITY_ALLOWED_NETWORKS': '192.0.2.0/24'}):
            with self.assertRaisesRegex(IdentityError, 'identity_destination_not_allowed'):
                _assert_allowed_destination('metadata.invalid')


if __name__ == '__main__':
    unittest.main()
