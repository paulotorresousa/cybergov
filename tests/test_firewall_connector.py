import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
from firewall_connector import (
    FirewallError, _assert_allowed_destination, set_address_blocked,
    validate_connector_payload, validate_target_ip,
)


class FirewallConnectorTests(unittest.TestCase):
    def payload(self, **changes):
        value = {
            'name':'Firewall principal','provider':'pfsense_rest_v2','host':'192.0.2.73',
            'port':443,'alias_name':'CyberGov_Blocked','ca_file':'pfsense-ca.pem',
            'protected_networks':['192.0.2.0/24'],'max_entries':500,'enabled':True,
        }
        value.update(changes)
        return value

    def test_configuration_is_normalized(self):
        item = validate_connector_payload(self.payload(protected_networks='192.0.2.0/24, 10.0.0.1'))
        self.assertEqual(item['provider'], 'pfsense_rest_v2')
        self.assertEqual(item['protected_networks'], ['10.0.0.1/32', '192.0.2.0/24'])

    def test_alias_and_ca_names_are_restricted(self):
        with self.assertRaisesRegex(ValueError, 'alias_name'):
            validate_connector_payload(self.payload(alias_name='bad alias;'))
        with self.assertRaisesRegex(ValueError, 'ca_file'):
            validate_connector_payload(self.payload(ca_file='../private.key'))

    def test_protected_and_special_addresses_are_refused(self):
        connector = validate_connector_payload(self.payload())
        with self.assertRaisesRegex(FirewallError, 'protected_target'):
            validate_target_ip('192.0.2.9', connector)
        with self.assertRaisesRegex(FirewallError, 'protected_target'):
            validate_target_ip('127.0.0.1', connector)
        self.assertEqual(validate_target_ip('198.51.100.9', connector), '198.51.100.9')

    @patch('firewall_connector.socket.getaddrinfo')
    def test_api_destination_must_stay_in_allowlist(self, getaddrinfo):
        getaddrinfo.return_value = [(2, 1, 6, '', ('192.0.2.73', 0))]
        with patch.dict(os.environ, {'FIREWALL_ALLOWED_NETWORKS':'192.0.2.0/24'}):
            _assert_allowed_destination('pfsense.example.test')
        getaddrinfo.return_value = [(2, 1, 6, '', ('169.254.169.254', 0))]
        with patch.dict(os.environ, {'FIREWALL_ALLOWED_NETWORKS':'192.0.2.0/24'}):
            with self.assertRaisesRegex(FirewallError, 'firewall_destination_not_allowed'):
                _assert_allowed_destination('metadata.invalid')

    def test_block_updates_only_the_selected_alias_and_verifies(self):
        connector = validate_connector_payload(self.payload(protected_networks=['192.0.2.73/32']))
        before = {'id':4,'name':'CyberGov_Blocked','type':'host','address':[],'detail':[]}
        after = {'id':4,'name':'CyberGov_Blocked','type':'host','address':['198.51.100.9'],
                 'detail':['CyberGov 12345678']}
        with patch('firewall_connector._alias', side_effect=[before, after]), \
             patch('firewall_connector._api_request') as request:
            result = set_address_blocked(connector, 'api-key', '198.51.100.9', True,
                                         '12345678-aaaa-bbbb-cccc-123456789000')
        self.assertTrue(result['changed'])
        request.assert_called_once()
        body = request.call_args.kwargs['body']
        self.assertEqual(body['id'], 4)
        self.assertEqual(body['address'], ['198.51.100.9'])
        self.assertTrue(body['apply'])

    def test_unblock_refuses_entry_not_created_by_cybergov(self):
        connector = validate_connector_payload(self.payload(protected_networks=['192.0.2.73/32']))
        existing = {'id':4,'name':'CyberGov_Blocked','type':'host',
                    'address':['198.51.100.9'],'detail':['Entrada manual do administrador']}
        with patch('firewall_connector._alias', return_value=existing), \
             patch('firewall_connector._api_request') as request:
            with self.assertRaisesRegex(FirewallError, 'firewall_entry_not_managed'):
                set_address_blocked(connector, 'api-key', '198.51.100.9', False,
                                    '12345678-aaaa-bbbb-cccc-123456789000')
        request.assert_not_called()


if __name__ == '__main__':
    unittest.main()
