import os
import json
import sys
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'app'))
from wazuh_connector import (_connection_error, indexer_query, asset_findings,
    normalize_vulnerability, normalize_alert, network_asset_findings, manager_create_agent, manager_agent_key,
    manager_agent_status, WazuhError)


class FakeResponse:
    def __init__(self, value):
        self.value = value if isinstance(value, bytes) else value.encode()
    def __enter__(self): return self
    def __exit__(self, *unused): return False
    def read(self, limit=-1): return self.value[:limit] if limit >= 0 else self.value


class FakeOpener:
    def __init__(self, responses):
        self.responses = iter(responses)
        self.requests = []
    def open(self, request, timeout=None):
        self.requests.append(request)
        return FakeResponse(next(self.responses))


class WazuhConnectorTests(unittest.TestCase):
    def test_safe_connection_diagnostics(self):
        authentication = urllib.error.HTTPError('https://hidden', 401, 'denied', {}, None)
        self.assertEqual(str(_connection_error(authentication, 'fallback')), 'authentication_failed')
        authentication.close()
        refused = urllib.error.URLError(ConnectionRefusedError())
        self.assertEqual(str(_connection_error(refused, 'fallback')), 'connection_refused')

    def test_normalization(self):
        result = normalize_vulnerability({'_source': {'package': {'name': 'openssl', 'version': '1'},
            'vulnerability': {'id': 'CVE-2026-0001', 'severity': 'High'}}})
        self.assertEqual(result['cve'], 'CVE-2026-0001')
        self.assertEqual(result['package'], 'openssl')
        self.assertIn('não foi validada', result['recommendation'])

    def test_reject_insecure_or_embedded_credentials(self):
        for url in ('http://example:9200', 'https://user:password@example:9200', 'https://example:9200/path'):
            with self.subTest(url=url), patch.dict(os.environ, {'WAZUH_INDEXER_URL': url}):
                with self.assertRaises(WazuhError):
                    indexer_query('wazuh-alerts*', {})

    def test_requires_credentials(self):
        with patch.dict(os.environ, {'WAZUH_INDEXER_URL': 'https://example:9200', 'WAZUH_INDEXER_USER': '', 'WAZUH_INDEXER_PASSWORD': ''}):
            with self.assertRaises(WazuhError):
                indexer_query('wazuh-alerts*', {})

    def test_filter_by_agent_and_limit(self):
        with patch('wazuh_connector.indexer_query', side_effect=[
            {'hits': {'total': {'value': 101}, 'hits': []}}, {'hits': {'hits': []}}]) as query:
            result = asset_findings('007')
            self.assertTrue(result['truncated'])
            self.assertEqual(query.call_args_list[0].args[1]['query']['term']['agent.id'], '007')
            self.assertEqual(query.call_args_list[0].args[1]['aggs']['severity_counts']['terms']['field'],
                             'vulnerability.severity')
            self.assertEqual(query.call_args_list[1].args[1]['size'], 100)

    def test_authentication_events_are_classified_and_summarized(self):
        event = normalize_alert({'_source': {'timestamp':'2026-10-23T10:00:00Z',
            'rule': {'id':'5710', 'level':7, 'description':'sshd: Attempt to login using a non-existent user',
                     'groups':['authentication_failed','sshd']},
            'data': {'srcip':'203.0.113.8', 'srcuser':'root'}}})
        self.assertEqual(event['category'], 'authentication_failure')
        self.assertEqual(event['source_ip'], '203.0.113.8')
        self.assertEqual(event['user'], 'root')

    def test_pfsense_gui_success_is_classified_as_accepted_login(self):
        event = normalize_alert({'_source': {
            'timestamp':'2026-10-23T23:44:13Z',
            'rule': {'id':'100500', 'level':3,
                     'description':'php-fpm: Successful login for user',
                     'groups':['syslog']},
            'data': {'srcip':'10.0.0.20', 'srcuser':'admin'}}})
        self.assertEqual(event['category'], 'authentication_success')
        self.assertEqual(event['source_ip'], '10.0.0.20')
        self.assertEqual(event['user'], 'admin')

    def test_network_asset_filters_agentless_syslog_by_sender(self):
        response = {'hits': {'total': {'value': 1}, 'hits': [{'_source': {
            'timestamp':'2026-10-23T10:00:00Z', 'rule': {'level':5, 'description':'pfSense firewall block',
            'groups':['firewall']}, 'data': {'srcip':'198.51.100.9'}}}]}}
        with patch('wazuh_connector.indexer_query', return_value=response) as query:
            result = network_asset_findings('192.168.1.1')
        should = query.call_args.args[1]['query']['bool']['filter'][0]['bool']['should']
        self.assertIn({'term': {'location': '192.168.1.1'}}, should)
        self.assertFalse(result['vulnerability_coverage'])
        self.assertEqual(result['event_summary']['categories']['firewall'], 1)

    def test_severity_totals_use_full_index_aggregation(self):
        vulnerability_result = {
            'hits': {'total': {'value': 42}, 'hits': [{'_source': {
                'vulnerability': {'id': 'CVE-1', 'severity': 'High'},
                'package': {'name': 'openssl'}}}]},
            'aggregations': {'severity_counts': {'buckets': [
                {'key': 'Critical', 'doc_count': 4},
                {'key': 'high', 'doc_count': 13},
                {'key': 'Medium', 'doc_count': 20},
                {'key': 'Low', 'doc_count': 5},
            ]}},
        }
        with patch('wazuh_connector.indexer_query', side_effect=[
                vulnerability_result, {'hits': {'hits': []}}]):
            result = asset_findings('007')
        self.assertEqual(result['severity_counts'], {
            'Critical': 4, 'High': 13, 'Medium': 20, 'Low': 5, 'Unknown': 0})
        self.assertTrue(result['severity_counts_complete'])

    def test_missing_index_is_not_zero_findings(self):
        with patch('wazuh_connector.indexer_query', side_effect=WazuhError('missing_index')):
            with self.assertRaises(WazuhError):
                asset_findings('007')

    def test_indexer_http_404_is_missing_index(self):
        missing = urllib.error.HTTPError('https://hidden', 404, 'missing', {}, None)
        opener = type('MissingOpener', (), {'open': lambda self, request, timeout=None: (_ for _ in ()).throw(missing)})()
        environment = {'WAZUH_INDEXER_URL':'https://indexer:9200', 'WAZUH_INDEXER_USER':'reader',
                       'WAZUH_INDEXER_PASSWORD':'secret'}
        with patch.dict(os.environ, environment, clear=True), patch('wazuh_connector._ssl_context'), \
             patch('wazuh_connector.urllib.request.build_opener', return_value=opener):
            with self.assertRaisesRegex(WazuhError, 'missing_index'):
                indexer_query('wazuh-alerts*', {})
        missing.close()

    def test_manager_creates_agent_and_returns_specific_key(self):
        key = 'MDAxIGhvc3QgYW55IC' + 'a' * 70
        opener = FakeOpener(['jwt-token', json.dumps({'data': {'id':'001','key':key}})])
        environment = {'WAZUH_API_URL':'https://manager:55000','WAZUH_API_USER':'user',
                       'WAZUH_API_PASSWORD':'secret','WAZUH_MANAGER_ADDRESS':'manager'}
        with patch.dict(os.environ, environment, clear=True), patch('wazuh_connector._ssl_context'), \
             patch('wazuh_connector.urllib.request.build_opener', return_value=opener):
            result = manager_create_agent('cybergov-host')
        self.assertEqual(result['id'], '001')
        self.assertEqual(result['manager'], 'manager')

    def test_manager_create_accepts_affected_items_shape(self):
        key = 'MDAxIGhvc3QgYW55IC' + 'a' * 70
        response = {'data': {'affected_items': [{'id':'001','key':key}]}}
        opener = FakeOpener(['jwt-token', json.dumps(response)])
        environment = {'WAZUH_API_URL':'https://manager:55000','WAZUH_API_USER':'user',
                       'WAZUH_API_PASSWORD':'secret','WAZUH_MANAGER_ADDRESS':'manager'}
        with patch.dict(os.environ, environment, clear=True), patch('wazuh_connector._ssl_context'), \
             patch('wazuh_connector.urllib.request.build_opener', return_value=opener):
            result = manager_create_agent('cybergov-host')
        self.assertEqual(result['id'], '001')

    def test_manager_reuses_only_matching_bound_identity(self):
        import base64
        name = 'cybergov-abcd-host'
        key = base64.b64encode(f'007 {name} any {"a" * 64}'.encode()).decode()
        response = {'data': {'affected_items': [{'id':'007','key':key}]}}
        opener = FakeOpener(['jwt-token', json.dumps(response)])
        environment = {'WAZUH_API_URL':'https://manager:55000','WAZUH_API_USER':'user',
                       'WAZUH_API_PASSWORD':'secret','WAZUH_MANAGER_ADDRESS':'manager'}
        with patch.dict(os.environ, environment, clear=True), patch('wazuh_connector._ssl_context'), \
             patch('wazuh_connector.urllib.request.build_opener', return_value=opener):
            result = manager_agent_key('007', name)
        self.assertEqual(result['key'], key)

    def test_manager_reports_bound_agent_connection_state(self):
        response = {'data': {'affected_items': [{
            'id':'007', 'name':'cybergov-host', 'status':'active',
            'lastKeepAlive':'2026-10-06T22:00:00+00:00', 'version':'Wazuh v4.14.7',
            'os': {'name':'Ubuntu'},
        }]}}
        opener = FakeOpener(['jwt-token', json.dumps(response)])
        environment = {'WAZUH_API_URL':'https://manager:55000','WAZUH_API_USER':'user',
                       'WAZUH_API_PASSWORD':'secret'}
        with patch.dict(os.environ, environment, clear=True), patch('wazuh_connector._ssl_context'), \
             patch('wazuh_connector.urllib.request.build_opener', return_value=opener):
            result = manager_agent_status('007')
        self.assertEqual(result['status'], 'active')
        self.assertEqual(result['os'], 'Ubuntu')
        self.assertIn('agents_list=007', opener.requests[1].full_url)
        self.assertNotIn('select=', opener.requests[1].full_url)


if __name__ == '__main__':
    unittest.main()
