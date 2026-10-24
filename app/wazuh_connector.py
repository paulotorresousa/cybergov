"""Read-only Wazuh Indexer adapter; TLS and endpoint controlled by server config."""
import base64
import json
import os
import ssl
import socket
import urllib.parse
import urllib.error
import urllib.request


class WazuhError(Exception):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def _connection_error(error, fallback):
    """Return a bounded diagnostic code without leaking endpoint or credentials."""
    if isinstance(error, urllib.error.HTTPError):
        if error.code in (401, 403):
            return WazuhError('authentication_failed')
        if error.code in (502, 503, 504):
            return WazuhError('service_starting_or_unavailable')
        return WazuhError('unexpected_http_status')
    reason = error.reason if isinstance(error, urllib.error.URLError) else error
    if isinstance(reason, ssl.SSLCertVerificationError):
        return WazuhError('tls_verification_failed')
    if isinstance(reason, ssl.SSLError):
        return WazuhError('tls_failed')
    if isinstance(reason, socket.gaierror):
        return WazuhError('dns_failed')
    if isinstance(reason, ConnectionRefusedError):
        return WazuhError('connection_refused')
    if isinstance(reason, TimeoutError):
        return WazuhError('connection_timeout')
    return WazuhError(fallback)


def _https_endpoint(variable, allow_path=False):
    base = os.environ.get(variable, '').rstrip('/')
    parsed = urllib.parse.urlparse(base)
    if (parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password
            or parsed.query or parsed.fragment or (parsed.path and not allow_path)):
        raise WazuhError('configure_https')
    return base


def _ssl_context(variable='WAZUH_CA_FILE'):
    try:
        return ssl.create_default_context(cafile=os.environ.get(variable) or None)
    except (OSError, ssl.SSLError):
        raise WazuhError('configure_ca') from None


def _bounded_json(response, limit=1024 * 1024):
    raw = response.read(limit + 1)
    if len(raw) > limit:
        raise WazuhError('response_limit')
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        raise WazuhError('invalid_response') from None


def _agent_identity(result):
    """Accept the direct and affected_items shapes used by Wazuh agent APIs."""
    data = result.get('data', {}) if isinstance(result, dict) else {}
    if not isinstance(data, dict):
        raise WazuhError('invalid_agent_response')
    if data.get('id') is not None or data.get('key') is not None:
        return data
    items = data.get('affected_items', [])
    if isinstance(items, list) and len(items) == 1 and isinstance(items[0], dict):
        return items[0]
    raise WazuhError('invalid_agent_response')


def manager_create_agent(name):
    """Create one Wazuh agent and return its id/key without exposing API credentials."""
    if not name or len(name) > 128 or any(character not in 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_. ' for character in name):
        raise WazuhError('invalid_agent_name')
    base = _https_endpoint('WAZUH_API_URL')
    user = os.environ.get('WAZUH_API_USER', '')
    password = os.environ.get('WAZUH_API_PASSWORD', '')
    manager = os.environ.get('WAZUH_MANAGER_ADDRESS', '').strip()
    if not user or not password or not manager or len(manager) > 253:
        raise WazuhError('configure_manager')
    context = _ssl_context('WAZUH_API_CA_FILE')
    credential = base64.b64encode(f'{user}:{password}'.encode()).decode()
    opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=context))
    login = urllib.request.Request(base + '/security/user/authenticate?raw=true',
        headers={'Authorization': 'Basic ' + credential}, method='POST')
    try:
        with opener.open(login, timeout=5) as response:
            token = response.read(16385).decode().strip()
        if not token or len(token) > 16384:
            raise WazuhError('invalid_token')
        create = urllib.request.Request(base + '/agents', data=json.dumps({'name': name, 'ip': 'any'}).encode(),
            headers={'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'}, method='POST')
        with opener.open(create, timeout=8) as response:
            result = _bounded_json(response)
        data = _agent_identity(result)
        agent_id, key = str(data.get('id', '')), str(data.get('key', ''))
        if not agent_id.isdigit() or not 3 <= len(agent_id) <= 8 or len(key) < 64:
            raise WazuhError('invalid_agent_response')
        return {'id': agent_id, 'key': key, 'manager': manager, 'name': name}
    except WazuhError:
        raise
    except Exception as error:
        raise _connection_error(error, 'manager_unavailable') from None


def manager_agent_key(agent_id, expected_name):
    """Retrieve the key for an already-bound agent to make installation retryable."""
    if not str(agent_id).isdigit() or not 3 <= len(str(agent_id)) <= 8:
        raise WazuhError('invalid_agent_id')
    base = _https_endpoint('WAZUH_API_URL')
    user = os.environ.get('WAZUH_API_USER', '')
    password = os.environ.get('WAZUH_API_PASSWORD', '')
    manager = os.environ.get('WAZUH_MANAGER_ADDRESS', '').strip()
    if not user or not password or not manager:
        raise WazuhError('configure_manager')
    context = _ssl_context('WAZUH_API_CA_FILE')
    credential = base64.b64encode(f'{user}:{password}'.encode()).decode()
    opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=context))
    login = urllib.request.Request(base + '/security/user/authenticate?raw=true',
        headers={'Authorization': 'Basic ' + credential}, method='POST')
    try:
        with opener.open(login, timeout=5) as response:
            token = response.read(16385).decode().strip()
        request = urllib.request.Request(base + f'/agents/{agent_id}/key',
            headers={'Authorization': 'Bearer ' + token}, method='GET')
        with opener.open(request, timeout=8) as response:
            result = _bounded_json(response)
        item = _agent_identity(result)
        key = str(item.get('key', ''))
        if str(item.get('id', '')) != str(agent_id) or len(key) < 64:
            raise WazuhError('invalid_agent_response')
        try:
            decoded = base64.b64decode(key, validate=True).decode().split(' ')
        except (ValueError, UnicodeError):
            raise WazuhError('invalid_agent_response') from None
        if len(decoded) != 4 or decoded[0] != str(agent_id) or decoded[1] != expected_name:
            raise WazuhError('identity_mismatch')
        return {'id': str(agent_id), 'key': key, 'manager': manager, 'name': expected_name}
    except WazuhError:
        raise
    except Exception as error:
        raise _connection_error(error, 'manager_unavailable') from None


def manager_agent_status(agent_id):
    """Return the Manager's connection state for one already-bound agent."""
    if not str(agent_id).isdigit() or not 3 <= len(str(agent_id)) <= 8:
        raise WazuhError('invalid_agent_id')
    base = _https_endpoint('WAZUH_API_URL')
    user = os.environ.get('WAZUH_API_USER', '')
    password = os.environ.get('WAZUH_API_PASSWORD', '')
    if not user or not password:
        raise WazuhError('configure_manager')
    context = _ssl_context('WAZUH_API_CA_FILE')
    credential = base64.b64encode(f'{user}:{password}'.encode()).decode()
    opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=context))
    try:
        login = urllib.request.Request(base + '/security/user/authenticate?raw=true',
            headers={'Authorization': 'Basic ' + credential}, method='POST')
        with opener.open(login, timeout=5) as response:
            token = response.read(16385).decode().strip()
        # The Manager returns the fields required below in the regular agent
        # representation.  Avoid a comma-separated ``select`` value here:
        # Wazuh treats ``select`` as a repeatable query parameter and rejects
        # the combined value on some versions with HTTP 400.
        query = urllib.parse.urlencode({'agents_list': str(agent_id)})
        request = urllib.request.Request(base + '/agents?' + query,
            headers={'Authorization': 'Bearer ' + token}, method='GET')
        with opener.open(request, timeout=8) as response:
            result = _bounded_json(response)
        item = _agent_identity(result)
        if str(item.get('id', '')) != str(agent_id):
            raise WazuhError('identity_mismatch')
        os_data = item.get('os') if isinstance(item.get('os'), dict) else {}
        return {
            'id': str(agent_id),
            'name': str(item.get('name', '')),
            'status': str(item.get('status', 'unknown')).lower(),
            'last_keepalive': item.get('lastKeepAlive') or item.get('last_keepalive'),
            'version': str(item.get('version', '')),
            'os': str(os_data.get('name', '')),
        }
    except WazuhError:
        raise
    except Exception as error:
        raise _connection_error(error, 'manager_unavailable') from None


def manager_status():
    base = _https_endpoint('WAZUH_API_URL')
    user = os.environ.get('WAZUH_API_USER', '')
    password = os.environ.get('WAZUH_API_PASSWORD', '')
    if not user or not password:
        raise WazuhError('configure_manager')
    context = _ssl_context('WAZUH_API_CA_FILE')
    credential = base64.b64encode(f'{user}:{password}'.encode()).decode()
    opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=context))
    try:
        login = urllib.request.Request(base + '/security/user/authenticate?raw=true',
            headers={'Authorization': 'Basic ' + credential}, method='POST')
        with opener.open(login, timeout=5) as response:
            token = response.read(16385).decode().strip()
        status = urllib.request.Request(base + '/', headers={'Authorization': 'Bearer ' + token}, method='GET')
        with opener.open(status, timeout=5) as response:
            result = _bounded_json(response)
        version = str(result.get('data', {}).get('api_version', ''))
        if not version:
            raise WazuhError('invalid_response')
        return {'available': True, 'version': version}
    except WazuhError:
        raise
    except Exception as error:
        raise _connection_error(error, 'manager_unavailable') from None


def indexer_status():
    base = _https_endpoint('WAZUH_INDEXER_URL')
    user = os.environ.get('WAZUH_INDEXER_USER', '')
    password = os.environ.get('WAZUH_INDEXER_PASSWORD', '')
    if not user or not password:
        raise WazuhError('configure_credentials')
    context = _ssl_context()
    credential = base64.b64encode(f'{user}:{password}'.encode()).decode()
    request = urllib.request.Request(base + '/_cluster/health',
        headers={'Authorization': 'Basic ' + credential}, method='GET')
    try:
        opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=context))
        with opener.open(request, timeout=5) as response:
            result = _bounded_json(response)
        status = str(result.get('status', ''))
        if status not in {'green', 'yellow', 'red'}:
            raise WazuhError('invalid_response')
        return {'available': True, 'status': status}
    except WazuhError:
        raise
    except Exception as error:
        raise _connection_error(error, 'connection_or_index_unavailable') from None


def indexer_query(index, body):
    base = _https_endpoint('WAZUH_INDEXER_URL')
    user = os.environ.get('WAZUH_INDEXER_USER', '')
    password = os.environ.get('WAZUH_INDEXER_PASSWORD', '')
    if not user or not password:
        raise WazuhError('configure_credentials')
    context = _ssl_context()
    credential = base64.b64encode(f'{user}:{password}'.encode()).decode()
    request = urllib.request.Request(base + '/' + index + '/_search', data=json.dumps(body).encode(),
                                     headers={'Authorization': 'Basic ' + credential, 'Content-Type': 'application/json'}, method='POST')
    try:
        opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=context))
        with opener.open(request, timeout=5) as response:
            raw = response.read(4 * 1024 * 1024 + 1)
        if len(raw) > 4 * 1024 * 1024:
            raise WazuhError('response_limit')
        result = json.loads(raw)
        if result.get('timed_out') or result.get('_shards', {}).get('failed', 0):
            raise WazuhError('partial_result')
        return result
    except WazuhError:
        raise
    except urllib.error.HTTPError as error:
        if error.code == 404:
            raise WazuhError('missing_index') from None
        raise _connection_error(error, 'connection_or_index_unavailable') from None
    except Exception as error:
        raise _connection_error(error, 'connection_or_index_unavailable') from None


def normalize_vulnerability(hit):
    source = hit.get('_source', {})
    vulnerability = source.get('vulnerability', {})
    package = source.get('package', {})
    return {'cve': vulnerability.get('id', 'Não informado'),
            'severity': vulnerability.get('severity', 'Unknown'),
            'package': package.get('name', 'Não informado'),
            'version': package.get('version', 'Não informado'),
            'description': vulnerability.get('description', ''),
            'detected_at': vulnerability.get('detected_at'),
            'status': vulnerability.get('status', 'Não informado'),
            'reference': vulnerability.get('reference', ''),
             'recommendation': 'Consultar o aviso do fabricante e aplicar a atualização compatível. A versão corrigida não foi validada pelo CyberGov.'}


def normalize_severity(value):
    names = {'critical': 'Critical', 'high': 'High', 'medium': 'Medium', 'low': 'Low'}
    return names.get(str(value or '').strip().lower(), 'Unknown')


def normalize_alert(hit):
    """Translate one Wazuh alert into a bounded, UI-oriented security event."""
    source = hit.get('_source', {}) if isinstance(hit, dict) else {}
    rule = source.get('rule', {}) if isinstance(source.get('rule'), dict) else {}
    data = source.get('data', {}) if isinstance(source.get('data'), dict) else {}
    groups = [str(value).lower() for value in rule.get('groups', []) if value]
    description = str(rule.get('description', '') or 'Evento sem descrição')[:500]
    searchable = ' '.join(groups + [description.lower()])
    if any(value in searchable for value in ('authentication_failed', 'authentication failure',
                                               'invalid user', 'failed password', 'login failed')):
        category = 'authentication_failure'
    elif any(value in searchable for value in ('authentication_success', 'accepted password',
                                                 'login success', 'successful login',
                                                 'user authentication success',
                                                 'authentication succeeded')):
        category = 'authentication_success'
    elif any(value in searchable for value in ('firewall', 'filterlog', 'packet filter', 'pf_block')):
        category = 'firewall'
    elif any(value in searchable for value in ('ids', 'intrusion', 'attack', 'exploit', 'malware')):
        category = 'intrusion'
    elif any(value in searchable for value in ('configuration', 'policy', 'sca')):
        category = 'configuration'
    else:
        category = 'other'
    return {
        'timestamp': source.get('timestamp'),
        'level': rule.get('level'),
        'rule_id': str(rule.get('id', '')),
        'description': description,
        'category': category,
        'source_ip': data.get('srcip') or data.get('src_ip') or data.get('source_ip'),
        'destination_ip': data.get('dstip') or data.get('dst_ip') or data.get('destination_ip'),
        'source_port': data.get('srcport') or data.get('src_port'),
        'destination_port': data.get('dstport') or data.get('dst_port'),
        'user': data.get('srcuser') or data.get('dstuser') or data.get('user'),
        'action': data.get('action'),
    }


def summarize_alerts(alerts):
    categories = {
        'authentication_failure': 0, 'authentication_success': 0,
        'firewall': 0, 'intrusion': 0, 'configuration': 0, 'other': 0,
    }
    sources = {}
    for alert in alerts:
        category = alert.get('category', 'other')
        categories[category if category in categories else 'other'] += 1
        source_ip = alert.get('source_ip')
        if source_ip:
            sources[str(source_ip)] = sources.get(str(source_ip), 0) + 1
    top_sources = [{'ip': ip, 'count': count} for ip, count in
                   sorted(sources.items(), key=lambda item: (-item[1], item[0]))[:5]]
    return {'total': len(alerts), 'categories': categories, 'top_sources': top_sources}


def _alert_results(query, size=100):
    result = indexer_query('wazuh-alerts*', {
        'size': size, 'track_total_hits': True,
        'sort': [{'timestamp': 'desc'}],
        'query': {'bool': {'filter': [query, {'range': {'timestamp': {'gte': 'now-24h'}}}]}}
    })
    alerts = [normalize_alert(hit) for hit in result.get('hits', {}).get('hits', [])]
    total = result.get('hits', {}).get('total', 0)
    count = total.get('value', 0) if isinstance(total, dict) else int(total or 0)
    return {'events_total': count, 'events_truncated': count > size,
            'event_summary': summarize_alerts(alerts), 'alerts': alerts}


def network_asset_findings(source):
    """Read agentless Syslog alerts for a firewall/network device by its sender address."""
    if not source or len(source) > 253:
        raise WazuhError('invalid_security_source')
    # Wazuh remote-syslog events normally carry the sender in ``location``.
    # Other common decoded fields are included so the query survives decoder changes.
    query = {'bool': {'minimum_should_match': 1, 'should': [
        {'term': {'location': source}},
        {'term': {'predecoder.hostname': source}},
        {'term': {'data.srcip': source}},
    ]}}
    result = _alert_results(query)
    result.update({'vulnerability_coverage': False, 'vulnerabilities_total': None,
                   'truncated': False, 'severity_counts': {}, 'severity_counts_complete': False,
                   'vulnerabilities': []})
    return result


def asset_findings(agent_id):
    query = {'term': {'agent.id': agent_id}}
    vulnerabilities = indexer_query('wazuh-states-vulnerabilities*', {
        'size': 100, 'track_total_hits': True, 'query': query,
        'aggs': {'severity_counts': {'terms': {
            'field': 'vulnerability.severity', 'size': 10}}}})
    alert_results = _alert_results(query)
    total = vulnerabilities['hits']['total']
    count = total['value'] if isinstance(total, dict) else total
    buckets = vulnerabilities.get('aggregations', {}).get('severity_counts', {}).get('buckets', [])
    severity_counts = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0, 'Unknown': 0}
    for bucket in buckets:
        severity = normalize_severity(bucket.get('key'))
        severity_counts[severity] += int(bucket.get('doc_count', 0))
    if not buckets:
        for hit in vulnerabilities['hits']['hits']:
            severity_counts[normalize_severity(
                hit.get('_source', {}).get('vulnerability', {}).get('severity'))] += 1
    return {'vulnerability_coverage': True, 'vulnerabilities_total': count, 'truncated': count > 100,
            'severity_counts': severity_counts,
            'severity_counts_complete': bool(buckets) or count == 0,
            'vulnerabilities': [normalize_vulnerability(hit) for hit in vulnerabilities['hits']['hits']],
            **alert_results}
