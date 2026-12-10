"""Read-only Wazuh Indexer adapter; TLS and endpoint controlled by server config."""
import base64
import json
import os
import re
import ssl
import socket
import urllib.parse
import urllib.error
import urllib.request
from secret_store import read_secret, SecretError


class WazuhError(Exception):
    pass


def _credential(name):
    try:
        return read_secret(name, required=False)
    except SecretError:
        raise WazuhError('configure_credentials') from None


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
    password = _credential('wazuh_api_password')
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
    password = _credential('wazuh_api_password')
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
    password = _credential('wazuh_api_password')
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
    password = _credential('wazuh_api_password')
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
    password = _credential('wazuh_indexer_password')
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
    password = _credential('wazuh_indexer_password')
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


def _bounded_text(value, default='', limit=1000):
    if value is None or isinstance(value, (dict, list, tuple)):
        return default
    normalized = ' '.join(str(value).split())
    return normalized[:limit] or default


def _reference_urls(*values):
    references = []
    for value in values:
        items = value if isinstance(value, (list, tuple)) else str(value or '').split(',')
        for item in items:
            candidate = str(item or '').strip()
            if not candidate or len(candidate) > 1000:
                continue
            parsed = urllib.parse.urlsplit(candidate)
            if parsed.scheme not in {'http', 'https'} or not parsed.netloc:
                continue
            if candidate not in references:
                references.append(candidate)
            if len(references) >= 5:
                return references
    return references


def _upgrade_guidance(condition, package_name):
    strict = re.match(r'^package\s+less\s+than\s+(.+)$', condition, re.IGNORECASE)
    inclusive = re.match(r'^package\s+less\s+(?:or\s+)?equal\s+than\s+(.+)$', condition,
                         re.IGNORECASE)
    if strict:
        threshold = _bounded_text(strict.group(1), limit=120)
        return f'Atualizar {package_name} para {threshold} ou superior, se disponibilizado pelo fornecedor.'
    if inclusive:
        threshold = _bounded_text(inclusive.group(1), limit=120)
        return f'Atualizar {package_name} para uma versão superior a {threshold}, se disponibilizada pelo fornecedor.'
    if condition:
        return (f'Atualizar {package_name} até que a versão instalada deixe de corresponder à condição '
                f'vulnerável informada pela fonte: {condition}.')
    return (f'Consultar o aviso do fornecedor de {package_name} e aplicar uma versão corrigida compatível; '
            'a versão mínima segura não foi informada pela fonte.')


def _mitigation_plan(vulnerability, package, condition):
    name = _bounded_text(package.get('name'), 'o componente afetado', 160)
    version = _bounded_text(package.get('version'), 'não informada', 160)
    severity = str(vulnerability.get('severity') or '').lower()
    under_evaluation = vulnerability.get('under_evaluation') is True
    source_recommendation = _bounded_text(
        vulnerability.get('remediation') or vulnerability.get('recommendation'), '', 1000)
    upgrade = _upgrade_guidance(condition, name)
    priority = ('Imediata' if severity == 'critical' else 'Alta' if severity == 'high'
                else 'Planejada' if severity in {'medium', 'low'} else 'A classificar')
    recommendation = source_recommendation or upgrade
    if under_evaluation:
        recommendation = (f'Confirmar a aplicabilidade com o fornecedor antes de alterar {name}; '
                          'o registro ainda está sob avaliação na fonte de inteligência.')
    steps = [
        f'Confirmar se {name} {version} está instalado, em uso e exposto no contexto deste servidor.',
        recommendation,
        ('Testar a atualização em homologação, revisar dependências e manter um procedimento de reversão '
         'antes da mudança em produção.'),
        ('Se não houver correção compatível, reduzir a exposição do serviço, desabilitar a função vulnerável '
         'ou aplicar controles compensatórios documentados.'),
    ]
    validation = [
        f'Confirmar no inventário do sistema a nova versão de {name}.',
        'Aguardar uma nova sincronização do inventário do agente Wazuh.',
        'Consultar novamente o ativo e verificar se a ocorrência da CVE deixou o inventário atual.',
        'Validar disponibilidade, logs e funções críticas após a mudança.',
    ]
    return {'priority': priority, 'recommendation': recommendation,
            'steps': steps, 'validation': validation, 'under_evaluation': under_evaluation}


def normalize_vulnerability(hit):
    source = hit.get('_source', {}) if isinstance(hit, dict) else {}
    vulnerability = source.get('vulnerability', {}) if isinstance(source.get('vulnerability'), dict) else {}
    package = source.get('package', {}) if isinstance(source.get('package'), dict) else {}
    scanner = vulnerability.get('scanner', {}) if isinstance(vulnerability.get('scanner'), dict) else {}
    score = vulnerability.get('score', {}) if isinstance(vulnerability.get('score'), dict) else {}
    cve = _bounded_text(vulnerability.get('id'), 'Não informado', 80)
    package_name = _bounded_text(package.get('name'), 'Não informado', 160)
    version = _bounded_text(package.get('version'), 'Não informado', 160)
    condition = _bounded_text(scanner.get('condition'), '', 300)
    description = _bounded_text(
        vulnerability.get('description') or vulnerability.get('title'), '', 2000)
    if not description:
        description = (f'O Wazuh correlacionou {package_name} {version} com {cve}' +
                       (f' porque a versão corresponde a: {condition}.' if condition else '.') +
                       ' Confirme a aplicabilidade no contexto do ativo antes de tratar como explorável.')
    plan = _mitigation_plan(vulnerability, package, condition)
    references = _reference_urls(vulnerability.get('reference'), scanner.get('reference'))
    return {
        'cve': cve,
        'severity': _bounded_text(vulnerability.get('severity'), 'Unknown', 30),
        'package': package_name,
        'version': version,
        'package_type': _bounded_text(package.get('type'), 'Não informado', 40),
        'architecture': _bounded_text(package.get('architecture'), 'Não informada', 80),
        'description': description,
        'detected_at': _bounded_text(vulnerability.get('detected_at'), '', 80) or None,
        'published_at': _bounded_text(vulnerability.get('published_at'), '', 80) or None,
        'status': _bounded_text(vulnerability.get('status'), 'Detectada no inventário atual', 80),
        'condition': condition or 'Condição não informada pela fonte',
        'cvss_score': score.get('base') if isinstance(score.get('base'), (int, float)) else None,
        'cvss_version': _bounded_text(score.get('version'), '', 20) or None,
        'intelligence_source': _bounded_text(scanner.get('source'), 'Wazuh CTI', 120),
        'references': references,
        'reference': references[0] if references else '',
        'recommendation': plan['recommendation'],
        'mitigation_priority': plan['priority'],
        'mitigation_steps': plan['steps'],
        'validation_steps': plan['validation'],
        'under_evaluation': plan['under_evaluation'],
    }


def normalize_severity(value):
    names = {'critical': 'Critical', 'high': 'High', 'medium': 'Medium', 'low': 'Low'}
    return names.get(str(value or '').strip().lower(), 'Unknown')


def normalize_alert(hit):
    """Translate one Wazuh alert into a bounded, UI-oriented security event."""
    source = hit.get('_source', {}) if isinstance(hit, dict) else {}
    rule = source.get('rule', {}) if isinstance(source.get('rule'), dict) else {}
    data = source.get('data', {}) if isinstance(source.get('data'), dict) else {}
    win = data.get('win', {}) if isinstance(data.get('win'), dict) else {}
    win_event = win.get('eventdata', {}) if isinstance(win.get('eventdata'), dict) else {}
    syscheck = source.get('syscheck', {}) if isinstance(source.get('syscheck'), dict) else {}
    audit = syscheck.get('audit', {}) if isinstance(syscheck.get('audit'), dict) else {}
    audit_process = audit.get('process', {}) if isinstance(audit.get('process'), dict) else {}
    audit_user = audit.get('user', {}) if isinstance(audit.get('user'), dict) else {}
    groups = [str(value).lower() for value in rule.get('groups', []) if value]
    description = str(rule.get('description', '') or 'Evento sem descrição')[:500]
    searchable = ' '.join(groups + [description.lower()])
    if any(value in searchable for value in ('syscheck', 'file_integrity', 'fim',
                                               'file added', 'file deleted', 'file modified')):
        category = 'file_integrity'
    elif any(value in searchable for value in ('authentication_failed', 'authentication failure',
                                               'invalid user', 'failed password', 'login failed',
                                               'logon failure', 'failed logon')):
        category = 'authentication_failure'
    elif any(value in searchable for value in ('authentication_success', 'accepted password',
                                                 'login success', 'successful login',
                                                 'logon success', 'successful logon',
                                                 'user authentication success',
                                                 'authentication succeeded')):
        category = 'authentication_success'
    elif any(value in searchable for value in ('firewall', 'filterlog', 'packet filter', 'pf_block')):
        category = 'firewall'
    elif any(value in searchable for value in ('ids', 'intrusion', 'attack', 'exploit', 'malware')):
        category = 'intrusion'
    elif any(value in searchable for value in ('configuration', 'policy', 'sca')):
        category = 'configuration'
    elif any(value in searchable for value in ('sudo', 'privilege', 'user account', 'group account')):
        category = 'privilege'
    elif any(value in searchable for value in ('systemd', 'service started', 'service stopped',
                                                 'service failed')):
        category = 'service'
    else:
        category = 'other'
    return {
        'event_id': str(hit.get('_id', '')),
        'timestamp': source.get('timestamp'),
        'level': rule.get('level'),
        'rule_id': str(rule.get('id', '')),
        'description': description,
        'category': category,
        'source_ip': (data.get('srcip') or data.get('src_ip') or data.get('source_ip')
                      or win_event.get('ipAddress') or win_event.get('sourceNetworkAddress')),
        'destination_ip': data.get('dstip') or data.get('dst_ip') or data.get('destination_ip'),
        'source_port': data.get('srcport') or data.get('src_port'),
        'destination_port': data.get('dstport') or data.get('dst_port'),
        'user': (data.get('srcuser') or data.get('dstuser') or data.get('user')
                 or win_event.get('targetUserName') or win_event.get('subjectUserName')
                 or audit_user.get('name') or audit_user.get('id')),
        'action': data.get('action'),
        'file_path': syscheck.get('path'),
        'change_type': syscheck.get('event'),
        'process': audit_process.get('name') or audit_process.get('path'),
        'location': source.get('location'),
        'agent_name': (source.get('agent', {}).get('name')
                       if isinstance(source.get('agent'), dict) else None),
    }


def summarize_alerts(alerts):
    categories = {
        'authentication_failure': 0, 'authentication_success': 0,
        'firewall': 0, 'file_integrity': 0, 'intrusion': 0,
        'configuration': 0, 'privilege': 0, 'service': 0, 'other': 0,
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


def _alert_results(query, size=100, since='now-24h'):
    short_window = re.fullmatch(r'now-(5|10|15|30|60)m', str(since))
    if not short_window and since not in {'now-1h', 'now-24h', 'now-7d', 'now-30d'}:
        raise WazuhError('invalid_event_period')
    result = indexer_query('wazuh-alerts*', {
        'size': size, 'track_total_hits': True,
        'sort': [{'timestamp': 'desc'}],
        'query': {'bool': {'filter': [query, {'range': {'timestamp': {'gte': since}}}]}}
    })
    alerts = [normalize_alert(hit) for hit in result.get('hits', {}).get('hits', [])]
    total = result.get('hits', {}).get('total', 0)
    count = total.get('value', 0) if isinstance(total, dict) else int(total or 0)
    return {'events_total': count, 'events_truncated': count > size,
            'event_summary': summarize_alerts(alerts), 'alerts': alerts}


def identity_authentication_events(window_minutes, size=1000):
    """Return a complete, bounded authentication sample for the identity worker.

    The worker fails closed when the matching event set exceeds ``size``.  The
    query requires a decoded user field; events without an unambiguous identity
    are intentionally ineligible for account actions.
    """
    try:
        minutes = int(window_minutes)
    except (TypeError, ValueError):
        raise WazuhError('invalid_event_period') from None
    if not 5 <= minutes <= 60 or not 1 <= int(size) <= 2000:
        raise WazuhError('invalid_event_period')
    user_fields = [
        'data.srcuser', 'data.dstuser', 'data.user',
        'data.win.eventdata.targetUserName', 'data.win.eventdata.subjectUserName',
    ]
    result = indexer_query('wazuh-alerts*', {
        'size': int(size), 'track_total_hits': True, 'sort': [{'timestamp': 'desc'}],
        'query': {'bool': {
            'filter': [{'range': {'timestamp': {'gte': f'now-{minutes}m'}}}],
            'minimum_should_match': 1,
            'should': [{'exists': {'field': field}} for field in user_fields],
        }},
    })
    total = result.get('hits', {}).get('total', 0)
    count = total.get('value', 0) if isinstance(total, dict) else int(total or 0)
    alerts = [normalize_alert(hit) for hit in result.get('hits', {}).get('hits', [])]
    alerts = [item for item in alerts
              if item.get('user') and item.get('category') in {
                  'authentication_failure', 'authentication_success'}]
    return {'events_total': count, 'events_truncated': count > int(size), 'alerts': alerts}


def network_asset_findings(source, since='now-24h'):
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
    result = _alert_results(query, since=since)
    result.update({'vulnerability_coverage': False, 'vulnerabilities_total': None,
                   'truncated': False, 'severity_counts': {}, 'severity_counts_complete': False,
                   'vulnerabilities': []})
    return result


def asset_alerts(agent_id, since='now-24h'):
    """Read only recent alerts for one Wazuh agent without querying CVE indices."""
    if not str(agent_id).isdigit() or not 3 <= len(str(agent_id)) <= 8:
        raise WazuhError('invalid_agent_id')
    return _alert_results({'term': {'agent.id': str(agent_id)}}, since=since)


def asset_vulnerability_page(agent_id, severity, after=None, size=25):
    """Page through unique CVEs for one asset and severity.

    The state index contains one document per affected package/version.  The
    dashboard counters intentionally count unique CVE identifiers, so this
    endpoint uses a composite aggregation with the same identity instead of
    pretending that the first occurrence hits are the complete CVE list.
    """
    agent_id = str(agent_id)
    if not agent_id.isdigit() or not 3 <= len(agent_id) <= 8:
        raise WazuhError('invalid_agent_id')
    canonical = normalize_severity(severity)
    if canonical == 'Unknown' and str(severity).strip().lower() not in {'unknown', 'não informada', 'nao informada'}:
        raise WazuhError('invalid_severity')
    try:
        page_size = int(size)
    except (TypeError, ValueError):
        raise WazuhError('invalid_page_size') from None
    if not 1 <= page_size <= 50:
        raise WazuhError('invalid_page_size')
    if after is not None:
        after = str(after).strip()
        if not after or len(after) > 120 or not re.fullmatch(r'[A-Za-z0-9._:-]+', after):
            raise WazuhError('invalid_page_cursor')

    known_variants = [
        value for name in ('Critical', 'High', 'Medium', 'Low')
        for value in (name, name.lower(), name.upper())
    ]
    filters = [{'term': {'agent.id': agent_id}}]
    if canonical == 'Unknown':
        query = {'bool': {'filter': filters,
                          'must_not': [{'terms': {'vulnerability.severity': known_variants}}]}}
    else:
        query = {'bool': {'filter': filters + [{'terms': {
            'vulnerability.severity': [canonical, canonical.lower(), canonical.upper()]}}]}}
    composite = {
        'size': page_size + 1,
        'sources': [{'cve': {'terms': {'field': 'vulnerability.id'}}}],
    }
    if after:
        composite['after'] = {'cve': after}
    result = indexer_query('wazuh-states-vulnerabilities*', {
        'size': 0,
        'query': query,
        'aggs': {
            'unique_cves': {'cardinality': {
                'field': 'vulnerability.id', 'precision_threshold': 40000}},
            'findings': {
                'composite': composite,
                'aggs': {'representative': {'top_hits': {
                    'size': 1,
                    'sort': [{'vulnerability.detected_at': 'desc'}],
                }}},
            },
        },
    })
    aggregations = result.get('aggregations', {})
    buckets = aggregations.get('findings', {}).get('buckets', [])
    has_more = len(buckets) > page_size
    visible = buckets[:page_size]
    findings = []
    for bucket in visible:
        hits = bucket.get('representative', {}).get('hits', {}).get('hits', [])
        if hits:
            findings.append(normalize_vulnerability(hits[0]))
    total = int(aggregations.get('unique_cves', {}).get('value', len(findings)))
    next_after = visible[-1].get('key', {}).get('cve') if has_more and visible else None
    return {
        'vulnerabilities': findings,
        'total': total,
        'has_more': has_more,
        'next_after': next_after,
        'page_size': page_size,
        'counting_method': 'unique_cve',
    }


def asset_findings(agent_id):
    # This state index is Wazuh's current vulnerability inventory. In Wazuh
    # 4.14 its documents may omit vulnerability.status entirely; Active/Solved
    # belongs to event documents. Filtering the state index by that absent field
    # would incorrectly hide real current findings.
    query = {'term': {'agent.id': str(agent_id)}}
    vulnerabilities = indexer_query('wazuh-states-vulnerabilities*', {
        'size': 100, 'track_total_hits': True, 'query': query,
        'sort': [{'vulnerability.detected_at': 'desc'}],
        'aggs': {
            'unique_cves': {'cardinality': {
                'field': 'vulnerability.id', 'precision_threshold': 40000}},
            'affected_packages': {'cardinality': {
                'field': 'package.name', 'precision_threshold': 40000}},
            'severity_counts': {'terms': {
                'field': 'vulnerability.severity', 'size': 10},
                'aggs': {'unique_cves': {'cardinality': {
                    'field': 'vulnerability.id', 'precision_threshold': 40000}}}},
        }})
    alert_results = _alert_results({'term': {'agent.id': str(agent_id)}})
    total = vulnerabilities['hits']['total']
    occurrences = total['value'] if isinstance(total, dict) else total
    aggregations = vulnerabilities.get('aggregations', {})
    unique = aggregations.get('unique_cves', {}).get('value', occurrences)
    affected_packages = aggregations.get('affected_packages', {}).get('value')
    buckets = aggregations.get('severity_counts', {}).get('buckets', [])
    severity_counts = {'Critical': 0, 'High': 0, 'Medium': 0, 'Low': 0, 'Unknown': 0}
    for bucket in buckets:
        severity = normalize_severity(bucket.get('key'))
        severity_counts[severity] += int(bucket.get('unique_cves', {}).get('value', bucket.get('doc_count', 0)))
    if not buckets:
        for hit in vulnerabilities['hits']['hits']:
            severity_counts[normalize_severity(
                hit.get('_source', {}).get('vulnerability', {}).get('severity'))] += 1
    normalized, seen = [], set()
    for hit in vulnerabilities['hits']['hits']:
        finding = normalize_vulnerability(hit)
        identity = (finding['cve'], finding['package'], finding['version'])
        if identity not in seen:
            seen.add(identity)
            normalized.append(finding)
    return {'vulnerability_coverage': True, 'vulnerabilities_total': int(unique),
            'vulnerability_occurrences_total': int(occurrences),
            'affected_packages_total': int(affected_packages) if affected_packages is not None else None,
            'vulnerability_status': 'Current inventory',
            'vulnerability_status_source': 'wazuh-states-vulnerabilities',
            'truncated': occurrences > 100,
            'severity_counts': severity_counts,
            'severity_counts_complete': bool(buckets) or occurrences == 0,
            'vulnerabilities': normalized,
            **alert_results}
