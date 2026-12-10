"""Validation and delivery primitives for user-configured alert rules."""
import email.message
import ipaddress
import re
import smtplib
import ssl


class TriggerError(RuntimeError):
    """Stable, non-secret error code suitable for API and audit records."""


CONDITIONS = {
    'authentication_failures': {
        'label': 'Falhas de login', 'unit': 'tentativas', 'source': 'Wazuh',
        'minimum': 1, 'maximum': 100,
    },
    'service_failures': {
        'label': 'Falhas de disponibilidade', 'unit': 'falhas', 'source': 'Prometheus',
        'minimum': 1, 'maximum': 1000,
    },
    'latency_ms': {
        'label': 'Latência', 'unit': 'ms', 'source': 'Prometheus',
        'minimum': 1, 'maximum': 60000,
    },
    'cpu_percent': {
        'label': 'Uso de CPU', 'unit': '%', 'source': 'Agente CyberGov',
        'minimum': 1, 'maximum': 100,
    },
    'memory_percent': {
        'label': 'Uso de memória', 'unit': '%', 'source': 'Agente CyberGov',
        'minimum': 1, 'maximum': 100,
    },
    'disk_percent': {
        'label': 'Uso de disco', 'unit': '%', 'source': 'Agente CyberGov',
        'minimum': 1, 'maximum': 100,
    },
    'agent_offline_minutes': {
        'label': 'Agente sem comunicação', 'unit': 'minutos', 'source': 'Agente CyberGov',
        'minimum': 1, 'maximum': 1440,
    },
}

WINDOWS = {5, 10, 15, 30, 60}
SECURITIES = {'starttls', 'ssl'}
SEVERITIES = {'low', 'medium', 'high', 'critical'}
EMAIL_RE = re.compile(r'^[A-Za-z0-9.!#$%&\'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$')


def _clean(value, field, minimum=1, maximum=255):
    text = str(value or '').strip()
    if not minimum <= len(text) <= maximum or any(char in text for char in '\x00\r\n'):
        raise ValueError(field)
    return text


def _hostname(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        pass
    labels = value.rstrip('.').split('.')
    return bool(labels) and len(value) <= 253 and all(
        label and len(label) <= 63
        and re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?', label)
        for label in labels
    )


def _email(value, field):
    address = _clean(value, field, 3, 254)
    if not EMAIL_RE.fullmatch(address):
        raise ValueError(field)
    return address


def validate_channel_payload(payload):
    name = _clean(payload.get('name'), 'name', 2, 80)
    recipient = _email(payload.get('recipient_email'), 'recipient_email')
    sender = _email(payload.get('sender_email'), 'sender_email')
    host = _clean(payload.get('smtp_host'), 'smtp_host', 1, 253)
    if '://' in host or not _hostname(host):
        raise ValueError('smtp_host')
    try:
        port = int(payload.get('smtp_port'))
    except (TypeError, ValueError):
        raise ValueError('smtp_port') from None
    if not 1 <= port <= 65535:
        raise ValueError('smtp_port')
    security = str(payload.get('security', '')).strip().lower()
    if security not in SECURITIES:
        raise ValueError('security')
    username = str(payload.get('smtp_username') or '').strip()
    if len(username) > 254 or any(char in username for char in '\x00\r\n'):
        raise ValueError('smtp_username')
    return {
        'name': name, 'recipient_email': recipient, 'sender_email': sender,
        'smtp_host': host, 'smtp_port': port, 'security': security,
        'smtp_username': username,
        'enabled': payload.get('enabled') in {True, 1, '1', 'true', 'on'},
    }


def validate_trigger_payload(payload):
    name = _clean(payload.get('name'), 'name', 2, 100)
    condition = str(payload.get('condition_type', '')).strip()
    if condition not in CONDITIONS:
        raise ValueError('condition_type')
    definition = CONDITIONS[condition]
    try:
        threshold = float(payload.get('threshold'))
        window = int(payload.get('window_minutes'))
        cooldown = int(payload.get('cooldown_minutes'))
    except (TypeError, ValueError):
        raise ValueError('numeric_fields') from None
    if not definition['minimum'] <= threshold <= definition['maximum']:
        raise ValueError('threshold')
    if window not in WINDOWS:
        raise ValueError('window_minutes')
    if not 5 <= cooldown <= 1440:
        raise ValueError('cooldown_minutes')
    severity = str(payload.get('severity', 'high')).strip().lower()
    if severity not in SEVERITIES:
        raise ValueError('severity')
    try:
        asset_id = str(payload.get('asset_id') or '')
        channel_id = str(payload.get('channel_id') or '')
        import uuid
        uuid.UUID(asset_id)
        uuid.UUID(channel_id)
    except (ValueError, TypeError, AttributeError):
        raise ValueError('reference') from None
    return {
        'name': name, 'asset_id': asset_id, 'channel_id': channel_id,
        'condition_type': condition, 'threshold': threshold,
        'window_minutes': window, 'cooldown_minutes': cooldown,
        'severity': severity,
        'enabled': payload.get('enabled') in {True, 1, '1', 'true', 'on'},
    }


def condition_catalog():
    return [{'key': key, **value} for key, value in CONDITIONS.items()]


def build_message(rule, asset, observed_value, occurred_at):
    definition = CONDITIONS[rule['condition_type']]
    value = f'{observed_value:g}' if isinstance(observed_value, (int, float)) else str(observed_value)
    threshold = f"{float(rule['threshold']):g}"
    subject = f"[CyberGov] {rule['name']} — {asset['name']}"
    severity = {'low':'Baixa','medium':'Média','high':'Alta','critical':'Crítica'}.get(
        rule['severity'], rule['severity'])
    body = (
        f"O CyberGov disparou uma regra de alerta.\n\n"
        f"Regra: {rule['name']}\n"
        f"Ativo: {asset['name']}\n"
        f"Condição: {definition['label']}\n"
        f"Valor observado: {value} {definition['unit']}\n"
        f"Limite configurado: {threshold} {definition['unit']}\n"
        f"Janela analisada: {rule['window_minutes']} minutos\n"
        f"Criticidade: {severity}\n"
        f"Horário: {occurred_at}\n\n"
        "Acesse o CyberGov para investigar o ativo e as evidências relacionadas."
    )
    return subject, body


def send_email(channel, password, subject, body, timeout=10):
    message = email.message.EmailMessage()
    message['Subject'] = _clean(subject, 'subject', 1, 200)
    message['From'] = _email(channel['sender_email'], 'sender_email')
    message['To'] = _email(channel['recipient_email'], 'recipient_email')
    message.set_content(str(body)[:20000])
    context = ssl.create_default_context()
    try:
        if channel['security'] == 'ssl':
            client = smtplib.SMTP_SSL(channel['smtp_host'], int(channel['smtp_port']),
                                      timeout=timeout, context=context)
        else:
            client = smtplib.SMTP(channel['smtp_host'], int(channel['smtp_port']), timeout=timeout)
        with client:
            if channel['security'] == 'starttls':
                client.ehlo()
                client.starttls(context=context)
                client.ehlo()
            if channel.get('smtp_username'):
                if not password:
                    raise TriggerError('smtp_password_missing')
                client.login(channel['smtp_username'], password)
            client.send_message(message)
    except TriggerError:
        raise
    except smtplib.SMTPAuthenticationError:
        raise TriggerError('smtp_authentication_failed') from None
    except ssl.SSLError:
        raise TriggerError('smtp_tls_failed') from None
    except (OSError, smtplib.SMTPException):
        raise TriggerError('smtp_delivery_failed') from None
    return True
