"""Normalize bounded Prometheus alerts for the CyberGov operational UI."""


ALERT_TITLES = {
    'ServicoIndisponivel': 'Serviço indisponível',
    'UsoElevadoDeCPU': 'Uso elevado de CPU',
    'APIErrosElevados': 'Taxa elevada de erros na API',
    'APILatenciaElevada': 'Latência elevada na API',
    'CertificadoTLSExpirando': 'Certificado TLS próximo do vencimento',
}


def _text(value, default='', limit=500):
    if value is None:
        return default
    normalized = ' '.join(str(value).split())
    return normalized[:limit] or default


def normalize_active_alerts(alerts, limit=50):
    """Return safe, user-facing details while preserving the full firing count."""
    firing = []
    for raw in alerts if isinstance(alerts, list) else []:
        if not isinstance(raw, dict) or raw.get('state') != 'firing':
            continue
        labels = raw.get('labels') if isinstance(raw.get('labels'), dict) else {}
        annotations = raw.get('annotations') if isinstance(raw.get('annotations'), dict) else {}
        name = _text(labels.get('alertname'), 'Alerta sem nome', 120)
        title = ALERT_TITLES.get(name, name)
        target = _text(
            labels.get('check_name') or labels.get('asset_name') or
            labels.get('instance') or labels.get('job'),
            'Alvo não identificado', 300,
        )
        firing.append({
            'name': name,
            'title': title,
            'severity': _text(labels.get('severity'), 'unknown', 30).lower(),
            'target': target,
            'summary': _text(annotations.get('summary'), title, 500),
            'description': _text(
                annotations.get('description'),
                f'A regra {title} permanece disparada.', 1000,
            ),
            'active_at': _text(raw.get('activeAt'), '', 80),
        })
    bounded_limit = max(1, min(int(limit), 100))
    return {
        'total': len(firing),
        'truncated': len(firing) > bounded_limit,
        'alerts': firing[:bounded_limit],
    }
