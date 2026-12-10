"""Small, deterministic multi-source correlation engine for CyberGov incidents."""
from collections import Counter


SEVERITY_WEIGHT = {'low': 1, 'medium': 2, 'high': 3, 'critical': 4}


def _severity(signals):
    weights = [SEVERITY_WEIGHT.get(item.get('severity'), 1) for item in signals]
    domains = {item.get('domain') for item in signals}
    high_count = sum(value >= 3 for value in weights)
    if 4 in weights or ('security' in domains and len(domains) >= 2 and high_count >= 2):
        return 'critical'
    if max(weights, default=1) >= 3 or len(domains) >= 2:
        return 'high'
    return 'medium'


def _confidence(signals):
    domains = {item.get('domain') for item in signals}
    if len(domains) >= 3 or len(signals) >= 4:
        return 'high'
    if len(domains) >= 2 or len(signals) >= 2:
        return 'medium'
    return 'low'


def correlate_signals(asset, signals):
    """Return incident hypotheses. A single ordinary metric never becomes an incident."""
    if not signals:
        return []
    security = [item for item in signals if item.get('domain') == 'security']
    operational = [item for item in signals if item.get('domain') != 'security']
    severe_security = [item for item in security if item.get('severity') in {'high', 'critical'}]
    mass_auth = [item for item in security if item.get('kind') in {'mass_auth_failure', 'possible_compromise'}]
    domains = {item.get('domain') for item in operational}
    sustained_outages = [item for item in operational if item.get('kind') == 'service_down_sustained']

    key = title = summary = recommendation = None
    selected = []
    if security and operational:
        key = 'security_operational_degradation'
        title = 'Atividade suspeita associada a degradação do ativo'
        selected = security[:20] + operational[:20]
        summary = ('Sinais de segurança e degradação operacional ocorreram na mesma janela. '
                   'A relação é uma hipótese de investigação e não confirma causalidade.')
        recommendation = ('Validar a linha do tempo, origem e usuário; comparar com mudanças autorizadas; '
                          'conter a origem somente após confirmar o impacto.')
    elif sustained_outages:
        # Keep the daily operational incident when the Prometheus alert changes state.
        key = 'multi_signal_degradation'
        title = 'Indisponibilidade confirmada do serviço'
        selected = (sustained_outages + [item for item in operational if item not in sustained_outages])[:30]
        summary = 'O serviço falhou em verificações sucessivas feitas pelo monitoramento externo.'
        recommendation = 'Verificar o serviço e a conectividade. Confirme a recuperação antes de resolver o incidente.'
    elif len(domains) >= 2:
        key = 'multi_signal_degradation'
        title = 'Degradação multissinal do ativo'
        selected = operational[:30]
        summary = ('Métricas de fontes operacionais diferentes ultrapassaram limites na mesma janela. '
                   'O incidente reúne os sinais para análise conjunta.')
        recommendation = ('Verificar capacidade, interfaces, disponibilidade e mudanças recentes antes de '
                          'reiniciar serviços ou alterar a rede.')
    elif mass_auth:
        key = 'mass_authentication_activity'
        title = 'Atividade de autenticação com risco elevado'
        selected = mass_auth[:20]
        summary = ('Falhas massivas ou acesso aceito após repetidas falhas foram observados. '
                   'O padrão exige validação do usuário e da origem.')
        recommendation = ('Confirmar a legitimidade do usuário, revisar a origem, encerrar sessões suspeitas '
                          'e aplicar bloqueio temporário somente após aprovação.')
    elif severe_security:
        key = 'critical_security_alert'
        title = 'Alerta de segurança grave no ativo'
        selected = severe_security[:20]
        summary = ('A engine de segurança registrou um alerta grave que requer triagem. '
                   'O alerta isolado ainda não prova comprometimento.')
        recommendation = ('Preservar evidências, validar o contexto do alerta e executar o playbook compatível.')
    else:
        return []

    counts = Counter(item.get('domain', 'unknown') for item in selected)
    return [{
        'rule_key': key,
        'title': title,
        'severity': _severity(selected),
        'confidence': _confidence(selected),
        'summary': summary,
        'recommendation': recommendation,
        'signals': selected,
        'signal_domains': dict(counts),
        'owner': asset.get('owner') or 'Não definido',
    }]
