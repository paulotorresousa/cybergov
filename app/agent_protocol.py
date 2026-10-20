import math


def validate_snapshot(payload):
    if not isinstance(payload, dict):
        raise ValueError('Payload inválido.')
    metrics = payload.get('metrics')
    if not isinstance(metrics, dict):
        raise ValueError('Métricas obrigatórias.')
    normalized = {}
    for key in ('cpu_percent', 'memory_percent', 'disk_percent'):
        value = metrics.get(key)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not 0 <= value <= 100:
            raise ValueError(f'Métrica inválida: {key}')
        normalized[key] = round(value, 2)
    inventory = payload.get('inventory', {})
    if not isinstance(inventory, dict):
        raise ValueError('Inventário inválido.')
    return {
        'metrics': normalized,
        'inventory': {key: str(inventory.get(key, ''))[:160] for key in ('hostname', 'kernel', 'os', 'architecture')},
        'agent_version': str(payload.get('agent_version', ''))[:30],
    }
