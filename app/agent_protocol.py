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
    optional_metrics = {
        'uptime_seconds': (0, 10 ** 10),
        'load_1m': (0, 10 ** 6), 'load_5m': (0, 10 ** 6), 'load_15m': (0, 10 ** 6),
        'network_rx_bytes': (0, 10 ** 20), 'network_tx_bytes': (0, 10 ** 20),
    }
    for key, (minimum, maximum) in optional_metrics.items():
        if key not in metrics:
            continue
        value = metrics[key]
        if (isinstance(value, bool) or not isinstance(value, (int, float))
                or not math.isfinite(value) or not minimum <= value <= maximum):
            raise ValueError(f'Métrica inválida: {key}')
        normalized[key] = round(value, 2)
    inventory = payload.get('inventory', {})
    if not isinstance(inventory, dict):
        raise ValueError('Inventário inválido.')
    partitions = payload.get('partitions', [])
    if not isinstance(partitions, list) or len(partitions) > 32:
        raise ValueError('Partições inválidas.')
    clean_partitions = []
    for partition in partitions:
        if not isinstance(partition, dict):
            raise ValueError('Partição inválida.')
        percent = partition.get('percent')
        if (isinstance(percent, bool) or not isinstance(percent, (int, float))
                or not math.isfinite(percent) or not 0 <= percent <= 100):
            raise ValueError('Ocupação de partição inválida.')
        clean_partitions.append({'mount': str(partition.get('mount', ''))[:160],
                                 'filesystem': str(partition.get('filesystem', ''))[:80],
                                 'percent': round(percent, 2)})
    states = {}
    for field in ('services', 'processes'):
        values = payload.get(field, [])
        if not isinstance(values, list) or len(values) > 32:
            raise ValueError(f'{field} inválidos.')
        clean = []
        for value in values:
            if not isinstance(value, dict):
                raise ValueError(f'{field} inválido.')
            clean.append({'name': str(value.get('name', ''))[:120],
                          'state': str(value.get('state', 'unknown'))[:30]})
        states[field] = clean
    return {
        'metrics': normalized,
        'inventory': {key: str(inventory.get(key, ''))[:160] for key in ('hostname', 'kernel', 'os', 'architecture')},
        'agent_version': str(payload.get('agent_version', ''))[:30],
        'partitions': clean_partitions,
        'services': states['services'],
        'processes': states['processes'],
    }
