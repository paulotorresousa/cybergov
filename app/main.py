import os
import time
import json
import hashlib
import hmac
import threading
import uuid
import secrets
import urllib.parse
import urllib.request

import psycopg
from flask import Flask, jsonify, request
from prometheus_client import Counter, Histogram, Gauge, generate_latest, CONTENT_TYPE_LATEST
from agent_protocol import validate_snapshot
from wazuh_connector import (asset_findings, network_asset_findings, indexer_status, manager_agent_status,
                             manager_create_agent, manager_agent_key, manager_status,
                             WazuhError)

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 65536
AGENT_RESOURCE = Gauge('cybergov_agent_resource_percent', 'Recursos reportados pelo agente', ['asset_id', 'resource'])
AGENT_LAST_SEEN = Gauge('cybergov_agent_last_seen_timestamp_seconds', 'Ultimo heartbeat recebido', ['asset_id'])

REQUESTS = Counter(
    "cybergov_http_requests_total",
    "Total de requisicoes HTTP recebidas pela API",
    ["method", "endpoint", "status"],
)
LATENCY = Histogram(
    "cybergov_http_request_duration_seconds",
    "Duracao das requisicoes HTTP da API",
    ["endpoint"],
)
assets_lock = threading.Lock()
assets_initialized = False


def database_ok():
    with psycopg.connect(
        host=os.environ["PGHOST"],
        port=os.environ.get("PGPORT", "5432"),
        dbname=os.environ["PGDATABASE"],
        user=os.environ["PGUSER"],
        password=os.environ["PGPASSWORD"],
        connect_timeout=3,
    ) as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
            return cursor.fetchone()[0] == 1


def prometheus_query(expression):
    base_url = os.environ.get("PROMETHEUS_URL", "http://prometheus:9090")
    query = urllib.parse.urlencode({"query": expression})
    with urllib.request.urlopen(f"{base_url}/api/v1/query?{query}", timeout=4) as response:
        payload = json.load(response)
    if payload.get("status") != "success":
        raise RuntimeError("Prometheus retornou uma consulta sem sucesso")
    return payload["data"]["result"]


def prometheus_query_range(expression, start, end, step):
    base_url = os.environ.get("PROMETHEUS_URL", "http://prometheus:9090")
    query = urllib.parse.urlencode({
        "query": expression, "start": int(start), "end": int(end), "step": int(step),
    })
    with urllib.request.urlopen(f"{base_url}/api/v1/query_range?{query}", timeout=6) as response:
        payload = json.load(response)
    if payload.get("status") != "success":
        raise RuntimeError("Prometheus retornou uma consulta histórica sem sucesso")
    return payload["data"]["result"]


def scalar(expression, default=0.0):
    result = prometheus_query(expression)
    if not result:
        return default
    return float(result[0]["value"][1])


def database_connection():
    return psycopg.connect(
        host=os.environ["PGHOST"], port=os.environ.get("PGPORT", "5432"),
        dbname=os.environ["PGDATABASE"], user=os.environ["PGUSER"],
        password=os.environ["PGPASSWORD"], connect_timeout=3,
    )


def ensure_assets():
    global assets_initialized
    if assets_initialized:
        return
    with assets_lock:
        if assets_initialized:
            return
        with database_connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS monitored_assets (
                        id UUID PRIMARY KEY,
                        name VARCHAR(80) NOT NULL,
                        asset_type VARCHAR(30) NOT NULL,
                        target VARCHAR(300) NOT NULL UNIQUE,
                        monitor_profile VARCHAR(20) NOT NULL,
                        protection_profile VARCHAR(20) NOT NULL DEFAULT 'basic',
                        agent_status VARCHAR(20) NOT NULL DEFAULT 'not_required',
                        criticality VARCHAR(20) NOT NULL,
                        owner VARCHAR(80) NOT NULL,
                        active BOOLEAN NOT NULL DEFAULT TRUE,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                    )
                """)
                cursor.execute("ALTER TABLE monitored_assets ADD COLUMN IF NOT EXISTS protection_profile VARCHAR(20) NOT NULL DEFAULT 'basic'")
                cursor.execute("ALTER TABLE monitored_assets ADD COLUMN IF NOT EXISTS agent_status VARCHAR(20) NOT NULL DEFAULT 'not_required'")
                cursor.execute("ALTER TABLE monitored_assets ADD COLUMN IF NOT EXISTS agent_token_hash TEXT")
                cursor.execute("ALTER TABLE monitored_assets ADD COLUMN IF NOT EXISTS agent_last_seen TIMESTAMPTZ")
                cursor.execute("ALTER TABLE monitored_assets ADD COLUMN IF NOT EXISTS agent_snapshot JSONB")
                cursor.execute("ALTER TABLE monitored_assets ADD COLUMN IF NOT EXISTS wazuh_agent_id VARCHAR(16)")
                cursor.execute("ALTER TABLE monitored_assets ADD COLUMN IF NOT EXISTS enrollment_token_hash TEXT")
                cursor.execute("ALTER TABLE monitored_assets ADD COLUMN IF NOT EXISTS enrollment_expires_at TIMESTAMPTZ")
                cursor.execute("ALTER TABLE monitored_assets ADD COLUMN IF NOT EXISTS enrollment_used_at TIMESTAMPTZ")
                cursor.execute("ALTER TABLE monitored_assets ADD COLUMN IF NOT EXISTS snmp_enabled BOOLEAN NOT NULL DEFAULT FALSE")
                cursor.execute("ALTER TABLE monitored_assets ADD COLUMN IF NOT EXISTS snmp_module VARCHAR(40) NOT NULL DEFAULT 'if_mib'")
                cursor.execute("ALTER TABLE monitored_assets ADD COLUMN IF NOT EXISTS snmp_auth_profile VARCHAR(40) NOT NULL DEFAULT 'public_v2'")
                cursor.execute("CREATE UNIQUE INDEX IF NOT EXISTS monitored_assets_wazuh_id ON monitored_assets(wazuh_agent_id) WHERE wazuh_agent_id IS NOT NULL")
                cursor.execute("SELECT count(*) FROM monitored_assets")
                if cursor.fetchone()[0] == 0:
                    cursor.executemany(
                        "INSERT INTO monitored_assets (id,name,asset_type,target,monitor_profile,criticality,owner) VALUES (%s,%s,%s,%s,%s,%s,%s)",
                        [
                            (uuid.uuid4(), "Portal acadêmico", "web", "http://portal/", "http", "high", "Aplicações"),
                            (uuid.uuid4(), "API acadêmica", "api", "http://api:8000/health", "http", "critical", "Aplicações"),
                        ],
                    )
            connection.commit()
        sync_asset_targets()
        assets_initialized = True


def sync_asset_targets():
    targets_directory = os.environ.get("TARGETS_DIRECTORY", "/app/targets")
    os.makedirs(targets_directory, exist_ok=True)
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT id,name,asset_type,target,monitor_profile,criticality,snmp_enabled,snmp_module,snmp_auth_profile FROM monitored_assets WHERE active ORDER BY name")
            rows = cursor.fetchall()
    blackbox_payload = []
    snmp_payload = []
    for asset_id, name, asset_type, target, profile, criticality, snmp_enabled, snmp_module, snmp_auth in rows:
        if snmp_enabled:
            snmp_payload.append({
                "targets": [target],
                "labels": {
                    "asset_id": str(asset_id), "asset_name": name,
                    "asset_type": asset_type, "criticality": criticality,
                    "module": snmp_module, "auth": snmp_auth,
                },
            })
        if profile in {"agent", "syslog"}:
            continue
        blackbox_payload.append({
            "targets": [target],
            "labels": {
                "asset_id": str(asset_id), "asset_name": name,
                "asset_type": asset_type, "criticality": criticality,
                "module": "http_2xx" if profile == "http" else "tcp_connect",
            },
        })
    for filename, payload in (("blackbox.json", blackbox_payload), ("snmp.json", snmp_payload)):
        temporary = os.path.join(targets_directory, f"{filename}.tmp")
        destination = os.path.join(targets_directory, filename)
        with open(temporary, "w", encoding="utf-8") as target_file:
            json.dump(payload, target_file, ensure_ascii=False, indent=2)
        os.replace(temporary, destination)


def admin_authorized():
    configured = os.environ.get("CYBERGOV_ADMIN_TOKEN", "")
    supplied = request.headers.get("X-Admin-Token", "")
    return bool(configured) and hmac.compare_digest(configured, supplied)


def clear_agent_metrics(asset_id):
    for resource in ('cpu_percent', 'memory_percent', 'disk_percent'):
        try:
            AGENT_RESOURCE.remove(str(asset_id), resource)
        except KeyError:
            pass
    try:
        AGENT_LAST_SEEN.remove(str(asset_id))
    except KeyError:
        pass


def validate_asset(payload):
    name = str(payload.get("name", "")).strip()
    asset_type = str(payload.get("asset_type", "")).strip().lower()
    target = str(payload.get("target", "")).strip()
    profile = str(payload.get("monitor_profile", "")).strip().lower()
    protection = str(payload.get("protection_profile", "basic")).strip().lower()
    criticality = str(payload.get("criticality", "")).strip().lower()
    owner = str(payload.get("owner", "")).strip()
    snmp_enabled = payload.get("snmp_enabled") in {True, "true", "on", "1", 1}
    if not 2 <= len(name) <= 80 or not 2 <= len(owner) <= 80:
        raise ValueError("Nome e responsável são obrigatórios.")
    if asset_type not in {"web", "api", "server", "database", "iot", "network", "other"}:
        raise ValueError("Tipo de ativo inválido.")
    if profile not in {"http", "tcp", "agent", "syslog"}:
        raise ValueError("Perfil de monitoramento inválido.")
    if protection not in {"basic", "server", "network", "web", "iot", "complete"}:
        raise ValueError("Perfil de proteção inválido.")
    if criticality not in {"low", "medium", "high", "critical"}:
        raise ValueError("Criticidade inválida.")
    if profile == "http":
        parsed = urllib.parse.urlparse(target)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError("Informe uma URL HTTP/HTTPS sem credenciais.")
    elif profile in {"agent", "syslog"}:
        import ipaddress
        try:
            ipaddress.ip_address(target)
        except ValueError:
            if profile == "syslog":
                raise ValueError("Informe o IP de origem do pfSense, sem porta ou URL.")
            if not target or len(target) > 253 or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-" for c in target) or not all(label and len(label) <= 63 and not label.startswith('-') and not label.endswith('-') for label in target.split('.')):
                kind = "equipamento" if profile == "syslog" else "servidor"
                raise ValueError(f"Informe somente o IP ou hostname do {kind}, sem porta ou URL.")
        if profile == "syslog" and asset_type != "network":
            raise ValueError("A coleta Syslog deve ser usada com um ativo do tipo Rede / Firewall.")
    else:
        parsed = urllib.parse.urlparse(f"tcp://{target}")
        try:
            valid_port = 1 <= (parsed.port or 0) <= 65535
        except ValueError:
            valid_port = False
        if not parsed.hostname or not valid_port:
            raise ValueError("Informe o destino TCP como host:porta.")
    if snmp_enabled and asset_type not in {"network", "iot", "server"}:
        raise ValueError("SNMP está disponível para ativos de rede, IoT e servidores compatíveis.")
    if snmp_enabled and profile not in {"syslog", "agent"}:
        raise ValueError("Use SNMP como coleta complementar de um equipamento ou servidor cadastrado.")
    return name, asset_type, target, profile, protection, criticality, owner, snmp_enabled


@app.before_request
def start_timer():
    request.started_at = time.perf_counter()


@app.after_request
def record_request(response):
    endpoint = request.path
    elapsed = time.perf_counter() - request.started_at
    REQUESTS.labels(request.method, endpoint, str(response.status_code)).inc()
    LATENCY.labels(endpoint).observe(elapsed)
    if ('/agent-token' in endpoint or '/enrollment' in endpoint or endpoint == '/agent/enroll'
            or endpoint.startswith('/security/')):
        response.headers['Cache-Control'] = 'no-store'
    return response


@app.get("/health")
def health():
    try:
        healthy = database_ok()
    except Exception:
        healthy = False
    status = 200 if healthy else 503
    return jsonify(service="api", database="up" if healthy else "down", status="up" if healthy else "degraded"), status


@app.get("/academic/summary")
def academic_summary():
    return jsonify(active_students=1284, active_courses=42, classes_today=86, environment="simulated")


@app.get("/assets")
def list_assets():
    ensure_assets()
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT id,name,asset_type,target,monitor_profile,protection_profile,agent_status,criticality,owner,active,created_at,agent_last_seen,agent_snapshot,agent_token_hash IS NOT NULL,wazuh_agent_id IS NOT NULL,snmp_enabled,snmp_module FROM monitored_assets ORDER BY created_at")
            rows = cursor.fetchall()
    return jsonify([{
        "id": str(row[0]), "name": row[1], "asset_type": row[2], "target": row[3],
        "monitor_profile": row[4], "protection_profile": row[5], "agent_status": row[6],
        "criticality": row[7], "owner": row[8], "active": row[9], "created_at": row[10].isoformat(),
        "agent_last_seen": row[11].isoformat() if row[11] else None,
        "agent_snapshot": row[12],
        "agent_state": ('online' if row[11] and time.time() - row[11].timestamp() < 60 else 'offline') if row[13] and row[11] else ('pending' if row[13] else 'not_connected'),
        "security_state": 'linked' if row[14] or row[4] == 'syslog' else 'not_connected',
        "snmp_enabled": row[15], "snmp_module": row[16],
    } for row in rows])


@app.post("/assets")
def create_asset():
    if not admin_authorized():
        return jsonify(error="unauthorized", message="Token administrativo inválido."), 401
    try:
        values = validate_asset(request.get_json(silent=True) or {})
        asset_id = uuid.uuid4()
        name, asset_type, target, profile, protection, criticality, owner, snmp_enabled = values
        agent_status = "pending" if protection in {"server", "iot", "complete"} else "not_required"
        with database_connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    "INSERT INTO monitored_assets (id,name,asset_type,target,monitor_profile,protection_profile,agent_status,criticality,owner,snmp_enabled) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                    (asset_id, name, asset_type, target, profile, protection, agent_status, criticality, owner, snmp_enabled),
                )
            connection.commit()
        sync_asset_targets()
        return jsonify(id=str(asset_id), message="Ativo adicionado e enviado para monitoramento."), 201
    except ValueError as exc:
        return jsonify(error="invalid_asset", message=str(exc)), 400
    except psycopg.errors.UniqueViolation:
        return jsonify(error="duplicate_target", message="Este destino já está cadastrado."), 409


@app.delete("/assets/<asset_id>")
def delete_asset(asset_id):
    if not admin_authorized():
        return jsonify(error="unauthorized", message="Token administrativo inválido."), 401
    try:
        parsed_id = uuid.UUID(asset_id)
    except ValueError:
        return jsonify(error="invalid_id", message="Identificador inválido."), 400
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("DELETE FROM monitored_assets WHERE id = %s RETURNING name", (parsed_id,))
            deleted = cursor.fetchone()
        connection.commit()
    if not deleted:
        return jsonify(error="not_found", message="Ativo não encontrado."), 404
    sync_asset_targets()
    clear_agent_metrics(parsed_id)
    return jsonify(message=f"Ativo {deleted[0]} removido do monitoramento.")


@app.post('/assets/<uuid:asset_id>/snmp')
def configure_asset_snmp(asset_id):
    if not admin_authorized():
        return jsonify(message='Token administrativo inválido.'), 401
    enabled = (request.get_json(silent=True) or {}).get('enabled') is True
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("""UPDATE monitored_assets SET snmp_enabled=%s
                WHERE id=%s AND active AND asset_type IN ('network','iot','server')
                RETURNING name""", (enabled, asset_id))
            asset = cursor.fetchone()
        connection.commit()
    if not asset:
        return jsonify(message='Ativo compatível não encontrado.'), 404
    sync_asset_targets()
    state = 'habilitada' if enabled else 'desabilitada'
    return jsonify(message=f'Coleta SNMP {state} para {asset[0]}.')


@app.post('/assets/<uuid:asset_id>/agent-token')
def issue_agent_token(asset_id):
    if not admin_authorized():
        return jsonify(message='Token administrativo inválido.'), 401
    ensure_assets()
    token = secrets.token_urlsafe(32)
    digest = hashlib.sha256(token.encode()).hexdigest()
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("UPDATE monitored_assets SET agent_token_hash=%s,agent_status='pending',agent_last_seen=NULL,agent_snapshot=NULL WHERE id=%s AND active RETURNING id", (digest, asset_id))
            found = cursor.fetchone()
    if not found:
        return jsonify(message='Ativo não encontrado.'), 404
    clear_agent_metrics(asset_id)
    return jsonify(asset_id=str(asset_id), token=token, message='Salve esta credencial agora. A anterior foi revogada.')


@app.post('/assets/<uuid:asset_id>/enrollment')
def issue_enrollment(asset_id):
    """Issue a short-lived, one-use bootstrap credential for unified installation."""
    if not admin_authorized():
        return jsonify(message='Token administrativo inválido.'), 401
    ensure_assets()
    token = secrets.token_urlsafe(32)
    digest = hashlib.sha256(token.encode()).hexdigest()
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("""UPDATE monitored_assets
                SET enrollment_token_hash=%s, enrollment_expires_at=NOW()+INTERVAL '15 minutes',
                    enrollment_used_at=NULL, agent_status='pending'
                WHERE id=%s AND active AND monitor_profile='agent' RETURNING id""", (digest, asset_id))
            found = cursor.fetchone()
    if not found:
        return jsonify(message='Servidor ativo não encontrado ou não usa coleta por agente.'), 404
    return jsonify(asset_id=str(asset_id), token=token, expires_in_seconds=900,
                   message='Instalação autorizada por 15 minutos e para um único uso.')


def _bootstrap_authorization():
    header = request.headers.get('Authorization', '')
    if not header.startswith('Bearer ') or not 20 <= len(header[7:]) <= 200:
        raise ValueError('credential')
    return hashlib.sha256(header[7:].encode()).hexdigest()


@app.post('/agent/enroll')
def unified_agent_enrollment():
    """Atomically bind telemetry and Wazuh identities to one CyberGov asset."""
    ensure_assets()
    try:
        digest = _bootstrap_authorization()
        payload = request.get_json(silent=True) or {}
        asset_id = uuid.UUID(str(payload.get('asset_id', '')))
        hostname = str(payload.get('hostname', '')).strip().lower()
        labels = hostname.split('.')
        if (not 1 <= len(hostname) <= 253
                or any(not label or len(label) > 63 or label.startswith('-') or label.endswith('-')
                       or any(c not in 'abcdefghijklmnopqrstuvwxyz0123456789-' for c in label)
                       for label in labels)):
            raise ValueError('hostname')
    except (ValueError, TypeError):
        return jsonify(message='Solicitação de instalação inválida.'), 400
    telemetry_token = secrets.token_urlsafe(32)
    telemetry_digest = hashlib.sha256(telemetry_token.encode()).hexdigest()
    try:
        with database_connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute("""SELECT name,wazuh_agent_id FROM monitored_assets
                    WHERE id=%s AND active AND enrollment_token_hash=%s
                      AND enrollment_used_at IS NULL AND enrollment_expires_at > NOW()
                    FOR UPDATE""", (asset_id, digest))
                row = cursor.fetchone()
                if not row:
                    return jsonify(message='Autorização expirada, utilizada ou inválida.'), 401
                wazuh_name = f'cybergov-{str(asset_id)[:8]}-{hostname}'[:128]
                security = (manager_agent_key(row[1], wazuh_name) if row[1]
                            else manager_create_agent(wazuh_name))
                cursor.execute("""UPDATE monitored_assets SET
                    agent_token_hash=%s, agent_status='pending', agent_last_seen=NULL, agent_snapshot=NULL,
                    wazuh_agent_id=%s, enrollment_used_at=NOW(), enrollment_token_hash=NULL,
                    enrollment_expires_at=NULL WHERE id=%s""",
                    (telemetry_digest, security['id'], asset_id))
    except psycopg.errors.UniqueViolation:
        return jsonify(message='Identidade de segurança já associada a outro ativo.'), 409
    except WazuhError as error:
        # WazuhError carries only bounded diagnostic codes produced by the
        # connector.  Reporting that code makes enrollment failures actionable
        # without exposing credentials, endpoints or response bodies.
        reason = str(error)
        app.logger.warning('Enrollment indisponível: reason=%s', reason)
        return jsonify(
            message='A engine de segurança ainda não está disponível para matrícula.',
            reason=reason,
        ), 503
    clear_agent_metrics(asset_id)
    return jsonify(asset_id=str(asset_id), telemetry_token=telemetry_token,
                   security={'agent_id': security['id'], 'agent_key': security['key'],
                             'manager': security['manager'], 'agent_name': security['name']},
                   message='Servidor matriculado para infraestrutura e segurança.')


@app.delete('/assets/<uuid:asset_id>/agent-token')
def revoke_agent_token(asset_id):
    if not admin_authorized():
        return jsonify(message='Token administrativo inválido.'), 401
    ensure_assets()
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("UPDATE monitored_assets SET agent_token_hash=NULL,agent_status='pending',agent_last_seen=NULL,agent_snapshot=NULL WHERE id=%s RETURNING id", (asset_id,))
            found = cursor.fetchone()
    if not found:
        return jsonify(message='Ativo não encontrado.'), 404
    clear_agent_metrics(asset_id)
    return jsonify(message='Credencial do agente revogada.')


@app.post('/agent/heartbeat')
def agent_heartbeat():
    ensure_assets()
    header = request.headers.get('Authorization', '')
    if not header.startswith('Bearer ') or not 20 <= len(header[7:]) <= 200:
        return jsonify(message='Agente não autorizado.'), 401
    digest = hashlib.sha256(header[7:].encode()).hexdigest()
    try:
        payload = request.get_json(silent=True) or {}
        asset_id = uuid.UUID(str(payload.get('asset_id', '')))
        snapshot = validate_snapshot(payload)
    except (ValueError, TypeError):
        return jsonify(message='Telemetria inválida.'), 400
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("UPDATE monitored_assets SET agent_last_seen=NOW(),agent_status='connected',agent_snapshot=%s::jsonb WHERE id=%s AND agent_token_hash=%s AND active RETURNING id", (json.dumps(snapshot), asset_id, digest))
            found = cursor.fetchone()
    if not found:
        return jsonify(message='Agente não autorizado.'), 401
    for resource, value in snapshot['metrics'].items():
        AGENT_RESOURCE.labels(str(asset_id), resource).set(value)
    AGENT_LAST_SEEN.labels(str(asset_id)).set(time.time())
    return jsonify(message='Heartbeat recebido.', interval_seconds=15)


@app.get("/dashboard/summary")
def dashboard_summary():
    try:
        ensure_assets()
        probes = prometheus_query("probe_success")
        latency = prometheus_query("probe_duration_seconds")
        latency_by_instance = {
            item["metric"].get("instance", "unknown"): float(item["value"][1]) * 1000
            for item in latency
        }
        services = []
        for item in probes:
            instance = item["metric"].get("instance", "unknown")
            services.append({
                "name": item["metric"].get("asset_name", instance),
                "asset_id": item["metric"].get("asset_id", ""),
                "asset_type": item["metric"].get("asset_type", "other"),
                "criticality": item["metric"].get("criticality", "medium"),
                "target": instance,
                "available": float(item["value"][1]) == 1,
                "latency_ms": round(latency_by_instance.get(instance, 0), 2),
            })

        total = len(services)
        available = sum(1 for service in services if service["available"])
        summary = {
            "collected_at": int(time.time()),
            "services": services,
            "services_available": available,
            "services_total": total,
            "availability_percent": round((available / total * 100) if total else 0, 2),
            "average_latency_ms": round(sum(s["latency_ms"] for s in services) / total, 2) if total else 0,
            "active_alerts": int(scalar('sum(ALERTS{alertstate="firing"}) or vector(0)')),
        }
        return jsonify(summary)
    except Exception as exc:
        app.logger.warning("Falha ao consultar telemetria: %s", type(exc).__name__)
        return jsonify(error="telemetry_unavailable", message="Métricas temporariamente indisponíveis"), 503


@app.get('/assets/<uuid:asset_id>/snmp')
def snmp_asset_metrics(asset_id):
    """Return bounded SNMP time series for the native CyberGov charts."""
    ensure_assets()
    periods = {'1h': (3600, 60), '6h': (21600, 300), '24h': (86400, 900), '7d': (604800, 3600)}
    period = request.args.get('period', '1h')
    if period not in periods:
        return jsonify(message='Período inválido.'), 400
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT name,target,snmp_enabled FROM monitored_assets WHERE id=%s AND active", (asset_id,))
            asset = cursor.fetchone()
    if not asset:
        return jsonify(message='Ativo não encontrado.'), 404
    if not asset[2]:
        return jsonify(message='A coleta SNMP não está habilitada neste ativo.'), 409
    duration, step = periods[period]
    end = int(time.time())
    start = end - duration
    selector = f'asset_id="{asset_id}"'
    expressions = {
        'in_bps': f'sum(rate(ifHCInOctets{{{selector}}}[5m])) * 8',
        'out_bps': f'sum(rate(ifHCOutOctets{{{selector}}}[5m])) * 8',
        'errors_per_second': f'sum(rate(ifInErrors{{{selector}}}[5m]) + rate(ifOutErrors{{{selector}}}[5m]))',
    }
    try:
        series = {}
        for name, expression in expressions.items():
            result = prometheus_query_range(expression, start, end, step)
            series[name] = [[int(float(point[0])), float(point[1])] for point in (result[0].get('values', []) if result else [])]
        available = scalar(f'up{{job="snmp",{selector}}}', default=-1)
        uptime = scalar(f'max(sysUpTime{{{selector}}})', default=-1)
        interfaces_up = scalar(f'count(ifOperStatus{{{selector}}} == 1)', default=-1)
        interfaces_down = scalar(f'count(ifOperStatus{{{selector}}} != 1)', default=-1)
        return jsonify(
            asset_id=str(asset_id), name=asset[0], target=asset[1], period=period,
            collected_at=end, source='SNMP via Prometheus',
            available=None if available < 0 else available == 1,
            uptime_seconds=None if uptime < 0 else uptime,
            interfaces_up=None if interfaces_up < 0 else int(interfaces_up),
            interfaces_down=None if interfaces_down < 0 else int(interfaces_down),
            series=series,
        )
    except Exception as exc:
        app.logger.warning('Falha ao consultar SNMP: %s', type(exc).__name__)
        return jsonify(error='snmp_unavailable', message='Telemetria SNMP temporariamente indisponível.'), 503


@app.get('/security/assets')
def security_assets():
    if not admin_authorized():
        return jsonify(message='Informe o token administrativo para consultar resultados de segurança.'), 401
    ensure_assets()
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute('SELECT id,name,owner,wazuh_agent_id,asset_type,target,monitor_profile FROM monitored_assets WHERE active ORDER BY name')
            rows = cursor.fetchall()
    results = []
    # Uma consulta por ativo selecionado evita bloquear o único worker com toda a frota.
    selected = request.args.get('asset_id', '')
    for asset_id, name, owner, agent_id, asset_type, target, monitor_profile in rows:
        item = {'asset_id': str(asset_id), 'name': name, 'owner': owner, 'security_agent_id': agent_id,
                'asset_type': asset_type, 'target': target, 'monitor_profile': monitor_profile,
                'security_mode': 'syslog' if monitor_profile == 'syslog' else 'agent',
                'state': ('linked_not_queried' if monitor_profile == 'syslog' else
                          ('not_linked' if not agent_id else 'linked_not_queried'))}
        if selected == str(asset_id) and monitor_profile == 'syslog':
            try:
                item.update(network_asset_findings(target))
                item['state'] = 'queried'
                item['queried_at'] = int(time.time())
                item['notice'] = ('Eventos Syslog consultados no Wazuh por origem do equipamento. '
                                  'Nenhum evento não comprova que o envio remoto esteja configurado.')
            except WazuhError as error:
                reason = str(error)
                item['reason'] = reason
                item['state'] = 'waiting_for_data' if reason == 'missing_index' else 'unavailable'
                item['notice'] = ('Aguardando os primeiros eventos Syslog no Wazuh.' if reason == 'missing_index'
                                  else 'Não foi possível consultar os eventos de rede; não representa ausência de incidentes.')
            results.append(item)
            continue
        if selected == str(asset_id) and agent_id:
            try:
                item['security_agent'] = manager_agent_status(agent_id)
            except WazuhError as error:
                item['state'] = 'unavailable'
                item['reason'] = str(error)
                item['notice'] = 'Não foi possível consultar o estado do agente no Manager; não representa zero riscos.'
                results.append(item)
                continue
            try:
                item.update(asset_findings(agent_id))
                item['state'] = 'queried'
                item['queried_at'] = int(time.time())
                item['notice'] = 'Estado do agente consultado no Manager e achados consultados no Indexer. Sem achados não significa ausência de vulnerabilidades.'
            except WazuhError as error:
                reason = str(error)
                item['reason'] = reason
                item['state'] = 'waiting_for_data' if reason == 'missing_index' else 'unavailable'
                item['notice'] = (
                    'Agente vinculado. Aguardando o Wazuh criar os primeiros índices de inventário e eventos.'
                    if reason == 'missing_index' else
                    'Não foi possível consultar o Indexer; não representa zero riscos.'
                )
            except (ValueError, KeyError, TypeError):
                item['state'] = 'unavailable'
                item['reason'] = 'invalid_response'
                item['notice'] = 'A engine retornou uma resposta inválida; não representa zero riscos.'
        results.append(item)
    return jsonify(assets=results, configured=bool(os.environ.get('WAZUH_INDEXER_URL')))


@app.get('/security/readiness')
def security_readiness():
    if not admin_authorized():
        return jsonify(message='Token administrativo inválido.'), 401
    components = {}
    for name, checker in (('manager', manager_status), ('indexer', indexer_status)):
        try:
            components[name] = checker()
        except WazuhError as error:
            # Código técnico limitado e sem URL, usuário ou credencial.
            components[name] = {'available': False, 'reason': str(error)}
    ready = all(component.get('available') for component in components.values())
    return jsonify(ready=ready, **components), 200 if ready else 503


@app.get("/metrics")
def metrics():
    return generate_latest(), 200, {"Content-Type": CONTENT_TYPE_LATEST}
