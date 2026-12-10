import os
import time
import json
import math
import hashlib
import hmac
import threading
import uuid
import secrets
import urllib.parse
import urllib.request
import re
import unicodedata
from collections import Counter as CollectionCounter
from datetime import datetime, timedelta, timezone

import psycopg
from flask import Flask, g, jsonify, request
from prometheus_client import Counter, Histogram, Gauge, generate_latest, CONTENT_TYPE_LATEST
from werkzeug.security import check_password_hash, generate_password_hash
from agent_protocol import validate_snapshot
from wazuh_connector import (asset_alerts, asset_findings, asset_vulnerability_page,
                             network_asset_findings, indexer_status, manager_agent_status,
                             manager_create_agent, manager_agent_key, manager_status,
                             identity_authentication_events, WazuhError)
from correlation_engine import correlate_signals
from identity_connector import (
    IdentityError, decrypt_secret, encrypt_secret, issue_user_ref, read_user_ref,
    search_directory_users, set_directory_user_enabled, test_directory,
    unlock_directory_user,
    validate_connector_payload,
)
from firewall_connector import (
    FirewallError, list_blocked_addresses, set_address_blocked, test_firewall,
    validate_connector_payload as validate_firewall_connector_payload,
)
from secret_store import read_secret
from operational_alerts import normalize_active_alerts
from trigger_engine import (CONDITIONS, TriggerError, condition_catalog, send_email,
                            validate_channel_payload, validate_trigger_payload)

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 65536
VULNERABILITY_SNAPSHOT_SOURCE = 'wazuh_active_unique_cve_v1'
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
API_OBSERVABILITY_EXCLUDED_ENDPOINTS = {
    '/metrics', '/health', '/dashboard/summary',
    '/assets/<uuid:asset_id>/service-observability',
}
API_OBSERVABILITY_ENDPOINT_FILTER = (
    '/metrics|/health|/dashboard/summary|/assets/.*/service-observability'
)
assets_lock = threading.Lock()
assets_initialized = False
PFSENSE_SNMP_MODULES = 'if_mib,hrSystem,hrStorage,ucd_memory,ucd_system_stats'
AUTH_SESSION_COOKIE = 'cybergov_session'
AUTH_SAFE_METHODS = {'GET', 'HEAD', 'OPTIONS'}
AUTH_FAILURE_LIMIT = 5
AUTH_FAILURE_WINDOW_SECONDS = 15 * 60
AUTH_SESSION_DEFAULT_SECONDS = 8 * 60 * 60
AUTH_SESSION_IDLE_DEFAULT_SECONDS = 60 * 60
AUTH_SETUP_SECONDS = 30 * 60
AUTH_SETUP_MAX_ATTEMPTS = 5
AUTH_DUMMY_PASSWORD_HASH = generate_password_hash(secrets.token_urlsafe(32), method='scrypt')


@app.errorhandler(500)
def internal_server_error(error):
    """Keep proxy/browser clients on the JSON contract without leaking internals."""
    original = getattr(error, 'original_exception', None)
    app.logger.error('Erro interno da API: %s', type(original or error).__name__, exc_info=original)
    return jsonify(error='internal_error', message='A API encontrou um erro interno. Consulte os logs do serviço.'), 500


def database_ok():
    with psycopg.connect(
        host=os.environ["PGHOST"],
        port=os.environ.get("PGPORT", "5432"),
        dbname=os.environ["PGDATABASE"],
        user=os.environ["PGUSER"],
        password=read_secret('postgres_password'),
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


def prometheus_alerts():
    base_url = os.environ.get("PROMETHEUS_URL", "http://prometheus:9090")
    with urllib.request.urlopen(f"{base_url}/api/v1/alerts", timeout=4) as response:
        payload = json.load(response)
    if payload.get("status") != "success":
        raise RuntimeError("Prometheus retornou alertas sem sucesso")
    alerts = payload.get("data", {}).get("alerts", [])
    if not isinstance(alerts, list):
        raise RuntimeError("Prometheus retornou alertas inválidos")
    return alerts


def finite_float(value, default=None):
    """Convert a Prometheus sample without leaking NaN/Infinity into JSON."""
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return default
    return number if math.isfinite(number) else default


def finite_series(points):
    """Keep only valid timestamp/value pairs returned by query_range."""
    samples = []
    for point in points:
        if not isinstance(point, (list, tuple)) or len(point) < 2:
            continue
        timestamp = finite_float(point[0])
        value = finite_float(point[1])
        if timestamp is None or value is None:
            continue
        samples.append([int(timestamp), value])
    return samples


def scalar(expression, default=0.0):
    result = prometheus_query(expression)
    if not result:
        return default
    sample = result[0].get("value")
    if not isinstance(sample, (list, tuple)) or len(sample) < 2:
        return default
    return finite_float(sample[1], default)


def database_connection():
    return psycopg.connect(
        host=os.environ["PGHOST"], port=os.environ.get("PGPORT", "5432"),
        dbname=os.environ["PGDATABASE"], user=os.environ["PGUSER"],
        password=read_secret('postgres_password'), connect_timeout=3,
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
                cursor.execute("ALTER TABLE monitored_assets ADD COLUMN IF NOT EXISTS snmp_module VARCHAR(120) NOT NULL DEFAULT 'if_mib'")
                cursor.execute("ALTER TABLE monitored_assets ALTER COLUMN snmp_module TYPE VARCHAR(120)")
                cursor.execute("ALTER TABLE monitored_assets ADD COLUMN IF NOT EXISTS snmp_auth_profile VARCHAR(40) NOT NULL DEFAULT 'public_v2'")
                cursor.execute("""UPDATE monitored_assets SET snmp_module=%s
                    WHERE monitor_profile='syslog' AND snmp_enabled AND snmp_module='if_mib'""",
                               (PFSENSE_SNMP_MODULES,))
                cursor.execute("CREATE UNIQUE INDEX IF NOT EXISTS monitored_assets_wazuh_id ON monitored_assets(wazuh_agent_id) WHERE wazuh_agent_id IS NOT NULL")
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS vulnerability_snapshots (
                        id BIGSERIAL PRIMARY KEY,
                        asset_id UUID NOT NULL REFERENCES monitored_assets(id) ON DELETE CASCADE,
                        captured_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        total INTEGER NOT NULL CHECK (total >= 0),
                        critical INTEGER NOT NULL CHECK (critical >= 0),
                        high INTEGER NOT NULL CHECK (high >= 0),
                        medium INTEGER NOT NULL CHECK (medium >= 0),
                        low INTEGER NOT NULL CHECK (low >= 0),
                        unknown INTEGER NOT NULL CHECK (unknown >= 0),
                        source VARCHAR(30) NOT NULL DEFAULT 'wazuh_indexer'
                    )
                """)
                cursor.execute("CREATE INDEX IF NOT EXISTS vulnerability_snapshots_asset_time ON vulnerability_snapshots(asset_id, captured_at DESC)")
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS incidents (
                        id UUID PRIMARY KEY,
                        fingerprint VARCHAR(64) NOT NULL UNIQUE,
                        asset_id UUID NOT NULL REFERENCES monitored_assets(id) ON DELETE CASCADE,
                        title VARCHAR(180) NOT NULL,
                        severity VARCHAR(16) NOT NULL,
                        confidence VARCHAR(16) NOT NULL,
                        status VARCHAR(20) NOT NULL DEFAULT 'open',
                        owner VARCHAR(80) NOT NULL,
                        summary TEXT NOT NULL,
                        recommendation TEXT NOT NULL,
                        signals JSONB NOT NULL DEFAULT '[]'::jsonb,
                        first_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        occurrence_count INTEGER NOT NULL DEFAULT 1,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                    )
                """)
                cursor.execute("CREATE INDEX IF NOT EXISTS incidents_asset_status_time ON incidents(asset_id,status,last_seen DESC)")
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS asset_service_checks (
                        id UUID PRIMARY KEY,
                        asset_id UUID NOT NULL REFERENCES monitored_assets(id) ON DELETE CASCADE,
                        name VARCHAR(100) NOT NULL,
                        check_type VARCHAR(10) NOT NULL CHECK (check_type IN ('http','tcp')),
                        target VARCHAR(500) NOT NULL,
                        enabled BOOLEAN NOT NULL DEFAULT TRUE,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        UNIQUE(asset_id,name)
                    )
                """)
                cursor.execute("CREATE INDEX IF NOT EXISTS asset_service_checks_asset ON asset_service_checks(asset_id,created_at)")
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS agent_collection_policies (
                        asset_id UUID PRIMARY KEY REFERENCES monitored_assets(id) ON DELETE CASCADE,
                        collect_network BOOLEAN NOT NULL DEFAULT TRUE,
                        collect_partitions BOOLEAN NOT NULL DEFAULT TRUE,
                        services JSONB NOT NULL DEFAULT '[]'::jsonb,
                        processes JSONB NOT NULL DEFAULT '[]'::jsonb,
                        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                    )
                """)
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS identity_connectors (
                        id UUID PRIMARY KEY,
                        name VARCHAR(80) NOT NULL UNIQUE,
                        provider VARCHAR(30) NOT NULL CHECK (provider IN ('active_directory','samba_ad')),
                        host VARCHAR(253) NOT NULL,
                        port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
                        domain VARCHAR(253) NOT NULL,
                        base_dn VARCHAR(500) NOT NULL,
                        bind_username VARCHAR(300) NOT NULL,
                        secret_ciphertext TEXT,
                        ca_file VARCHAR(100) NOT NULL,
                        certificate_name VARCHAR(253) NOT NULL,
                        enabled BOOLEAN NOT NULL DEFAULT TRUE,
                        verification_status VARCHAR(20) NOT NULL DEFAULT 'untested'
                            CHECK (verification_status IN ('untested','ready','failed')),
                        verified_at TIMESTAMPTZ,
                        config_version INTEGER NOT NULL DEFAULT 1,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                    )
                """)
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS identity_policies (
                        connector_id UUID PRIMARY KEY REFERENCES identity_connectors(id) ON DELETE CASCADE,
                        mode VARCHAR(24) NOT NULL DEFAULT 'approval_required'
                            CHECK (mode IN ('off','approval_required','automatic')),
                        failure_threshold INTEGER NOT NULL DEFAULT 8 CHECK (failure_threshold BETWEEN 3 AND 100),
                        window_minutes INTEGER NOT NULL DEFAULT 10 CHECK (window_minutes BETWEEN 5 AND 60),
                        minimum_rule_level INTEGER NOT NULL DEFAULT 8 CHECK (minimum_rule_level BETWEEN 1 AND 15),
                        require_success_after_failures BOOLEAN NOT NULL DEFAULT TRUE,
                        cooldown_minutes INTEGER NOT NULL DEFAULT 60 CHECK (cooldown_minutes BETWEEN 15 AND 1440),
                        max_actions_per_hour INTEGER NOT NULL DEFAULT 3 CHECK (max_actions_per_hour BETWEEN 1 AND 20),
                        trusted_agent_names JSONB NOT NULL DEFAULT '[]'::jsonb,
                        protected_accounts JSONB NOT NULL DEFAULT '["administrator","administrador","krbtgt"]'::jsonb,
                        dry_run BOOLEAN NOT NULL DEFAULT TRUE,
                        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                    )
                """)
                cursor.execute("ALTER TABLE identity_policies ADD COLUMN IF NOT EXISTS trusted_agent_names JSONB NOT NULL DEFAULT '[]'::jsonb")
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS identity_actions (
                        id UUID PRIMARY KEY,
                        connector_id UUID REFERENCES identity_connectors(id) ON DELETE SET NULL,
                        username VARCHAR(256) NOT NULL,
                        display_name VARCHAR(300),
                        action VARCHAR(12) NOT NULL CHECK (action IN ('disable','enable','unlock')),
                        origin VARCHAR(20) NOT NULL CHECK (origin IN ('manual','automatic','dry_run')),
                        actor VARCHAR(80) NOT NULL,
                        reason VARCHAR(500) NOT NULL,
                        incident_id UUID,
                        previous_enabled BOOLEAN,
                        resulting_enabled BOOLEAN,
                        previous_locked BOOLEAN,
                        resulting_locked BOOLEAN,
                        status VARCHAR(20) NOT NULL
                            CHECK (status IN ('pending','succeeded','failed','denied','no_op','dry_run','unknown')),
                        error_code VARCHAR(80),
                        correlation_id UUID NOT NULL,
                        idempotency_key VARCHAR(64) UNIQUE,
                        evidence JSONB NOT NULL DEFAULT '{}'::jsonb,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        completed_at TIMESTAMPTZ
                    )
                """)
                cursor.execute("CREATE INDEX IF NOT EXISTS identity_actions_connector_time ON identity_actions(connector_id,created_at DESC)")
                cursor.execute("CREATE INDEX IF NOT EXISTS identity_actions_user_time ON identity_actions(username,created_at DESC)")
                cursor.execute("ALTER TABLE identity_actions ADD COLUMN IF NOT EXISTS previous_locked BOOLEAN")
                cursor.execute("ALTER TABLE identity_actions ADD COLUMN IF NOT EXISTS resulting_locked BOOLEAN")
                cursor.execute("""DO $$
                    BEGIN
                        IF EXISTS (
                            SELECT 1 FROM pg_constraint
                            WHERE conname='identity_actions_action_check'
                              AND pg_get_constraintdef(oid) NOT LIKE '%unlock%'
                        ) THEN
                            ALTER TABLE identity_actions DROP CONSTRAINT identity_actions_action_check;
                            ALTER TABLE identity_actions ADD CONSTRAINT identity_actions_action_check
                                CHECK (action IN ('disable','enable','unlock'));
                        END IF;
                    END $$""")
                cursor.execute("""CREATE UNIQUE INDEX IF NOT EXISTS identity_actions_one_pending_user
                    ON identity_actions(connector_id,lower(username)) WHERE status='pending'""")
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS identity_worker_state (
                        singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
                        last_started_at TIMESTAMPTZ,
                        last_completed_at TIMESTAMPTZ,
                        status VARCHAR(20) NOT NULL DEFAULT 'never_run',
                        error_code VARCHAR(80),
                        evaluated_events INTEGER NOT NULL DEFAULT 0,
                        proposed_actions INTEGER NOT NULL DEFAULT 0
                    )
                """)
                cursor.execute("INSERT INTO identity_worker_state(singleton) VALUES(TRUE) ON CONFLICT(singleton) DO NOTHING")
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS firewall_connectors (
                        id UUID PRIMARY KEY,
                        name VARCHAR(80) NOT NULL UNIQUE,
                        provider VARCHAR(30) NOT NULL DEFAULT 'pfsense_rest_v2'
                            CHECK (provider IN ('pfsense_rest_v2')),
                        host VARCHAR(253) NOT NULL,
                        port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
                        alias_name VARCHAR(64) NOT NULL,
                        secret_ciphertext TEXT,
                        ca_file VARCHAR(100) NOT NULL,
                        protected_networks JSONB NOT NULL DEFAULT '[]'::jsonb,
                        max_entries INTEGER NOT NULL DEFAULT 500 CHECK (max_entries BETWEEN 1 AND 5000),
                        enabled BOOLEAN NOT NULL DEFAULT TRUE,
                        verification_status VARCHAR(20) NOT NULL DEFAULT 'untested'
                            CHECK (verification_status IN ('untested','ready','failed')),
                        verified_at TIMESTAMPTZ,
                        config_version INTEGER NOT NULL DEFAULT 1,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                    )
                """)
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS firewall_actions (
                        id UUID PRIMARY KEY,
                        connector_id UUID REFERENCES firewall_connectors(id) ON DELETE SET NULL,
                        target_ip INET NOT NULL,
                        action VARCHAR(12) NOT NULL CHECK (action IN ('block','unblock')),
                        origin VARCHAR(20) NOT NULL DEFAULT 'manual' CHECK (origin IN ('manual','automatic','dry_run')),
                        actor VARCHAR(80) NOT NULL,
                        reason VARCHAR(500) NOT NULL,
                        incident_id UUID,
                        previous_blocked BOOLEAN,
                        resulting_blocked BOOLEAN,
                        status VARCHAR(20) NOT NULL
                            CHECK (status IN ('pending','succeeded','failed','denied','no_op','dry_run','unknown')),
                        error_code VARCHAR(80),
                        correlation_id UUID NOT NULL,
                        evidence JSONB NOT NULL DEFAULT '{}'::jsonb,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        completed_at TIMESTAMPTZ
                    )
                """)
                cursor.execute("""DO $$
                    BEGIN
                        IF EXISTS (
                            SELECT 1 FROM pg_constraint
                            WHERE conname='firewall_actions_status_check'
                              AND pg_get_constraintdef(oid) NOT LIKE '%unknown%'
                        ) THEN
                            ALTER TABLE firewall_actions DROP CONSTRAINT firewall_actions_status_check;
                            ALTER TABLE firewall_actions ADD CONSTRAINT firewall_actions_status_check
                                CHECK (status IN ('pending','succeeded','failed','denied','no_op','dry_run','unknown'));
                        END IF;
                    END $$""")
                cursor.execute("CREATE INDEX IF NOT EXISTS firewall_actions_connector_time ON firewall_actions(connector_id,created_at DESC)")
                cursor.execute("DROP INDEX IF EXISTS firewall_actions_one_pending_ip")
                cursor.execute("CREATE UNIQUE INDEX IF NOT EXISTS firewall_actions_one_pending_connector ON firewall_actions(connector_id) WHERE status='pending'")
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS notification_channels (
                        id UUID PRIMARY KEY,
                        name VARCHAR(80) NOT NULL UNIQUE,
                        recipient_email VARCHAR(254) NOT NULL,
                        sender_email VARCHAR(254) NOT NULL,
                        smtp_host VARCHAR(253) NOT NULL,
                        smtp_port INTEGER NOT NULL CHECK (smtp_port BETWEEN 1 AND 65535),
                        security VARCHAR(12) NOT NULL CHECK (security IN ('starttls','ssl')),
                        smtp_username VARCHAR(254) NOT NULL DEFAULT '',
                        secret_ciphertext TEXT,
                        enabled BOOLEAN NOT NULL DEFAULT TRUE,
                        verification_status VARCHAR(20) NOT NULL DEFAULT 'untested'
                            CHECK (verification_status IN ('untested','ready','failed')),
                        verified_at TIMESTAMPTZ,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                    )
                """)
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS custom_triggers (
                        id UUID PRIMARY KEY,
                        name VARCHAR(100) NOT NULL UNIQUE,
                        asset_id UUID NOT NULL REFERENCES monitored_assets(id) ON DELETE CASCADE,
                        channel_id UUID NOT NULL REFERENCES notification_channels(id) ON DELETE RESTRICT,
                        condition_type VARCHAR(50) NOT NULL,
                        threshold DOUBLE PRECISION NOT NULL CHECK (threshold > 0),
                        window_minutes INTEGER NOT NULL CHECK (window_minutes BETWEEN 5 AND 60),
                        cooldown_minutes INTEGER NOT NULL CHECK (cooldown_minutes BETWEEN 5 AND 1440),
                        severity VARCHAR(12) NOT NULL CHECK (severity IN ('low','medium','high','critical')),
                        enabled BOOLEAN NOT NULL DEFAULT TRUE,
                        created_by VARCHAR(80) NOT NULL,
                        last_evaluated_at TIMESTAMPTZ,
                        last_fired_at TIMESTAMPTZ,
                        last_value DOUBLE PRECISION,
                        last_error VARCHAR(80),
                        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
                    )
                """)
                cursor.execute("CREATE INDEX IF NOT EXISTS custom_triggers_asset ON custom_triggers(asset_id,enabled)")
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS trigger_firings (
                        id UUID PRIMARY KEY,
                        trigger_id UUID NOT NULL REFERENCES custom_triggers(id) ON DELETE CASCADE,
                        asset_id UUID NOT NULL REFERENCES monitored_assets(id) ON DELETE CASCADE,
                        observed_value DOUBLE PRECISION NOT NULL,
                        threshold DOUBLE PRECISION NOT NULL,
                        window_minutes INTEGER NOT NULL,
                        status VARCHAR(16) NOT NULL CHECK (status IN ('pending','sent','failed')),
                        event_fingerprint CHAR(64) NOT NULL UNIQUE,
                        evidence JSONB NOT NULL DEFAULT '{}'::jsonb,
                        error_code VARCHAR(80),
                        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        sent_at TIMESTAMPTZ
                    )
                """)
                cursor.execute("CREATE INDEX IF NOT EXISTS trigger_firings_rule_time ON trigger_firings(trigger_id,created_at DESC)")
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS trigger_worker_state (
                        singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
                        last_started_at TIMESTAMPTZ,
                        last_completed_at TIMESTAMPTZ,
                        status VARCHAR(20) NOT NULL DEFAULT 'never_run',
                        error_code VARCHAR(80),
                        evaluated_rules INTEGER NOT NULL DEFAULT 0,
                        sent_notifications INTEGER NOT NULL DEFAULT 0,
                        evaluation_errors INTEGER NOT NULL DEFAULT 0
                    )
                """)
                cursor.execute("INSERT INTO trigger_worker_state(singleton) VALUES(TRUE) ON CONFLICT(singleton) DO NOTHING")
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS web_users (
                        id UUID PRIMARY KEY,
                        username VARCHAR(80) NOT NULL,
                        username_key VARCHAR(80) NOT NULL UNIQUE,
                        password_hash TEXT NOT NULL,
                        role VARCHAR(20) NOT NULL DEFAULT 'admin' CHECK (role IN ('admin')),
                        active BOOLEAN NOT NULL DEFAULT TRUE,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        password_changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        last_login_at TIMESTAMPTZ
                    )
                """)
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS web_sessions (
                        id UUID PRIMARY KEY,
                        user_id UUID REFERENCES web_users(id) ON DELETE CASCADE,
                        token_hash CHAR(64) NOT NULL UNIQUE,
                        username VARCHAR(80) NOT NULL,
                        csrf_hash CHAR(64) NOT NULL,
                        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        last_activity_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        expires_at TIMESTAMPTZ NOT NULL,
                        revoked_at TIMESTAMPTZ
                    )
                """)
                cursor.execute("ALTER TABLE web_sessions ADD COLUMN IF NOT EXISTS user_id UUID REFERENCES web_users(id) ON DELETE CASCADE")
                cursor.execute("ALTER TABLE web_sessions ADD COLUMN IF NOT EXISTS last_activity_at TIMESTAMPTZ NOT NULL DEFAULT NOW()")
                cursor.execute("CREATE INDEX IF NOT EXISTS web_sessions_expiry ON web_sessions(expires_at) WHERE revoked_at IS NULL")
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS web_login_attempts (
                        id BIGSERIAL PRIMARY KEY,
                        identifier_hash CHAR(64) NOT NULL,
                        attempted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        succeeded BOOLEAN NOT NULL DEFAULT FALSE
                    )
                """)
                cursor.execute("CREATE INDEX IF NOT EXISTS web_login_attempts_window ON web_login_attempts(identifier_hash,attempted_at DESC)")
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS web_setup_challenge (
                        singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
                        code_hash CHAR(64) NOT NULL,
                        attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
                        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                        expires_at TIMESTAMPTZ NOT NULL,
                        consumed_at TIMESTAMPTZ
                    )
                """)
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
            cursor.execute("""
                SELECT c.id,c.asset_id,c.name,c.check_type,c.target,a.name,a.asset_type,a.criticality
                FROM asset_service_checks c JOIN monitored_assets a ON a.id=c.asset_id
                WHERE c.enabled AND a.active ORDER BY a.name,c.name
            """)
            service_checks = [row for row in cursor.fetchall() if len(row) == 8 and row[3] in {'http', 'tcp'}]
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
    for check_id, asset_id, check_name, check_type, target, asset_name, asset_type, criticality in service_checks:
        blackbox_payload.append({
            "targets": [target],
            "labels": {
                "asset_id": str(asset_id), "asset_name": asset_name,
                "asset_type": asset_type, "criticality": criticality,
                "check_id": str(check_id), "check_name": check_name,
                "check_type": check_type,
                "module": "http_2xx" if check_type == "http" else "tcp_connect",
            },
        })
    for filename, payload in (("blackbox.json", blackbox_payload), ("snmp.json", snmp_payload)):
        temporary = os.path.join(targets_directory, f"{filename}.tmp")
        destination = os.path.join(targets_directory, filename)
        with open(temporary, "w", encoding="utf-8") as target_file:
            json.dump(payload, target_file, ensure_ascii=False, indent=2)
        os.replace(temporary, destination)


def _auth_digest(value):
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def _auth_session_seconds():
    try:
        configured = int(os.environ.get('CYBERGOV_SESSION_SECONDS', AUTH_SESSION_DEFAULT_SECONDS))
    except (TypeError, ValueError):
        configured = AUTH_SESSION_DEFAULT_SECONDS
    return max(15 * 60, min(configured, 12 * 60 * 60))


def _auth_session_idle_seconds():
    try:
        configured = int(os.environ.get('CYBERGOV_SESSION_IDLE_SECONDS', AUTH_SESSION_IDLE_DEFAULT_SECONDS))
    except (TypeError, ValueError):
        configured = AUTH_SESSION_IDLE_DEFAULT_SECONDS
    return max(5 * 60, min(configured, _auth_session_seconds()))


def _request_is_https():
    forwarded = request.headers.get('X-Forwarded-Proto', '').split(',', 1)[0].strip().lower()
    return request.is_secure or forwarded == 'https'


def _client_address():
    forwarded = request.headers.get('X-Forwarded-For', '').split(',', 1)[0].strip()
    return forwarded or request.remote_addr or 'unknown'


def normalize_web_username(username):
    normalized = unicodedata.normalize('NFKC', str(username or '')).strip()
    if not 3 <= len(normalized) <= 80 or not re.fullmatch(r'[A-Za-z0-9_.@-]+', normalized):
        raise ValueError('O usuário deve ter entre 3 e 80 caracteres ASCII seguros.')
    return normalized, normalized.casefold()


def validate_web_password(password, username):
    if not 14 <= len(password) <= 128:
        raise ValueError('A senha deve ter entre 14 e 128 caracteres.')
    _, username_key = normalize_web_username(username)
    lowered = password.casefold()
    if username_key in lowered or lowered in {'senha123456789', 'password123456', 'cybergov123456'}:
        raise ValueError('Escolha uma senha longa que não contenha o usuário nem padrões comuns.')
    return password


def authenticate_web_user(username, password):
    try:
        _, username_key = normalize_web_username(username)
    except ValueError:
        username_key = ''
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("""SELECT id,username,password_hash,active,role FROM web_users
                WHERE username_key=%s""", (username_key,))
            row = cursor.fetchone()
            stored_hash = row[2] if row and row[3] else AUTH_DUMMY_PASSWORD_HASH
            try:
                password_valid = check_password_hash(stored_hash, password)
            except (TypeError, ValueError):
                password_valid = False
            if not row or not row[3] or row[4] != 'admin' or not password_valid:
                return None
            cursor.execute("UPDATE web_users SET last_login_at=NOW() WHERE id=%s", (row[0],))
        connection.commit()
    return {'id': row[0], 'username': row[1], 'role': row[4]}


def _login_identifier(username):
    return _auth_digest(f'{username.casefold()}|{_client_address()}')


def _login_retry_after(identifier_hash):
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=AUTH_FAILURE_WINDOW_SECONDS)
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("DELETE FROM web_login_attempts WHERE attempted_at < NOW() - INTERVAL '1 day'")
            cursor.execute("""SELECT COUNT(*),MIN(attempted_at) FROM web_login_attempts
                WHERE identifier_hash=%s AND NOT succeeded AND attempted_at>%s""",
                           (identifier_hash, cutoff))
            count, oldest = cursor.fetchone()
        connection.commit()
    if count < AUTH_FAILURE_LIMIT or not oldest:
        return 0
    return max(1, int(AUTH_FAILURE_WINDOW_SECONDS - (datetime.now(timezone.utc) - oldest).total_seconds()))


def _record_login_result(identifier_hash, succeeded):
    with database_connection() as connection:
        with connection.cursor() as cursor:
            if succeeded:
                cursor.execute("DELETE FROM web_login_attempts WHERE identifier_hash=%s", (identifier_hash,))
            else:
                cursor.execute("INSERT INTO web_login_attempts(identifier_hash,succeeded) VALUES(%s,FALSE)",
                               (identifier_hash,))
        connection.commit()


def _csrf_for_session(session_token):
    return hmac.new(session_token.encode('utf-8'), b'cybergov-csrf-v1', hashlib.sha256).hexdigest()


def _create_web_session(user):
    session_token = secrets.token_urlsafe(48)
    csrf_token = _csrf_for_session(session_token)
    expires_at = datetime.now(timezone.utc) + timedelta(seconds=_auth_session_seconds())
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("DELETE FROM web_sessions WHERE expires_at<NOW() OR revoked_at IS NOT NULL")
            cursor.execute("""INSERT INTO web_sessions(id,user_id,token_hash,username,csrf_hash,expires_at)
                VALUES(%s,%s,%s,%s,%s,%s)""",
                           (uuid.uuid4(), user['id'], _auth_digest(session_token), user['username'],
                            _auth_digest(csrf_token), expires_at))
        connection.commit()
    return session_token, csrf_token, expires_at


def _session_response(user):
    session_token, csrf_token, expires_at = _create_web_session(user)
    response = jsonify(authenticated=True, username=user['username'], csrf_token=csrf_token,
                       expires_at=expires_at.isoformat(), secure_transport=_request_is_https(),
                       idle_timeout_seconds=_auth_session_idle_seconds())
    secure_cookie = (_request_is_https()
                     or os.environ.get('CYBERGOV_COOKIE_SECURE', '').strip().lower() == 'true')
    response.set_cookie(AUTH_SESSION_COOKIE, session_token, max_age=_auth_session_seconds(),
                        secure=secure_cookie, httponly=True, samesite='Strict', path='/')
    return response


def _auth_setup_transport_allowed():
    return (_request_is_https()
            or os.environ.get('CYBERGOV_ALLOW_INSECURE_AUTH_SETUP', '').strip().lower() == 'true')


def web_setup_status():
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT COUNT(*) FROM web_users WHERE active AND role='admin'")
            if cursor.fetchone()[0] > 0:
                return {'required': False, 'activation_ready': False, 'expires_at': None}
            cursor.execute("""SELECT expires_at,attempts,consumed_at FROM web_setup_challenge
                WHERE singleton=TRUE""")
            row = cursor.fetchone()
    now = datetime.now(timezone.utc)
    ready = bool(row and row[2] is None and row[0] > now and row[1] < AUTH_SETUP_MAX_ATTEMPTS)
    return {'required': True, 'activation_ready': ready,
            'expires_at': row[0] if ready else None}


def consume_web_setup_challenge(code, username, password):
    username, username_key = normalize_web_username(username)
    validate_web_password(password, username)
    supplied_hash = _auth_digest(code)
    user_id = uuid.uuid4()
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_advisory_xact_lock(%s)", (2026111601,))
            cursor.execute("SELECT COUNT(*) FROM web_users WHERE active AND role='admin'")
            if cursor.fetchone()[0] > 0:
                raise ValueError('A configuração inicial já foi concluída.')
            cursor.execute("""SELECT code_hash,expires_at,attempts,consumed_at
                FROM web_setup_challenge WHERE singleton=TRUE FOR UPDATE""")
            row = cursor.fetchone()
            now = datetime.now(timezone.utc)
            valid = bool(
                row and row[3] is None and row[1] > now and row[2] < AUTH_SETUP_MAX_ATTEMPTS
                and hmac.compare_digest(row[0], supplied_hash)
            )
            if not valid:
                if row and row[3] is None:
                    cursor.execute("UPDATE web_setup_challenge SET attempts=attempts+1 WHERE singleton=TRUE")
                connection.commit()
                raise PermissionError('Código de ativação inválido ou expirado.')
            password_hash = generate_password_hash(password, method='scrypt')
            cursor.execute("""INSERT INTO web_users(id,username,username_key,password_hash,role)
                VALUES(%s,%s,%s,%s,'admin')""",
                           (user_id, username, username_key, password_hash))
            cursor.execute("UPDATE web_setup_challenge SET consumed_at=NOW() WHERE singleton=TRUE")
        connection.commit()
    return {'id': user_id, 'username': username, 'role': 'admin'}


def _web_session():
    session_token = request.cookies.get(AUTH_SESSION_COOKIE, '')
    if not session_token or len(session_token) > 256:
        return None
    token_hash = _auth_digest(session_token)
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("""SELECT s.id,u.username,s.csrf_hash,s.expires_at,u.role,u.id,s.last_activity_at
                FROM web_sessions s JOIN web_users u ON u.id=s.user_id
                WHERE s.token_hash=%s AND s.revoked_at IS NULL AND s.expires_at>NOW()
                  AND s.last_activity_at > NOW() - (%s * INTERVAL '1 second') AND u.active""",
                           (token_hash, _auth_session_idle_seconds()))
            row = cursor.fetchone()
            if not row:
                return None
            cursor.execute("UPDATE web_sessions SET last_seen_at=NOW() WHERE id=%s", (row[0],))
        connection.commit()
    csrf_token = _csrf_for_session(session_token)
    return {'id': row[0], 'username': row[1], 'csrf_hash': row[2],
            'expires_at': row[3], 'role': row[4], 'user_id': row[5],
            'last_activity_at': row[6],
            'csrf_token': csrf_token, 'token_hash': token_hash}


def _revoke_web_session():
    session_token = request.cookies.get(AUTH_SESSION_COOKIE, '')
    if not session_token:
        return
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("UPDATE web_sessions SET revoked_at=NOW() WHERE token_hash=%s",
                           (_auth_digest(session_token),))
        connection.commit()


def admin_authorized():
    if hasattr(g, 'auth_authorized'):
        return g.auth_authorized
    g.auth_actor = None
    g.auth_user_id = None
    g.auth_session_id = None
    g.auth_method = None
    try:
        session = _web_session()
    except Exception:
        session = None
    if session:
        if request.method not in AUTH_SAFE_METHODS:
            supplied_csrf = request.headers.get('X-CSRF-Token', '')
            if not supplied_csrf or not hmac.compare_digest(session['csrf_hash'], _auth_digest(supplied_csrf)):
                g.auth_authorized = False
                return False
        g.auth_actor = session['username']
        g.auth_user_id = session['user_id']
        g.auth_session_id = session['id']
        g.auth_method = 'web_session'
        g.auth_authorized = True
        return True
    g.auth_authorized = False
    return False


def record_vulnerability_snapshot(asset_id, findings):
    """Persist only a completed vulnerability query; unavailable sources never become zero."""
    if findings.get('vulnerability_coverage') is False:
        return
    counts = findings.get('severity_counts') or {}
    values = [max(0, int(counts.get(name, 0) or 0))
              for name in ('Critical', 'High', 'Medium', 'Low', 'Unknown')]
    total = max(0, int(findings.get('vulnerabilities_total', sum(values)) or 0))
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("""
                INSERT INTO vulnerability_snapshots
                    (asset_id,total,critical,high,medium,low,unknown,source)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
            """, (asset_id, total, *values, VULNERABILITY_SNAPSHOT_SOURCE))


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


def validate_asset_identity(payload):
    if not isinstance(payload, dict):
        raise ValueError("Informe os dados do ativo.")
    if set(payload) - {"name", "owner"}:
        raise ValueError("Somente o nome/hostname e o responsável podem ser alterados nesta edição.")
    name = str(payload.get("name", "")).strip()
    owner = str(payload.get("owner", "")).strip()
    if not 2 <= len(name) <= 80 or not 2 <= len(owner) <= 80:
        raise ValueError("Nome/hostname e responsável devem ter entre 2 e 80 caracteres.")
    return name, owner


def validate_service_check(payload):
    if not isinstance(payload, dict):
        raise ValueError('Informe os dados da verificação.')
    if set(payload) - {'name', 'check_type', 'target', 'enabled'}:
        raise ValueError('A verificação contém campos não permitidos.')
    name = str(payload.get('name', '')).strip()
    check_type = str(payload.get('check_type', '')).strip().lower()
    target = str(payload.get('target', '')).strip()
    enabled = payload.get('enabled', True)
    if not 2 <= len(name) <= 100:
        raise ValueError('O nome deve ter entre 2 e 100 caracteres.')
    if check_type not in {'http', 'tcp'}:
        raise ValueError('Selecione HTTP/HTTPS ou TCP.')
    if not isinstance(enabled, bool):
        raise ValueError('O estado da verificação deve ser verdadeiro ou falso.')
    if check_type == 'http':
        parsed = urllib.parse.urlparse(target)
        if (len(target) > 500 or parsed.scheme not in {'http', 'https'} or not parsed.hostname
                or parsed.username or parsed.password):
            raise ValueError('Informe uma URL HTTP/HTTPS válida e sem credenciais.')
    else:
        parsed = urllib.parse.urlparse('tcp://' + target)
        try:
            valid_port = 1 <= (parsed.port or 0) <= 65535
        except ValueError:
            valid_port = False
        if len(target) > 500 or not parsed.hostname or not valid_port:
            raise ValueError('Informe o destino TCP como host:porta.')
    return name, check_type, target, enabled


def validate_agent_policy(payload):
    if not isinstance(payload, dict) or set(payload) - {'collect_network', 'collect_partitions', 'services', 'processes'}:
        raise ValueError('Política de coleta inválida.')
    result = {}
    for field in ('collect_network', 'collect_partitions'):
        value = payload.get(field, True)
        if not isinstance(value, bool):
            raise ValueError(f'{field} deve ser verdadeiro ou falso.')
        result[field] = value
    pattern = re.compile(r'^[A-Za-z0-9_.@-]{1,120}$')
    for field in ('services', 'processes'):
        values = payload.get(field, [])
        if not isinstance(values, list) or len(values) > 32:
            raise ValueError(f'{field} deve ser uma lista com até 32 itens.')
        clean = []
        for value in values:
            item = str(value).strip()
            if not pattern.fullmatch(item):
                raise ValueError(f'Item inválido em {field}. Use somente um nome, sem comandos ou argumentos.')
            if item not in clean:
                clean.append(item)
        result[field] = clean
    return result


def service_check_json(row):
    return {'id': str(row[0]), 'asset_id': str(row[1]), 'name': row[2],
            'check_type': row[3], 'target': row[4], 'enabled': row[5],
            'created_at': row[6].isoformat(), 'updated_at': row[7].isoformat()}




@app.before_request
def start_timer():
    request.started_at = time.perf_counter()


@app.before_request
def require_dashboard_authentication():
    public_paths = {'/health', '/academic/summary', '/metrics', '/agent/enroll', '/agent/heartbeat',
                    '/auth/login', '/auth/session', '/auth/setup/status', '/auth/setup'}
    if request.method == 'OPTIONS' or request.path in public_paths:
        return None
    if not admin_authorized():
        return jsonify(error='authentication_required',
                       message='Autenticação necessária ou sessão expirada.'), 401
    return None


@app.after_request
def record_request(response):
    endpoint = request.url_rule.rule if request.url_rule else 'unmatched'
    elapsed = time.perf_counter() - request.started_at
    if endpoint not in API_OBSERVABILITY_EXCLUDED_ENDPOINTS:
        REQUESTS.labels(request.method, endpoint, str(response.status_code)).inc()
        LATENCY.labels(endpoint).observe(elapsed)
    if ('/agent-token' in endpoint or '/enrollment' in endpoint or endpoint == '/agent/enroll'
            or endpoint.startswith('/security/') or endpoint.startswith('/auth/')
            or endpoint.startswith('/notification-channels') or endpoint.startswith('/triggers')
            or endpoint.startswith('/trigger-firings')):
        response.headers['Cache-Control'] = 'no-store'
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('X-Frame-Options', 'DENY')
    response.headers.setdefault('Referrer-Policy', 'no-referrer')
    response.headers.setdefault('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')
    return response


@app.get('/auth/setup/status')
def auth_setup_status():
    ensure_assets()
    state = web_setup_status()
    return jsonify(**state, secure_transport=_request_is_https(),
                   setup_transport_allowed=_auth_setup_transport_allowed())


@app.post('/auth/setup')
def auth_setup():
    ensure_assets()
    if not _auth_setup_transport_allowed():
        return jsonify(error='https_required',
                       message='A configuração inicial exige HTTPS para proteger a senha.'), 426
    payload = request.get_json(silent=True) or {}
    code = str(payload.get('activation_code', '')).strip()
    username = str(payload.get('username', '')).strip()
    password = str(payload.get('password', ''))
    confirmation = str(payload.get('password_confirmation', ''))
    if not 20 <= len(code) <= 128:
        return jsonify(error='invalid_activation',
                       message='Código de ativação inválido ou expirado.'), 401
    if password != confirmation:
        return jsonify(error='password_mismatch', message='As senhas não conferem.'), 400
    try:
        user = consume_web_setup_challenge(code, username, password)
    except PermissionError as error:
        return jsonify(error='invalid_activation', message=str(error)), 401
    except ValueError as error:
        return jsonify(error='invalid_setup', message=str(error)), 400
    return _session_response(user)


@app.post('/auth/login')
def auth_login():
    ensure_assets()
    payload = request.get_json(silent=True) or {}
    username = str(payload.get('username', '')).strip()
    password = str(payload.get('password', ''))
    if not 1 <= len(username) <= 80 or not 1 <= len(password) <= 512:
        return jsonify(error='invalid_credentials', message='Usuário ou senha inválidos.'), 401
    identifier_hash = _login_identifier(username)
    retry_after = _login_retry_after(identifier_hash)
    if retry_after:
        response = jsonify(error='login_rate_limited',
                           message='Muitas tentativas. Aguarde alguns minutos e tente novamente.')
        response.status_code = 429
        response.headers['Retry-After'] = str(retry_after)
        return response
    user = authenticate_web_user(username, password)
    if not user:
        _record_login_result(identifier_hash, False)
        return jsonify(error='invalid_credentials', message='Usuário ou senha inválidos.'), 401
    _record_login_result(identifier_hash, True)
    return _session_response(user)


@app.get('/auth/session')
def auth_session():
    ensure_assets()
    session = _web_session()
    if not session:
        response = jsonify(authenticated=False, message='Sessão não encontrada ou expirada.')
        response.status_code = 401
        response.delete_cookie(AUTH_SESSION_COOKIE, path='/', samesite='Strict')
        return response
    return jsonify(authenticated=True, username=session['username'], csrf_token=session['csrf_token'],
                   expires_at=session['expires_at'].isoformat(), secure_transport=_request_is_https(),
                   idle_timeout_seconds=_auth_session_idle_seconds())


@app.post('/auth/activity')
def auth_activity():
    """Extend the idle window only after an authenticated user interaction."""
    session_id = getattr(g, 'auth_session_id', None)
    if not session_id:
        return jsonify(authenticated=False, message='Sessão não encontrada ou expirada.'), 401
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("""UPDATE web_sessions SET last_activity_at=NOW(),last_seen_at=NOW()
                WHERE id=%s AND revoked_at IS NULL AND expires_at>NOW() RETURNING expires_at""",
                           (session_id,))
            row = cursor.fetchone()
        connection.commit()
    if not row:
        return jsonify(authenticated=False, message='Sessão não encontrada ou expirada.'), 401
    return jsonify(authenticated=True, idle_timeout_seconds=_auth_session_idle_seconds(),
                   expires_at=row[0].isoformat())


@app.post('/auth/logout')
def auth_logout():
    _revoke_web_session()
    response = jsonify(authenticated=False, message='Sessão encerrada.')
    response.delete_cookie(AUTH_SESSION_COOKIE, path='/', samesite='Strict')
    return response


@app.post('/auth/password')
def auth_change_password():
    payload = request.get_json(silent=True) or {}
    current_password = str(payload.get('current_password', ''))
    new_password = str(payload.get('new_password', ''))
    confirmation = str(payload.get('new_password_confirmation', ''))
    if not current_password or len(current_password) > 512:
        return jsonify(error='invalid_current_password', message='A senha atual está incorreta.'), 400
    if new_password != confirmation:
        return jsonify(error='password_mismatch', message='As novas senhas não conferem.'), 400
    try:
        validate_web_password(new_password, g.auth_actor)
    except ValueError as error:
        return jsonify(error='invalid_new_password', message=str(error)), 400
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT password_hash FROM web_users WHERE id=%s AND active", (g.auth_user_id,))
            row = cursor.fetchone()
            if not row or not check_password_hash(row[0], current_password):
                return jsonify(error='invalid_current_password', message='A senha atual está incorreta.'), 400
            if check_password_hash(row[0], new_password):
                return jsonify(error='password_reuse',
                               message='A nova senha deve ser diferente da senha atual.'), 400
            password_hash = generate_password_hash(new_password, method='scrypt')
            cursor.execute("""UPDATE web_users SET password_hash=%s,password_changed_at=NOW(),
                updated_at=NOW() WHERE id=%s""", (password_hash, g.auth_user_id))
            cursor.execute("UPDATE web_sessions SET revoked_at=NOW() WHERE user_id=%s AND revoked_at IS NULL",
                           (g.auth_user_id,))
        connection.commit()
    response = jsonify(authenticated=False,
                       message='Senha alterada. Entre novamente com a nova senha.')
    response.delete_cookie(AUTH_SESSION_COOKIE, path='/', samesite='Strict')
    return response


@app.get("/health")
def health():
    try:
        healthy = database_ok()
        if healthy:
            ensure_assets()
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
        return jsonify(error="unauthorized", message="Sessão administrativa inválida ou expirada."), 401
    try:
        values = validate_asset(request.get_json(silent=True) or {})
        asset_id = uuid.uuid4()
        name, asset_type, target, profile, protection, criticality, owner, snmp_enabled = values
        agent_status = "pending" if protection in {"server", "iot", "complete"} else "not_required"
        snmp_module = PFSENSE_SNMP_MODULES if profile == 'syslog' and snmp_enabled else 'if_mib'
        with database_connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    "INSERT INTO monitored_assets (id,name,asset_type,target,monitor_profile,protection_profile,agent_status,criticality,owner,snmp_enabled,snmp_module) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                    (asset_id, name, asset_type, target, profile, protection, agent_status, criticality, owner, snmp_enabled, snmp_module),
                )
            connection.commit()
        sync_asset_targets()
        return jsonify(id=str(asset_id), message="Ativo adicionado e enviado para monitoramento."), 201
    except ValueError as exc:
        return jsonify(error="invalid_asset", message=str(exc)), 400
    except psycopg.errors.UniqueViolation:
        return jsonify(error="duplicate_target", message="Este destino já está cadastrado."), 409


@app.patch("/assets/<uuid:asset_id>")
def update_asset_identity(asset_id):
    if not admin_authorized():
        return jsonify(error="unauthorized", message="Sessão administrativa inválida ou expirada."), 401
    try:
        name, owner = validate_asset_identity(request.get_json(silent=True))
    except ValueError as exc:
        return jsonify(error="invalid_asset", message=str(exc)), 400
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                "UPDATE monitored_assets SET name=%s, owner=%s WHERE id=%s AND active RETURNING id,name,owner",
                (name, owner, asset_id),
            )
            updated = cursor.fetchone()
        connection.commit()
    if not updated:
        return jsonify(error="not_found", message="Ativo não encontrado."), 404
    sync_asset_targets()
    return jsonify(
        id=str(updated[0]), name=updated[1], owner=updated[2],
        message=f"Ativo {updated[1]} atualizado.",
    )


@app.get('/assets/<uuid:asset_id>/service-checks')
def list_service_checks(asset_id):
    ensure_assets()
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute('SELECT 1 FROM monitored_assets WHERE id=%s AND active', (asset_id,))
            if not cursor.fetchone():
                return jsonify(message='Ativo não encontrado.'), 404
            cursor.execute("""SELECT id,asset_id,name,check_type,target,enabled,created_at,updated_at
                FROM asset_service_checks WHERE asset_id=%s ORDER BY created_at,name""", (asset_id,))
            rows = cursor.fetchall()
    return jsonify([service_check_json(row) for row in rows])


@app.post('/assets/<uuid:asset_id>/service-checks')
def create_service_check(asset_id):
    if not admin_authorized():
        return jsonify(message='Sessão administrativa inválida ou expirada.'), 401
    ensure_assets()
    try:
        name, check_type, target, enabled = validate_service_check(request.get_json(silent=True) or {})
        check_id = uuid.uuid4()
        with database_connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute('SELECT 1 FROM monitored_assets WHERE id=%s AND active', (asset_id,))
                if not cursor.fetchone():
                    return jsonify(message='Ativo não encontrado.'), 404
                cursor.execute("""INSERT INTO asset_service_checks
                    (id,asset_id,name,check_type,target,enabled) VALUES (%s,%s,%s,%s,%s,%s)
                    RETURNING id,asset_id,name,check_type,target,enabled,created_at,updated_at""",
                    (check_id, asset_id, name, check_type, target, enabled))
                created = cursor.fetchone()
            connection.commit()
        sync_asset_targets()
        return jsonify(service_check_json(created)), 201
    except ValueError as exc:
        return jsonify(message=str(exc)), 400
    except psycopg.errors.UniqueViolation:
        return jsonify(message='Já existe uma verificação com este nome no ativo.'), 409


@app.patch('/assets/<uuid:asset_id>/service-checks/<uuid:check_id>')
def update_service_check(asset_id, check_id):
    if not admin_authorized():
        return jsonify(message='Sessão administrativa inválida ou expirada.'), 401
    ensure_assets()
    payload = request.get_json(silent=True)
    try:
        if not isinstance(payload, dict) or not payload:
            raise ValueError('Informe ao menos uma alteração.')
        with database_connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute('SELECT name,check_type,target,enabled FROM asset_service_checks WHERE id=%s AND asset_id=%s', (check_id, asset_id))
                current = cursor.fetchone()
                if not current:
                    return jsonify(message='Verificação não encontrada.'), 404
                merged = dict(zip(('name','check_type','target','enabled'), current))
                merged.update(payload)
                values = validate_service_check(merged)
                cursor.execute("""UPDATE asset_service_checks SET name=%s,check_type=%s,target=%s,
                    enabled=%s,updated_at=NOW() WHERE id=%s AND asset_id=%s
                    RETURNING id,asset_id,name,check_type,target,enabled,created_at,updated_at""",
                    (*values, check_id, asset_id))
                updated = cursor.fetchone()
            connection.commit()
        sync_asset_targets()
        return jsonify(service_check_json(updated))
    except ValueError as exc:
        return jsonify(message=str(exc)), 400
    except psycopg.errors.UniqueViolation:
        return jsonify(message='Já existe uma verificação com este nome no ativo.'), 409


@app.delete('/assets/<uuid:asset_id>/service-checks/<uuid:check_id>')
def delete_service_check(asset_id, check_id):
    if not admin_authorized():
        return jsonify(message='Sessão administrativa inválida ou expirada.'), 401
    ensure_assets()
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute('DELETE FROM asset_service_checks WHERE id=%s AND asset_id=%s RETURNING name', (check_id, asset_id))
            deleted = cursor.fetchone()
        connection.commit()
    if not deleted:
        return jsonify(message='Verificação não encontrada.'), 404
    sync_asset_targets()
    return jsonify(message=f'Verificação {deleted[0]} removida.')


@app.get('/assets/<uuid:asset_id>/service-checks/metrics')
def service_check_metrics(asset_id):
    ensure_assets()
    periods = {'1h': (3600, 60), '6h': (21600, 300), '24h': (86400, 900), '7d': (604800, 3600)}
    period = request.args.get('period', '1h')
    if period not in periods:
        return jsonify(message='Período inválido.'), 400
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("""SELECT id,asset_id,name,check_type,target,enabled,created_at,updated_at
                FROM asset_service_checks WHERE asset_id=%s ORDER BY created_at,name""", (asset_id,))
            rows = cursor.fetchall()
    duration, step = periods[period]
    end, start = int(time.time()), int(time.time()) - duration
    result = []
    for row in rows:
        item = service_check_json(row)
        item.update(state='disabled' if not row[5] else 'no_data', available=None,
                    latency_ms=None, collected_at=None, history=[], latency_history=[],
                    availability_percent=None, successful_samples=0, failed_samples=0,
                    outage_count=0, last_state_change_at=None, average_latency_ms=None,
                    peak_latency_ms=None, http_status_code=None, tls_days_remaining=None)
        if row[5]:
            selector = f'check_id="{row[0]}"'
            try:
                up = prometheus_query(f'probe_success{{{selector}}}')
                latency = prometheus_query(f'probe_duration_seconds{{{selector}}}')
                history = prometheus_query_range(f'probe_success{{{selector}}}', start, end, step)
                latency_history = prometheus_query_range(f'probe_duration_seconds{{{selector}}}', start, end, step)
                if up:
                    value = finite_float(up[0].get('value', [None, None])[1])
                    item['available'] = value == 1 if value is not None else None
                    item['state'] = 'ok' if value == 1 else 'critical' if value == 0 else 'no_data'
                    item['collected_at'] = int(finite_float(up[0].get('value', [None])[0], end))
                if latency:
                    seconds = finite_float(latency[0].get('value', [None, None])[1])
                    item['latency_ms'] = round(seconds * 1000, 2) if seconds is not None else None
                item['history'] = finite_series(history[0].get('values', [])) if history else []
                item['latency_history'] = finite_series(latency_history[0].get('values', [])) if latency_history else []
                states = item['history']
                if states:
                    successful = sum(1 for _, sample in states if sample == 1)
                    failed = sum(1 for _, sample in states if sample == 0)
                    item['successful_samples'] = successful
                    item['failed_samples'] = failed
                    item['availability_percent'] = round(successful * 100 / len(states), 2)
                    previous = states[0][1]
                    for timestamp, sample in states[1:]:
                        if sample != previous:
                            item['last_state_change_at'] = timestamp
                            if previous == 1 and sample == 0:
                                item['outage_count'] += 1
                            previous = sample
                    if states[0][1] == 0:
                        item['outage_count'] += 1
                latency_values = [sample * 1000 for _, sample in item['latency_history']]
                if latency_values:
                    item['average_latency_ms'] = round(sum(latency_values) / len(latency_values), 2)
                    item['peak_latency_ms'] = round(max(latency_values), 2)
                if row[3] == 'http':
                    status = prometheus_query(f'probe_http_status_code{{{selector}}}')
                    expiry = prometheus_query(f'probe_ssl_earliest_cert_expiry{{{selector}}}')
                    if status:
                        item['http_status_code'] = finite_float(status[0].get('value', [None, None])[1])
                    if expiry:
                        expires_at = finite_float(expiry[0].get('value', [None, None])[1])
                        if expires_at is not None:
                            item['tls_days_remaining'] = round((expires_at - end) / 86400, 1)
            except Exception:
                item['state'] = 'source_unavailable'
        result.append(item)
    return jsonify(period=period, checks=result, source='Prometheus / Blackbox Exporter')


def prometheus_label_value(value):
    """Escape a trusted database value before using it in a PromQL label matcher."""
    return str(value).replace('\\', '\\\\').replace('\n', '\\n').replace('"', '\\"')


def first_prometheus_value(rows, multiplier=1.0):
    if not rows:
        return None
    sample = rows[0].get('value', [])
    if not isinstance(sample, (list, tuple)) or len(sample) < 2:
        return None
    value = finite_float(sample[1])
    return value * multiplier if value is not None else None


@app.get('/assets/<uuid:asset_id>/service-observability')
def service_observability(asset_id):
    """Combine the selected service's outside-in probe with real API instrumentation."""
    ensure_assets()
    periods = {
        '1h': (3600, 60, '1h'), '6h': (21600, 300, '6h'),
        '24h': (86400, 900, '24h'), '7d': (604800, 3600, '7d'),
    }
    period = request.args.get('period', '1h')
    if period not in periods:
        return jsonify(message='Período inválido.'), 400
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("""SELECT name,asset_type,target,monitor_profile
                FROM monitored_assets WHERE id=%s AND active""", (asset_id,))
            asset = cursor.fetchone()
    if not asset:
        return jsonify(message='Ativo não encontrado.'), 404
    name, asset_type, target, profile = asset
    if profile not in {'http', 'tcp'}:
        return jsonify(message='Este ativo não possui verificação externa de serviço.'), 409

    duration, step, prom_window = periods[period]
    end, start = int(time.time()), int(time.time()) - duration
    selector = (
        f'asset_id="{asset_id}",instance="{prometheus_label_value(target)}",check_id=""'
    )
    external = {
        'status': 'no_data', 'source': 'Prometheus / Blackbox Exporter',
        'available': None, 'collected_at': None, 'availability_percent': None,
        'latency_ms': None, 'average_latency_ms': None, 'peak_latency_ms': None,
        'successful_samples': 0, 'failed_samples': 0, 'outage_count': 0,
        'last_state_change_at': None, 'http_status_code': None,
        'tls_days_remaining': None, 'availability_series': [], 'latency_series': [],
    }
    try:
        up_rows = prometheus_query(f'probe_success{{{selector}}}')
        latency_rows = prometheus_query(f'probe_duration_seconds{{{selector}}}')
        state_rows = prometheus_query_range(f'probe_success{{{selector}}}', start, end, step)
        latency_history_rows = prometheus_query_range(
            f'probe_duration_seconds{{{selector}}}', start, end, step)
        current = first_prometheus_value(up_rows)
        current_latency = first_prometheus_value(latency_rows, 1000)
        states = finite_series(state_rows[0].get('values', [])) if state_rows else []
        latency_seconds = finite_series(
            latency_history_rows[0].get('values', [])) if latency_history_rows else []
        latency_series = [[timestamp, value * 1000] for timestamp, value in latency_seconds]
        external['availability_series'] = states
        external['latency_series'] = latency_series
        external['available'] = current == 1 if current is not None else None
        external['latency_ms'] = round(current_latency, 2) if current_latency is not None else None
        if up_rows:
            collected_at = finite_float(up_rows[0].get('value', [None])[0])
            external['collected_at'] = int(collected_at) if collected_at is not None else None
        if states:
            successful = sum(1 for _, value in states if value == 1)
            failed = sum(1 for _, value in states if value == 0)
            external['successful_samples'] = successful
            external['failed_samples'] = failed
            external['availability_percent'] = round(successful * 100 / len(states), 2)
            previous = states[0][1]
            if previous == 0:
                external['outage_count'] = 1
            for timestamp, value in states[1:]:
                if value != previous:
                    external['last_state_change_at'] = timestamp
                    if previous == 1 and value == 0:
                        external['outage_count'] += 1
                    previous = value
        latency_values = [value for _, value in latency_series]
        if latency_values:
            external['average_latency_ms'] = round(sum(latency_values) / len(latency_values), 2)
            external['peak_latency_ms'] = round(max(latency_values), 2)
        if profile == 'http':
            status_rows = prometheus_query(f'probe_http_status_code{{{selector}}}')
            expiry_rows = prometheus_query(f'probe_ssl_earliest_cert_expiry{{{selector}}}')
            status_code = first_prometheus_value(status_rows)
            expiry = first_prometheus_value(expiry_rows)
            external['http_status_code'] = round(status_code) if status_code is not None else None
            external['tls_days_remaining'] = (
                round((expiry - end) / 86400, 1) if expiry is not None else None)
        external['status'] = 'ok' if current is not None else 'no_data'
    except Exception as error:
        app.logger.warning('Falha na observabilidade externa do serviço: %s', type(error).__name__)
        external['status'] = 'source_unavailable'

    instrumented_api_target = os.environ.get(
        'CYBERGOV_INSTRUMENTED_API_TARGET', 'http://api:8000/health').strip()
    application = {
        'applicable': asset_type == 'api' and target == instrumented_api_target,
        'status': 'not_applicable',
        'source': 'Prometheus / instrumentação da API', 'requests_per_minute': None,
        'requests_total': None, 'client_errors': None, 'server_errors': None,
        'error_rate_percent': None, 'p95_latency_ms': None, 'database_available': None,
        'request_rate_series': [], 'error_rate_series': [], 'p95_latency_series': [],
        'slow_endpoints': [],
    }
    if application['applicable']:
        counter_filter = f'endpoint!~"{API_OBSERVABILITY_ENDPOINT_FILTER}"'
        counter_selector = '{' + counter_filter + '}'
        try:
            application.update(
                requests_per_minute=scalar(
                    f'sum(rate(cybergov_http_requests_total{counter_selector}[5m])) * 60', None),
                requests_total=scalar(
                    f'sum(increase(cybergov_http_requests_total{counter_selector}[{prom_window}]))', None),
                client_errors=scalar(
                    f'sum(increase(cybergov_http_requests_total{{{counter_filter},status=~"4.."}}[{prom_window}]))', None),
                server_errors=scalar(
                    f'sum(increase(cybergov_http_requests_total{{{counter_filter},status=~"5.."}}[{prom_window}]))', None),
                error_rate_percent=scalar(
                    f'100 * sum(rate(cybergov_http_requests_total{{{counter_filter},status=~"5.."}}[5m])) '
                    f'/ clamp_min(sum(rate(cybergov_http_requests_total{counter_selector}[5m])), 0.000001)', None),
                p95_latency_ms=scalar(
                    f'1000 * histogram_quantile(0.95, sum by (le) '
                    f'(rate(cybergov_http_request_duration_seconds_bucket{{{counter_filter}}}[5m])))', None),
                database_available=(lambda value: value == 1 if value is not None else None)(
                    scalar('max(pg_up)', None)),
            )
            range_expressions = {
                'request_rate_series':
                    f'sum(rate(cybergov_http_requests_total{counter_selector}[5m])) * 60',
                'error_rate_series':
                    f'100 * sum(rate(cybergov_http_requests_total{{{counter_filter},status=~"5.."}}[5m])) '
                    f'/ clamp_min(sum(rate(cybergov_http_requests_total{counter_selector}[5m])), 0.000001)',
                'p95_latency_series':
                    f'1000 * histogram_quantile(0.95, sum by (le) '
                    f'(rate(cybergov_http_request_duration_seconds_bucket{{{counter_filter}}}[5m])))',
            }
            for field, expression in range_expressions.items():
                rows = prometheus_query_range(expression, start, end, step)
                application[field] = finite_series(rows[0].get('values', [])) if rows else []
            endpoint_rows = prometheus_query(
                f'topk(5, 1000 * histogram_quantile(0.95, sum by (le, endpoint) '
                f'(rate(cybergov_http_request_duration_seconds_bucket{{{counter_filter}}}[5m]))))')
            slow_endpoints = []
            for row in endpoint_rows:
                value = first_prometheus_value([row])
                endpoint = row.get('metric', {}).get('endpoint')
                if endpoint and value is not None:
                    slow_endpoints.append({'endpoint': endpoint, 'p95_latency_ms': round(value, 2)})
            application['slow_endpoints'] = sorted(
                slow_endpoints, key=lambda item: item['p95_latency_ms'], reverse=True)[:5]
            present = any(application[field] is not None for field in (
                'requests_per_minute', 'requests_total', 'error_rate_percent', 'p95_latency_ms'))
            application['status'] = 'ok' if present else 'no_data'
        except Exception as error:
            app.logger.warning('Falha na observabilidade interna da API: %s', type(error).__name__)
            application['status'] = 'source_unavailable'

    return jsonify(
        asset={'id': str(asset_id), 'name': name, 'asset_type': asset_type,
               'target': target, 'monitor_profile': profile},
        period=period, collected_at=end, external=external, application=application,
    )


@app.get('/assets/<uuid:asset_id>/agent-policy')
def get_agent_policy(asset_id):
    ensure_assets()
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("""SELECT collect_network,collect_partitions,services,processes,updated_at
                FROM agent_collection_policies WHERE asset_id=%s""", (asset_id,))
            row = cursor.fetchone()
    if not row:
        return jsonify(collect_network=True, collect_partitions=True, services=[], processes=[])
    return jsonify(collect_network=row[0], collect_partitions=row[1], services=row[2], processes=row[3], updated_at=row[4].isoformat())


@app.put('/assets/<uuid:asset_id>/agent-policy')
def put_agent_policy(asset_id):
    if not admin_authorized():
        return jsonify(message='Sessão administrativa inválida ou expirada.'), 401
    ensure_assets()
    try:
        policy = validate_agent_policy(request.get_json(silent=True) or {})
    except ValueError as exc:
        return jsonify(message=str(exc)), 400
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT 1 FROM monitored_assets WHERE id=%s AND active AND monitor_profile='agent'", (asset_id,))
            if not cursor.fetchone():
                return jsonify(message='Servidor com agente não encontrado.'), 404
            cursor.execute("""INSERT INTO agent_collection_policies
                (asset_id,collect_network,collect_partitions,services,processes) VALUES (%s,%s,%s,%s::jsonb,%s::jsonb)
                ON CONFLICT(asset_id) DO UPDATE SET collect_network=EXCLUDED.collect_network,
                    collect_partitions=EXCLUDED.collect_partitions,services=EXCLUDED.services,
                    processes=EXCLUDED.processes,updated_at=NOW()""",
                (asset_id, policy['collect_network'], policy['collect_partitions'],
                 json.dumps(policy['services']), json.dumps(policy['processes'])))
        connection.commit()
    return jsonify({
        **policy,
        'message': 'Política de coleta atualizada. O agente aplicará no próximo heartbeat.',
    })


@app.delete("/assets/<asset_id>")
def delete_asset(asset_id):
    if not admin_authorized():
        return jsonify(error="unauthorized", message="Sessão administrativa inválida ou expirada."), 401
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
        return jsonify(message='Sessão administrativa inválida ou expirada.'), 401
    enabled = (request.get_json(silent=True) or {}).get('enabled') is True
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("""UPDATE monitored_assets SET snmp_enabled=%s,
                    snmp_module=CASE WHEN monitor_profile='syslog' AND %s
                        THEN %s ELSE snmp_module END
                WHERE id=%s AND active AND asset_type IN ('network','iot','server')
                RETURNING name""", (enabled, enabled, PFSENSE_SNMP_MODULES, asset_id))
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
        return jsonify(message='Sessão administrativa inválida ou expirada.'), 401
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
        return jsonify(message='Sessão administrativa inválida ou expirada.'), 401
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
        return jsonify(message='Sessão administrativa inválida ou expirada.'), 401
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
            if found:
                cursor.execute("""SELECT collect_network,collect_partitions,services,processes
                    FROM agent_collection_policies WHERE asset_id=%s""", (asset_id,))
                policy_row = cursor.fetchone()
    if not found:
        return jsonify(message='Agente não autorizado.'), 401
    for resource, value in snapshot['metrics'].items():
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            AGENT_RESOURCE.labels(str(asset_id), resource).set(value)
    AGENT_LAST_SEEN.labels(str(asset_id)).set(time.time())
    policy = {'collect_network': True, 'collect_partitions': True, 'services': [], 'processes': []}
    if policy_row:
        policy = {'collect_network': policy_row[0], 'collect_partitions': policy_row[1],
                  'services': policy_row[2], 'processes': policy_row[3]}
    return jsonify(message='Heartbeat recebido.', interval_seconds=15, collection_policy=policy)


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
                "name": item["metric"].get("check_name") or item["metric"].get("asset_name", instance),
                "asset_id": item["metric"].get("asset_id", ""),
                "asset_type": item["metric"].get("asset_type", "other"),
                "criticality": item["metric"].get("criticality", "medium"),
                "target": instance,
                "available": float(item["value"][1]) == 1,
                "latency_ms": round(latency_by_instance.get(instance, 0), 2),
            })

        total = len(services)
        available = sum(1 for service in services if service["available"])
        active_alerts = normalize_active_alerts(prometheus_alerts())
        summary = {
            "collected_at": int(time.time()),
            "services": services,
            "services_available": available,
            "services_total": total,
            "availability_percent": round((available / total * 100) if total else 0, 2),
            "average_latency_ms": round(sum(s["latency_ms"] for s in services) / total, 2) if total else 0,
            "active_alerts": active_alerts['total'],
            "active_alert_details": active_alerts['alerts'],
            "active_alerts_truncated": active_alerts['truncated'],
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
        'cpu_percent': f'100 - avg(ssCpuIdle{{{selector}}})',
        'memory_percent': f'100 * (1 - max(memAvailReal{{{selector}}}) / max(memTotalReal{{{selector}}}))',
        'storage_percent': f'100 * max(hrStorageUsed{{{selector},hrStorageDescr=~".*(/|root|Root).*"}} / hrStorageSize{{{selector},hrStorageDescr=~".*(/|root|Root).*"}})',
    }
    try:
        series = {}
        for name, expression in expressions.items():
            result = prometheus_query_range(expression, start, end, step)
            series[name] = finite_series(result[0].get('values', []) if result else [])
        available = scalar(f'up{{job="snmp",{selector}}}', default=-1)
        uptime = scalar(f'max(sysUpTime{{{selector}}})', default=-1)
        if uptime < 0:
            uptime = scalar(f'max(hrSystemUptime{{{selector}}})', default=-1)
        cpu_percent = scalar(f'100 - avg(ssCpuIdle{{{selector}}})', default=-1)
        memory_total_kb = scalar(f'max(memTotalReal{{{selector}}})', default=-1)
        memory_available_kb = scalar(f'max(memAvailReal{{{selector}}})', default=-1)
        memory_percent = -1
        if memory_total_kb > 0 and memory_available_kb >= 0:
            memory_percent = max(0, min(100, (memory_total_kb - memory_available_kb) / memory_total_kb * 100))
        storage_percent = scalar(
            f'100 * max(hrStorageUsed{{{selector},hrStorageDescr=~".*(/|root|Root).*"}} '
            f'/ hrStorageSize{{{selector},hrStorageDescr=~".*(/|root|Root).*"}})', default=-1)
        admin_rows = prometheus_query(f'ifAdminStatus{{{selector}}}')
        oper_rows = prometheus_query(f'ifOperStatus{{{selector}}}')
        interface_rows = {}
        for status_kind, rows in (('admin_status', admin_rows), ('oper_status', oper_rows)):
            for row in rows:
                labels = row.get('metric', {})
                index = str(labels.get('ifIndex', ''))
                if not index:
                    continue
                item = interface_rows.setdefault(index, {
                    'index': index,
                    'name': labels.get('ifName') or labels.get('ifDescr') or f'Interface {index}',
                    'description': labels.get('ifDescr') or labels.get('ifName') or '',
                    'alias': labels.get('ifAlias') or '',
                    'admin_status': None,
                    'oper_status': None,
                })
                value = finite_float(row.get('value', [None, None])[1])
                if value is None:
                    continue
                item[status_kind] = int(value)
        interfaces = sorted(interface_rows.values(), key=lambda item: finite_float(item['index'], float('inf')))
        for item in interfaces:
            if item['admin_status'] == 2:
                item['state'] = 'admin_down'
            elif item['admin_status'] == 1 and item['oper_status'] == 1:
                item['state'] = 'up'
            elif item['admin_status'] == 1:
                item['state'] = 'link_down'
            else:
                item['state'] = 'unknown'
        interfaces_up = sum(item['state'] == 'up' for item in interfaces) if interfaces else None
        interfaces_down = sum(item['state'] != 'up' for item in interfaces) if interfaces else None
        return jsonify(
            asset_id=str(asset_id), name=asset[0], target=asset[1], period=period,
            collected_at=end, source='SNMP via Prometheus',
            available=None if available < 0 else available == 1,
            uptime_seconds=None if uptime < 0 else uptime,
            cpu_percent=None if cpu_percent < 0 else round(cpu_percent, 2),
            memory_percent=None if memory_percent < 0 else round(memory_percent, 2),
            memory_total_bytes=None if memory_total_kb < 0 else int(memory_total_kb) * 1024,
            memory_used_bytes=None if memory_percent < 0 else int(max(0, memory_total_kb - memory_available_kb)) * 1024,
            storage_percent=None if storage_percent < 0 else round(storage_percent, 2),
            interfaces_up=interfaces_up, interfaces_down=interfaces_down,
            interfaces=interfaces,
            series=series,
        )
    except Exception as exc:
        app.logger.warning('Falha ao consultar SNMP: %s', type(exc).__name__)
        return jsonify(error='snmp_unavailable', message='Telemetria SNMP temporariamente indisponível.'), 503


def _signal(domain, kind, source, severity, title, detail, **facts):
    item = {
        'domain': domain, 'kind': kind, 'source': source, 'severity': severity,
        'title': title, 'detail': detail,
        'timestamp': facts.pop('timestamp', None) or datetime.now(timezone.utc).isoformat(),
    }
    item.update({key: value for key, value in facts.items() if value is not None})
    return item


def _metric_signal(signals, domain, kind, source, value, threshold, severity, title, unit='%'):
    if value is not None and value >= threshold:
        signals.append(_signal(domain, kind, source, severity, title,
                               f'Valor atual {value:.1f}{unit}; limite operacional {threshold:.1f}{unit}.',
                               value=round(value, 2), unit=unit, threshold=threshold))


def _collect_wazuh_signals(asset, diagnostics):
    signals = []
    try:
        if asset['monitor_profile'] == 'syslog':
            result = network_asset_findings(asset['target'])
        elif asset.get('wazuh_agent_id'):
            result = asset_alerts(asset['wazuh_agent_id'])
        else:
            diagnostics.append({'source': 'wazuh', 'state': 'not_configured'})
            return signals
    except WazuhError as error:
        diagnostics.append({'source': 'wazuh', 'state': 'unavailable', 'reason': str(error)})
        return signals

    alerts = result.get('alerts') or []
    failures = CollectionCounter(str(item.get('source_ip') or 'origem não decodificada')
                                 for item in alerts if item.get('category') == 'authentication_failure')
    successful_sources = {str(item.get('source_ip')) for item in alerts
                          if item.get('category') == 'authentication_success' and item.get('source_ip')}
    for source_ip, count in failures.items():
        if count >= 5:
            signals.append(_signal('security', 'mass_auth_failure', 'Wazuh', 'high',
                'Falhas massivas de autenticação',
                f'{count} falhas da mesma origem nas últimas 24 horas.',
                value=count, unit='eventos', source_ip=source_ip))
            if source_ip in successful_sources:
                signals.append(_signal('security', 'possible_compromise', 'Wazuh', 'critical',
                    'Login aceito após falhas repetidas',
                    'A mesma origem registrou falhas repetidas e um acesso aceito.', source_ip=source_ip))
    for alert in alerts:
        level = int(alert.get('level') or 0)
        category = alert.get('category')
        if category == 'intrusion' or level >= 10:
            signals.append(_signal('security', 'intrusion' if category == 'intrusion' else 'high_alert',
                'Wazuh', 'critical' if level >= 12 else 'high', alert.get('description') or 'Alerta grave',
                f'Regra {alert.get("rule_id") or "não informada"} · nível {level}.',
                timestamp=alert.get('timestamp'), source_ip=alert.get('source_ip'), user=alert.get('user'),
                rule_id=alert.get('rule_id'), level=level))
    diagnostics.append({'source': 'wazuh', 'state': 'queried', 'events': result.get('events_total', 0)})
    return signals[:30]


def _collect_agent_signals(asset, diagnostics):
    signals = []
    last_seen = asset.get('agent_last_seen')
    snapshot = asset.get('agent_snapshot') if isinstance(asset.get('agent_snapshot'), dict) else {}
    if not last_seen:
        if asset['monitor_profile'] == 'agent':
            diagnostics.append({'source': 'agent', 'state': 'no_data'})
        return signals
    age = max(0, time.time() - last_seen.timestamp())
    if age > 120:
        signals.append(_signal('telemetry', 'agent_offline', 'Agente CyberGov', 'medium',
            'Agente sem comunicação', f'Último heartbeat há {int(age)} segundos.', value=int(age), unit='segundos'))
        diagnostics.append({'source': 'agent', 'state': 'stale', 'age_seconds': int(age),
                            'metrics': snapshot.get('metrics') or {}})
        return signals
    metrics = snapshot.get('metrics') if isinstance(snapshot.get('metrics'), dict) else {}
    _metric_signal(signals, 'infrastructure', 'cpu_high', 'Agente CyberGov',
                   finite_float(metrics.get('cpu_percent')), 85, 'high', 'CPU com utilização elevada')
    _metric_signal(signals, 'infrastructure', 'memory_high', 'Agente CyberGov',
                   finite_float(metrics.get('memory_percent')), 85, 'high', 'Memória com utilização elevada')
    _metric_signal(signals, 'infrastructure', 'disk_high', 'Agente CyberGov',
                   finite_float(metrics.get('disk_percent')), 90, 'high', 'Disco próximo da capacidade')
    diagnostics.append({'source': 'agent', 'state': 'queried', 'age_seconds': int(age),
                        'metrics': {key: finite_float(metrics.get(key))
                                    for key in ('cpu_percent', 'memory_percent', 'disk_percent')}})
    return signals


def _collect_prometheus_signals(asset, diagnostics):
    signals = []
    selector = f'asset_id="{asset["id"]}"'
    try:
        firing = scalar(f'sum(ALERTS{{alertstate="firing",{selector}}}) or vector(0)', default=0)
        if firing > 0:
            signals.append(_signal('telemetry', 'prometheus_alert', 'Prometheus', 'high',
                'Regra operacional em alerta', f'{int(firing)} regra(s) em estado firing para o ativo.',
                value=int(firing), unit='alertas'))
        diagnostics.append({'source': 'prometheus_alerts', 'state': 'queried', 'firing': int(firing)})
    except Exception:
        diagnostics.append({'source': 'prometheus_alerts', 'state': 'unavailable'})
    if asset['monitor_profile'] not in {'agent', 'syslog'}:
        try:
            probe = f'probe_success{{job="blackbox",{selector}}}'
            recent = f'{probe} and (time() - timestamp({probe}) < 30)'
            available = scalar(f'min({recent})', default=-1)
            latency = -1
            failed_samples = None
            if available == 0:
                # Match each probe's labels before aggregating to avoid mixing different checks.
                failed_samples = scalar(
                    f'max(count_over_time({probe}[90s]) and (max_over_time({probe}[90s]) == 0)'
                    f' and (({recent}) == 0))', default=0,
                )
                if failed_samples >= 5:
                    signals.append(_signal('availability', 'service_down_sustained', 'Blackbox', 'high',
                        'Indisponibilidade confirmada',
                        f'Uma mesma verificação falhou em {int(failed_samples)} coletas dos últimos 90 segundos.',
                        value=int(failed_samples), unit='coletas', threshold=5))
                else:
                    signals.append(_signal('availability', 'service_down', 'Blackbox', 'high',
                        'Serviço indisponível', 'A verificação externa falhou na última coleta.'))
            elif available == 1:
                duration = f'probe_duration_seconds{{job="blackbox",{selector}}}'
                latency = scalar(f'max({duration} and (({recent}) == 1))', default=-1)
                if latency >= 1:
                    signals.append(_signal('availability', 'latency_high', 'Blackbox', 'medium',
                        'Latência elevada', f'Resposta em {latency * 1000:.0f} ms.',
                        value=round(latency * 1000, 2), unit='ms', threshold=1000))
            diagnostics.append({'source': 'blackbox', 'state': 'queried' if available >= 0 else 'no_data',
                                'available': None if available < 0 else available == 1,
                                'latency_ms': None if latency < 0 else round(latency * 1000, 2),
                                'failed_samples': None if failed_samples is None else int(failed_samples)})
        except Exception:
            diagnostics.append({'source': 'blackbox', 'state': 'unavailable'})
    if not asset.get('snmp_enabled'):
        return signals
    try:
        up = scalar(f'up{{job="snmp",{selector}}}', default=-1)
        if up == 0:
            signals.append(_signal('network', 'snmp_down', 'SNMP', 'high',
                'Dispositivo sem resposta SNMP', 'A última coleta SNMP não respondeu.'))
        cpu = scalar(f'100 - avg(ssCpuIdle{{{selector}}})', default=-1)
        memory = scalar(f'100 * (1 - max(memAvailReal{{{selector}}}) / max(memTotalReal{{{selector}}}))', default=-1)
        storage = scalar(f'100 * max(hrStorageUsed{{{selector}}} / hrStorageSize{{{selector}}})', default=-1)
        _metric_signal(signals, 'network', 'cpu_high', 'SNMP', None if cpu < 0 else cpu, 85, 'high', 'CPU do equipamento elevada')
        _metric_signal(signals, 'network', 'memory_high', 'SNMP', None if memory < 0 else memory, 85, 'high', 'Memória do equipamento elevada')
        _metric_signal(signals, 'network', 'storage_high', 'SNMP', None if storage < 0 else storage, 90, 'high', 'Armazenamento do equipamento elevado')
        admin_rows = prometheus_query(f'ifAdminStatus{{{selector}}}')
        oper_rows = prometheus_query(f'ifOperStatus{{{selector}}}')
        admin = {str(row.get('metric', {}).get('ifIndex')): int(float(row['value'][1])) for row in admin_rows}
        for row in oper_rows:
            labels = row.get('metric', {})
            index = str(labels.get('ifIndex'))
            oper = int(float(row['value'][1]))
            if admin.get(index) == 1 and oper != 1:
                name = labels.get('ifName') or labels.get('ifDescr') or index
                signals.append(_signal('network', 'interface_link_down', 'SNMP', 'high',
                    f'Interface {name} sem link', 'A interface está habilitada administrativamente, mas sem link.',
                    interface=name))
        speeds = {str(row.get('metric', {}).get('ifIndex')): finite_float(row.get('value', [None, None])[1])
                  for row in prometheus_query(f'ifHighSpeed{{{selector}}}')}
        for direction, metric in (('recebido', 'ifHCInOctets'), ('enviado', 'ifHCOutOctets')):
            for row in prometheus_query(f'rate({metric}{{{selector}}}[5m])'):
                labels = row.get('metric', {})
                index = str(labels.get('ifIndex'))
                speed_mbps = speeds.get(index)
                octets_per_second = finite_float(row.get('value', [None, None])[1])
                if not speed_mbps or octets_per_second is None:
                    continue
                utilization = octets_per_second * 8 / (speed_mbps * 1_000_000) * 100
                if utilization >= 80:
                    name = labels.get('ifName') or labels.get('ifDescr') or index
                    signals.append(_signal('network', 'interface_utilization_high', 'SNMP', 'high',
                        f'Interface {name} com alta utilização',
                        f'Tráfego {direction} utiliza {utilization:.1f}% da capacidade nominal.',
                        interface=name, direction=direction, value=round(utilization, 2), unit='%', threshold=80))
        diagnostics.append({'source': 'snmp', 'state': 'queried',
                            'available': None if up < 0 else up == 1,
                            'cpu_percent': None if cpu < 0 else round(cpu, 2),
                            'memory_percent': None if memory < 0 else round(memory, 2),
                            'storage_percent': None if storage < 0 else round(storage, 2),
                            'interfaces_observed': len(oper_rows)})
    except Exception:
        diagnostics.append({'source': 'snmp', 'state': 'unavailable'})
    return signals


def collect_asset_signals(asset):
    diagnostics = []
    signals = (_collect_wazuh_signals(asset, diagnostics) +
               _collect_agent_signals(asset, diagnostics) +
               _collect_prometheus_signals(asset, diagnostics))
    return signals, diagnostics


def _incident_json(row):
    return {
        'id': str(row[0]), 'fingerprint': row[1], 'asset_id': str(row[2]), 'asset_name': row[3],
        'asset_type': row[4], 'target': row[5], 'title': row[6], 'severity': row[7],
        'confidence': row[8], 'status': row[9], 'owner': row[10], 'summary': row[11],
        'recommendation': row[12], 'signals': row[13] or [],
        'first_seen': row[14].isoformat(), 'last_seen': row[15].isoformat(),
        'occurrence_count': row[16], 'updated_at': row[17].isoformat(),
    }


def list_incidents(asset_id=None, status=None):
    where = ['a.active']
    params = []
    if asset_id:
        where.append('i.asset_id=%s')
        params.append(asset_id)
    if status and status != 'all':
        where.append('i.status=%s')
        params.append(status)
    query = """SELECT i.id,i.fingerprint,i.asset_id,a.name,a.asset_type,a.target,
        i.title,i.severity,i.confidence,i.status,i.owner,i.summary,i.recommendation,i.signals,
        i.first_seen,i.last_seen,i.occurrence_count,i.updated_at
        FROM incidents i JOIN monitored_assets a ON a.id=i.asset_id
        WHERE """ + ' AND '.join(where) + """
        ORDER BY CASE i.status WHEN 'open' THEN 0 WHEN 'acknowledged' THEN 1 ELSE 2 END,
                 CASE i.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END,
                 i.last_seen DESC LIMIT 500"""
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(query, params)
            return [_incident_json(row) for row in cursor.fetchall()]


@app.get('/incidents')
def incidents_list():
    if not admin_authorized():
        return jsonify(message='Autenticação necessária para consultar incidentes.'), 401
    ensure_assets()
    asset_id = request.args.get('asset_id')
    if asset_id and asset_id != 'all':
        try:
            asset_id = uuid.UUID(asset_id)
        except ValueError:
            return jsonify(message='Ativo inválido.'), 400
    else:
        asset_id = None
    status = request.args.get('status', 'all')
    if status not in {'all', 'open', 'acknowledged', 'resolved'}:
        return jsonify(message='Estado de incidente inválido.'), 400
    incidents = list_incidents(asset_id, status)
    return jsonify(incidents=incidents, total=len(incidents), source='CyberGov · correlação persistida')


@app.post('/incidents/correlate')
def correlate_incidents():
    if not admin_authorized():
        return jsonify(message='Sessão administrativa inválida ou expirada.'), 401
    ensure_assets()
    selected = str((request.get_json(silent=True) or {}).get('asset_id', 'all'))
    params = []
    where = 'active'
    if selected != 'all':
        try:
            params.append(uuid.UUID(selected))
        except ValueError:
            return jsonify(message='Ativo inválido.'), 400
        where += ' AND id=%s'
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(f"""SELECT id,name,asset_type,target,monitor_profile,owner,criticality,
                agent_last_seen,agent_snapshot,wazuh_agent_id,snmp_enabled
                FROM monitored_assets WHERE {where} ORDER BY name""", params)
            rows = cursor.fetchall()
    assets = [{
        'id': str(row[0]), 'name': row[1], 'asset_type': row[2], 'target': row[3],
        'monitor_profile': row[4], 'owner': row[5], 'criticality': row[6],
        'agent_last_seen': row[7], 'agent_snapshot': row[8], 'wazuh_agent_id': row[9],
        'snmp_enabled': row[10],
    } for row in rows]
    diagnostics = []
    created_or_updated = 0
    with database_connection() as connection:
        with connection.cursor() as cursor:
            for asset in assets:
                signals, source_diagnostics = collect_asset_signals(asset)
                hypotheses = correlate_signals(asset, signals)
                diagnostics.append({'asset_id': asset['id'], 'asset_name': asset['name'],
                                    'signals': len(signals), 'signal_details': signals,
                                    'sources': source_diagnostics, 'incidents': len(hypotheses),
                                    'decision': ('incident_created' if hypotheses else
                                                 'insufficient_correlated_signals')})
                for hypothesis in hypotheses:
                    fingerprint_source = f"{asset['id']}|{hypothesis['rule_key']}|{datetime.now(timezone.utc).date()}"
                    fingerprint = hashlib.sha256(fingerprint_source.encode()).hexdigest()
                    cursor.execute("""INSERT INTO incidents
                        (id,fingerprint,asset_id,title,severity,confidence,owner,summary,recommendation,signals)
                        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb)
                        ON CONFLICT (fingerprint) DO UPDATE SET
                            title=EXCLUDED.title,severity=EXCLUDED.severity,confidence=EXCLUDED.confidence,
                            owner=EXCLUDED.owner,summary=EXCLUDED.summary,recommendation=EXCLUDED.recommendation,
                            signals=EXCLUDED.signals,last_seen=NOW(),occurrence_count=incidents.occurrence_count+1,
                            updated_at=NOW()""",
                        (uuid.uuid4(), fingerprint, uuid.UUID(asset['id']), hypothesis['title'],
                         hypothesis['severity'], hypothesis['confidence'], hypothesis['owner'],
                         hypothesis['summary'], hypothesis['recommendation'], json.dumps(hypothesis['signals'])))
                    created_or_updated += 1
        connection.commit()
    return jsonify(message=f'Correlação concluída: {created_or_updated} incidente(s) criado(s) ou atualizado(s).',
                   incidents=list_incidents(None if selected == 'all' else uuid.UUID(selected)),
                   diagnostics=diagnostics)


@app.patch('/incidents/<uuid:incident_id>')
def update_incident(incident_id):
    if not admin_authorized():
        return jsonify(message='Sessão administrativa inválida ou expirada.'), 401
    ensure_assets()
    status = str((request.get_json(silent=True) or {}).get('status', ''))
    if status not in {'open', 'acknowledged', 'resolved'}:
        return jsonify(message='Estado de incidente inválido.'), 400
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute('UPDATE incidents SET status=%s,updated_at=NOW() WHERE id=%s RETURNING id',
                           (status, incident_id))
            updated = cursor.fetchone()
        connection.commit()
    if not updated:
        return jsonify(message='Incidente não encontrado.'), 404
    return jsonify(message='Estado do incidente atualizado.', id=str(incident_id), status=status)


@app.get('/security/assets')
def security_assets():
    if not admin_authorized():
        return jsonify(message='Autenticação necessária para consultar resultados de segurança.'), 401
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
                if request.args.get('record_snapshot') == '1':
                    record_vulnerability_snapshot(asset_id, item)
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


@app.get('/security/assets/<uuid:asset_id>/events')
def security_events(asset_id):
    if not admin_authorized():
        return jsonify(message='Autenticação necessária para consultar eventos.'), 401
    ensure_assets()
    periods = {'1h': 'now-1h', '24h': 'now-24h', '7d': 'now-7d', '30d': 'now-30d'}
    period = request.args.get('period', '24h')
    if period not in periods:
        return jsonify(message='Período de eventos inválido.'), 400
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute('''SELECT name,owner,target,monitor_profile,wazuh_agent_id
                              FROM monitored_assets WHERE id=%s AND active''', (asset_id,))
            row = cursor.fetchone()
    if not row:
        return jsonify(message='Ativo não encontrado.'), 404
    name, owner, target, monitor_profile, agent_id = row
    try:
        if monitor_profile == 'syslog':
            result = network_asset_findings(target, periods[period])
            source = 'Wazuh Indexer via Syslog'
        elif agent_id:
            result = asset_alerts(agent_id, periods[period])
            source = 'Wazuh Indexer via agente oficial'
        else:
            return jsonify(message='O ativo ainda não possui uma fonte de eventos vinculada.'), 409
    except WazuhError as error:
        return jsonify(message='Não foi possível consultar os eventos de segurança.',
                       reason=str(error)), 503
    return jsonify(asset_id=str(asset_id), name=name, owner=owner, period=period,
                   source=source, queried_at=int(time.time()), **result)


@app.get('/security/assets/<uuid:asset_id>/vulnerabilities')
def security_asset_vulnerabilities(asset_id):
    if not admin_authorized():
        return jsonify(message='Autenticação necessária para consultar vulnerabilidades.'), 401
    ensure_assets()
    severity = request.args.get('severity', '')
    if severity not in {'Critical', 'High', 'Medium', 'Low', 'Unknown'}:
        return jsonify(message='Criticidade inválida.'), 400
    after = request.args.get('after') or None
    try:
        page_size = int(request.args.get('size', '25'))
    except ValueError:
        return jsonify(message='Tamanho da página inválido.'), 400
    if not 1 <= page_size <= 50:
        return jsonify(message='O tamanho da página deve estar entre 1 e 50.'), 400
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute('''SELECT name,owner,wazuh_agent_id
                              FROM monitored_assets WHERE id=%s AND active''', (asset_id,))
            row = cursor.fetchone()
    if not row:
        return jsonify(message='Ativo não encontrado.'), 404
    name, owner, agent_id = row
    if not agent_id:
        return jsonify(message='O ativo ainda não possui um agente de segurança vinculado.'), 409
    try:
        result = asset_vulnerability_page(agent_id, severity, after=after, size=page_size)
    except WazuhError as error:
        reason = str(error)
        if reason in {'invalid_severity', 'invalid_page_size', 'invalid_page_cursor'}:
            return jsonify(message='Parâmetros de paginação inválidos.', reason=reason), 400
        return jsonify(message='Não foi possível consultar a lista de vulnerabilidades.',
                       reason=reason), 503
    return jsonify(asset_id=str(asset_id), name=name, owner=owner, severity=severity,
                   source='Wazuh Indexer · inventário atual · CVEs únicas',
                   queried_at=int(time.time()), **result)


@app.get('/security/assets/<uuid:asset_id>/vulnerability-history')
def vulnerability_history(asset_id):
    if not admin_authorized():
        return jsonify(message='Autenticação necessária para consultar o histórico.'), 401
    ensure_assets()
    periods = {'7d': 7, '30d': 30, '90d': 90, '365d': 365}
    period = request.args.get('period', '90d')
    if period not in periods:
        return jsonify(message='Período de histórico inválido.'), 400
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("""
                SELECT captured_at,total,critical,high,medium,low,unknown
                FROM vulnerability_snapshots
                WHERE asset_id=%s AND source=%s AND captured_at >= NOW() - (%s * INTERVAL '1 day')
                ORDER BY captured_at ASC
                LIMIT 1000
            """, (asset_id, VULNERABILITY_SNAPSHOT_SOURCE, periods[period]))
            rows = cursor.fetchall()
    points = [{
        'captured_at': captured_at.isoformat(), 'total': total,
        'critical': critical, 'high': high, 'medium': medium,
        'low': low, 'unknown': unknown,
    } for captured_at, total, critical, high, medium, low, unknown in rows]
    trend = None
    if len(points) >= 2:
        delta = points[-1]['total'] - points[-2]['total']
        trend = {'delta': delta, 'direction': 'increased' if delta > 0 else 'decreased' if delta < 0 else 'stable'}
    return jsonify(asset_id=str(asset_id), period=period, points=points, trend=trend,
                   source='CyberGov PostgreSQL · snapshots de consultas Wazuh')


@app.get('/security/risk-center')
def risk_center():
    if not admin_authorized():
        return jsonify(message='Autenticação necessária para consultar a Central de Riscos.'), 401
    ensure_assets()
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("""
                SELECT a.id,a.name,a.asset_type,a.monitor_profile,a.criticality,a.owner,a.target,
                       latest.captured_at,latest.total,latest.critical,latest.high,
                       latest.medium,latest.low,latest.unknown,previous.total
                FROM monitored_assets a
                LEFT JOIN LATERAL (
                    SELECT captured_at,total,critical,high,medium,low,unknown
                    FROM vulnerability_snapshots
                    WHERE asset_id=a.id AND source=%s ORDER BY captured_at DESC LIMIT 1
                ) latest ON TRUE
                LEFT JOIN LATERAL (
                    SELECT total FROM vulnerability_snapshots
                    WHERE asset_id=a.id AND source=%s AND captured_at < latest.captured_at
                    ORDER BY captured_at DESC LIMIT 1
                ) previous ON TRUE
                WHERE a.active
                ORDER BY a.name
            """, (VULNERABILITY_SNAPSHOT_SOURCE, VULNERABILITY_SNAPSHOT_SOURCE))
            rows = cursor.fetchall()
            cursor.execute("""
                WITH daily_latest AS (
                    SELECT DISTINCT ON (asset_id, DATE(captured_at))
                           asset_id,DATE(captured_at) AS day,total,critical,high,medium,low,unknown
                    FROM vulnerability_snapshots
                    WHERE source=%s AND captured_at >= NOW() - INTERVAL '30 days'
                    ORDER BY asset_id,DATE(captured_at),captured_at DESC
                )
                SELECT day,SUM(total),SUM(critical),SUM(high),SUM(medium),SUM(low),SUM(unknown),COUNT(DISTINCT asset_id)
                FROM daily_latest GROUP BY day ORDER BY day
            """, (VULNERABILITY_SNAPSHOT_SOURCE,))
            timeline_rows = cursor.fetchall()
    factors = {'critical': 1.4, 'high': 1.2, 'medium': 1.0, 'low': 0.8}
    assets = []
    totals = {'total': 0, 'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'unknown': 0}
    levels = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'unassessed': 0, 'not_covered': 0}
    for row in rows:
        (asset_id, name, asset_type, monitor_profile, criticality, owner, target, captured_at, total,
         critical, high, medium, low, unknown, previous_total) = row
        if captured_at is None:
            level = 'unassessed' if monitor_profile == 'agent' else 'not_covered'
            levels[level] += 1
            assets.append({'asset_id': str(asset_id), 'name': name, 'asset_type': asset_type,
                           'criticality': criticality, 'owner': owner, 'target': target,
                           'monitor_profile': monitor_profile, 'assessed': False,
                           'coverage_applicable': monitor_profile == 'agent',
                           'risk_level': level, 'score': None})
            continue
        values = {'total': total, 'critical': critical, 'high': high, 'medium': medium,
                  'low': low, 'unknown': unknown}
        for key in totals:
            totals[key] += int(values[key] or 0)
        base_score = critical * 10 + high * 5 + medium * 2 + low * 0.5 + unknown
        score = round(base_score * factors.get(criticality, 1.0), 1)
        level = ('critical' if critical > 0 or score >= 50 else
                 'high' if high > 0 or score >= 20 else
                 'medium' if total > 0 else 'low')
        levels[level] += 1
        delta = None if previous_total is None else total - previous_total
        assets.append({'asset_id': str(asset_id), 'name': name, 'asset_type': asset_type,
                       'criticality': criticality, 'owner': owner, 'target': target,
                       'monitor_profile': monitor_profile, 'assessed': True,
                       'coverage_applicable': True, 'captured_at': captured_at.isoformat(), **values,
                       'previous_total': previous_total, 'delta': delta,
                       'trend': None if delta is None else ('increased' if delta > 0 else 'decreased' if delta < 0 else 'stable'),
                       'risk_level': level, 'score': score})
    assets.sort(key=lambda item: (item['assessed'], item['score'] or -1), reverse=True)
    timeline = [{'day': day.isoformat(), 'total': total, 'critical': critical, 'high': high,
                 'medium': medium, 'low': low, 'unknown': unknown, 'assets': asset_count}
                for day, total, critical, high, medium, low, unknown, asset_count in timeline_rows]
    return jsonify(
        generated_at=int(time.time()), assets=assets, totals=totals, risk_levels=levels,
        coverage={'eligible': sum(1 for item in assets if item['coverage_applicable']),
                  'assessed': sum(1 for item in assets if item['assessed'])},
        timeline=timeline,
        methodology={'formula': '(críticas×10 + altas×5 + médias×2 + baixas×0,5 + não informadas) × fator de criticidade do ativo',
                     'factors': factors},
        source='CyberGov PostgreSQL · último snapshot concluído por ativo',
    )


FIREWALL_CONNECTOR_SELECT = """id,name,provider,host,port,alias_name,secret_ciphertext,ca_file,
    protected_networks,max_entries,enabled,verification_status,verified_at,config_version,created_at,updated_at"""
FIREWALL_ERROR_MESSAGES = {
    'firewall_network_allowlist_missing': 'Defina as redes em que o CyberGov pode localizar o firewall.',
    'firewall_destination_invalid': 'O endereço do firewall não pôde ser resolvido com segurança.',
    'firewall_destination_not_allowed': 'O firewall está fora das redes autorizadas para o conector.',
    'firewall_ca_file_not_found': 'A CA pública do pfSense não foi encontrada na pasta de certificados.',
    'firewall_auth_failed': 'O pfSense recusou a chave da API ou as permissões atribuídas a ela.',
    'firewall_api_not_found': 'A API REST v2 não foi encontrada nesse pfSense.',
    'firewall_api_rejected': 'A API do pfSense recusou a operação.',
    'firewall_tls_failed': 'O certificado HTTPS do pfSense não pôde ser validado.',
    'firewall_unreachable': 'O pfSense não respondeu pela conexão segura.',
    'firewall_invalid_response': 'O pfSense retornou uma resposta inesperada.',
    'firewall_alias_not_found': 'O alias configurado não existe no pfSense.',
    'firewall_alias_invalid_type': 'O alias deve ser do tipo Host ou Network.',
    'firewall_alias_limit': 'O alias atingiu o limite de endereços definido no CyberGov.',
    'firewall_entry_not_managed': 'Por segurança, o CyberGov só remove entradas criadas por ele próprio.',
    'firewall_state_mismatch': 'O endereço foi enviado, mas o estado final não pôde ser confirmado.',
    'invalid_target_ip': 'Informe um endereço IPv4 ou IPv6 individual.',
    'protected_target': 'Esse endereço pertence a uma rede protegida e não pode ser bloqueado.',
}


def _firewall_connector_json(row):
    return {
        'id': str(row[0]), 'name': row[1], 'provider': row[2], 'host': row[3], 'port': row[4],
        'alias_name': row[5], 'credential_configured': bool(row[6]), 'ca_file': row[7],
        'protected_networks': row[8] or [], 'max_entries': row[9], 'enabled': row[10],
        'verification_status': row[11], 'verified_at': row[12].isoformat() if row[12] else None,
        'config_version': row[13], 'created_at': row[14].isoformat(), 'updated_at': row[15].isoformat(),
    }


def _load_firewall_connector(connector_id):
    with database_connection() as connection:
        row = connection.execute(
            f'SELECT {FIREWALL_CONNECTOR_SELECT} FROM firewall_connectors WHERE id=%s',
            (connector_id,),
        ).fetchone()
    if not row:
        return None
    item = _firewall_connector_json(row)
    item['secret_ciphertext'] = row[6]
    return item


def _firewall_transport_secure():
    return (_request_is_https()
            or os.environ.get('CYBERGOV_ALLOW_INSECURE_FIREWALL_OPERATIONS', '').strip().lower() == 'true')


def _firewall_error(error, status=503):
    code = str(error)
    message = FIREWALL_ERROR_MESSAGES.get(code, 'A operação no firewall não pôde ser concluída.')
    return jsonify(error=code, message=message), status


@app.get('/firewall/connectors')
def firewall_connectors_list():
    if not admin_authorized():
        return jsonify(message='Sessão administrativa inválida ou expirada.'), 401
    ensure_assets()
    with database_connection() as connection:
        rows = connection.execute(
            f'SELECT {FIREWALL_CONNECTOR_SELECT} FROM firewall_connectors ORDER BY name'
        ).fetchall()
    return jsonify(connectors=[_firewall_connector_json(row) for row in rows],
                   secure_transport=_firewall_transport_secure(), https_transport=_request_is_https())


@app.post('/firewall/connectors')
def firewall_connector_create():
    if not admin_authorized():
        return jsonify(message='Sessão administrativa inválida ou expirada.'), 401
    ensure_assets()
    payload = request.get_json(silent=True) or {}
    try:
        item = validate_firewall_connector_payload(payload)
    except ValueError as error:
        return jsonify(message=f'Campo inválido na configuração: {error}.'), 400
    api_key = str(payload.get('api_key') or '')
    if not api_key:
        return jsonify(message='Informe uma chave de API exclusiva para o CyberGov.'), 400
    if not _firewall_transport_secure():
        return jsonify(error='https_required', message='A chave da API só pode ser enviada pela interface em HTTPS.'), 426
    try:
        ciphertext = encrypt_secret(api_key)
    except (IdentityError, ValueError) as error:
        return _identity_error(error, 400)
    connector_id = uuid.uuid4()
    try:
        with database_connection() as connection:
            connection.execute("""INSERT INTO firewall_connectors
                (id,name,provider,host,port,alias_name,secret_ciphertext,ca_file,protected_networks,
                 max_entries,enabled) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb,%s,%s)""",
                (connector_id, item['name'], item['provider'], item['host'], item['port'],
                 item['alias_name'], ciphertext, item['ca_file'], json.dumps(item['protected_networks']),
                 item['max_entries'], item['enabled']))
            connection.commit()
    except psycopg.errors.UniqueViolation:
        return jsonify(message='Já existe um conector de firewall com esse nome.'), 409
    return jsonify(message='Conector cadastrado. Teste a API antes de bloquear endereços.',
                   id=str(connector_id)), 201


@app.put('/firewall/connectors/<uuid:connector_id>')
def firewall_connector_update(connector_id):
    if not admin_authorized():
        return jsonify(message='Sessão administrativa inválida ou expirada.'), 401
    ensure_assets()
    current = _load_firewall_connector(connector_id)
    if not current:
        return jsonify(message='Conector de firewall não encontrado.'), 404
    payload = request.get_json(silent=True) or {}
    try:
        item = validate_firewall_connector_payload(payload)
    except ValueError as error:
        return jsonify(message=f'Campo inválido na configuração: {error}.'), 400
    supplied_key = str(payload.get('api_key') or '')
    if supplied_key and not _firewall_transport_secure():
        return jsonify(error='https_required', message='A chave da API só pode ser enviada pela interface em HTTPS.'), 426
    changed = any(item[field] != current[field]
                  for field in ('provider','host','port','alias_name','ca_file','protected_networks','max_entries'))
    try:
        ciphertext = encrypt_secret(supplied_key) if supplied_key else (None if changed else current['secret_ciphertext'])
    except (IdentityError, ValueError) as error:
        return _identity_error(error, 400)
    try:
        with database_connection() as connection:
            connection.execute("""UPDATE firewall_connectors SET name=%s,provider=%s,host=%s,port=%s,
                alias_name=%s,secret_ciphertext=%s,ca_file=%s,protected_networks=%s::jsonb,max_entries=%s,
                enabled=%s,verification_status=CASE WHEN %s THEN 'untested' ELSE verification_status END,
                verified_at=CASE WHEN %s THEN NULL ELSE verified_at END,config_version=config_version+1,
                updated_at=NOW() WHERE id=%s""",
                (item['name'], item['provider'], item['host'], item['port'], item['alias_name'], ciphertext,
                 item['ca_file'], json.dumps(item['protected_networks']), item['max_entries'], item['enabled'],
                 changed or bool(supplied_key), changed or bool(supplied_key), connector_id))
            connection.commit()
    except psycopg.errors.UniqueViolation:
        return jsonify(message='Já existe um conector de firewall com esse nome.'), 409
    message = 'Conector atualizado.'
    if changed and not supplied_key:
        message += ' Como o destino mudou, a chave anterior foi removida.'
    if changed or supplied_key:
        message += ' Teste novamente a API.'
    return jsonify(message=message, credential_configured=bool(ciphertext))


@app.post('/firewall/connectors/<uuid:connector_id>/test')
def firewall_connector_test(connector_id):
    if not admin_authorized():
        return jsonify(message='Sessão administrativa inválida ou expirada.'), 401
    ensure_assets()
    connector = _load_firewall_connector(connector_id)
    if not connector or not connector['enabled'] or not connector['secret_ciphertext']:
        return jsonify(message='Ative o conector e cadastre a chave da API.'), 409
    try:
        result = test_firewall(connector, decrypt_secret(connector['secret_ciphertext']))
    except (FirewallError, IdentityError) as error:
        with database_connection() as connection:
            connection.execute("UPDATE firewall_connectors SET verification_status='failed',verified_at=NULL WHERE id=%s", (connector_id,))
            connection.commit()
        return _firewall_error(error) if isinstance(error, FirewallError) else _identity_error(error)
    with database_connection() as connection:
        connection.execute("UPDATE firewall_connectors SET verification_status='ready',verified_at=NOW() WHERE id=%s", (connector_id,))
        connection.commit()
    return jsonify(message='API, certificado e alias de bloqueio validados.', **result)


@app.get('/firewall/connectors/<uuid:connector_id>/blocked')
def firewall_blocked_list(connector_id):
    if not admin_authorized():
        return jsonify(message='Sessão administrativa inválida ou expirada.'), 401
    ensure_assets()
    connector = _load_firewall_connector(connector_id)
    if not connector or connector['verification_status'] != 'ready' or not connector['secret_ciphertext']:
        return jsonify(message='Teste e valide o conector antes de consultar o alias.'), 409
    try:
        addresses = list_blocked_addresses(connector, decrypt_secret(connector['secret_ciphertext']))
    except (FirewallError, IdentityError) as error:
        return _firewall_error(error) if isinstance(error, FirewallError) else _identity_error(error)
    return jsonify(addresses=addresses, total=len(addresses), alias_name=connector['alias_name'])


@app.post('/firewall/connectors/<uuid:connector_id>/actions')
def firewall_action(connector_id):
    if not admin_authorized():
        return jsonify(message='Sessão administrativa inválida ou expirada.'), 401
    if not _firewall_transport_secure():
        return jsonify(error='https_required', message='Bloqueio e liberação de IPs exigem acesso HTTPS ao CyberGov.'), 426
    ensure_assets()
    connector = _load_firewall_connector(connector_id)
    if not connector or connector['verification_status'] != 'ready' or not connector['secret_ciphertext']:
        return jsonify(message='Conector não encontrado ou ainda não validado.'), 409
    payload = request.get_json(silent=True) or {}
    action = str(payload.get('action') or '').lower()
    reason = str(payload.get('reason') or '').strip()
    target_ip = str(payload.get('target_ip') or '').strip()
    if action not in {'block','unblock'} or not 8 <= len(reason) <= 500:
        return jsonify(message='Informe a ação e uma justificativa de pelo menos oito caracteres.'), 400
    if str(payload.get('confirmation') or '').strip() != target_ip:
        return jsonify(message='Digite exatamente o endereço IP para confirmar a ação.'), 400
    incident_id = None
    if payload.get('incident_id'):
        try:
            incident_id = uuid.UUID(str(payload['incident_id']))
        except ValueError:
            return jsonify(message='Incidente inválido.'), 400
    action_id, correlation_id = uuid.uuid4(), uuid.uuid4()
    try:
        with database_connection() as connection:
            connection.execute("""INSERT INTO firewall_actions
                (id,connector_id,target_ip,action,origin,actor,reason,incident_id,status,correlation_id,evidence)
                VALUES(%s,%s,%s,%s,'manual',%s,%s,%s,'pending',%s,%s::jsonb)""",
                (action_id, connector_id, target_ip, action, g.auth_actor, reason, incident_id,
                 correlation_id, json.dumps({'alias_name':connector['alias_name'],
                                             'connector_version':connector['config_version']})))
            connection.commit()
    except psycopg.errors.UniqueViolation:
        return jsonify(message='Já existe uma ação em andamento nesse conector. Aguarde a confirmação do pfSense.'), 409
    except psycopg.errors.InvalidTextRepresentation:
        return jsonify(message='Informe um endereço IP válido.'), 400
    try:
        result = set_address_blocked(connector, decrypt_secret(connector['secret_ciphertext']),
                                     target_ip, action == 'block', correlation_id)
        status = 'succeeded' if result['changed'] else 'no_op'
        with database_connection() as connection:
            connection.execute("""UPDATE firewall_actions SET previous_blocked=%s,resulting_blocked=%s,
                status=%s,completed_at=NOW() WHERE id=%s""",
                (result['previous_blocked'], result['blocked'], status, action_id))
            connection.commit()
    except (FirewallError, IdentityError) as error:
        code = str(error)
        denied = code == 'protected_target'
        uncertain = code in {'firewall_unreachable','firewall_invalid_response','firewall_state_mismatch'}
        with database_connection() as connection:
            connection.execute("UPDATE firewall_actions SET status=%s,error_code=%s,completed_at=NOW() WHERE id=%s",
                               ('denied' if denied else 'unknown' if uncertain else 'failed', code, action_id))
            connection.commit()
        return (_firewall_error(error, 403 if denied else 503) if isinstance(error, FirewallError)
                else _identity_error(error))
    return jsonify(message=('Endereço adicionado ao alias de bloqueio.' if action == 'block' and result['changed']
                            else 'Endereço removido do alias de bloqueio.' if result['changed']
                            else 'O endereço já estava no estado solicitado; nenhuma alteração foi feita.'),
                   status=status, action_id=str(action_id), correlation_id=str(correlation_id), **result)


@app.get('/firewall/actions')
def firewall_actions_list():
    if not admin_authorized():
        return jsonify(message='Sessão administrativa inválida ou expirada.'), 401
    ensure_assets()
    connector = request.args.get('connector_id')
    where, params = '', []
    if connector:
        try:
            params.append(uuid.UUID(connector))
        except ValueError:
            return jsonify(message='Conector de firewall inválido.'), 400
        where = 'WHERE a.connector_id=%s'
    with database_connection() as connection:
        rows = connection.execute(f"""SELECT a.id,a.connector_id,c.name,host(a.target_ip),a.action,a.origin,
            a.actor,a.reason,a.incident_id,a.previous_blocked,a.resulting_blocked,a.status,a.error_code,
            a.correlation_id,a.created_at,a.completed_at FROM firewall_actions a
            LEFT JOIN firewall_connectors c ON c.id=a.connector_id {where}
            ORDER BY a.created_at DESC LIMIT 100""", params).fetchall()
    actions = [{'id':str(row[0]),'connector_id':str(row[1]) if row[1] else None,
                'connector_name':row[2] or 'Conector removido','target_ip':row[3],'action':row[4],
                'origin':row[5],'actor':row[6],'reason':row[7],
                'incident_id':str(row[8]) if row[8] else None,'previous_blocked':row[9],
                'resulting_blocked':row[10],'status':row[11],'error_code':row[12],
                'correlation_id':str(row[13]),'created_at':row[14].isoformat(),
                'completed_at':row[15].isoformat() if row[15] else None} for row in rows]
    return jsonify(actions=actions,total=len(actions))


IDENTITY_CONNECTOR_SELECT = """id,name,provider,host,port,domain,base_dn,bind_username,
    secret_ciphertext,ca_file,certificate_name,enabled,verification_status,verified_at,
    config_version,created_at,updated_at"""
IDENTITY_ERROR_MESSAGES = {
    'connector_key_missing': 'Defina a chave de proteção do conector antes de cadastrar a credencial.',
    'connector_key_invalid': 'A chave de proteção do conector é inválida.',
    'connector_secret_invalid': 'A credencial armazenada não pôde ser aberta. Cadastre-a novamente.',
    'ca_file_not_found': 'O certificado da autoridade do AD não foi encontrado na pasta de certificados.',
    'identity_network_allowlist_missing': 'Defina a rede autorizada para conectores de identidade.',
    'identity_destination_invalid': 'O endereço do diretório não pôde ser resolvido com segurança.',
    'identity_destination_not_allowed': 'O servidor está fora das redes autorizadas para identidade.',
    'ldap_dependency_missing': 'O suporte a Active Directory não está instalado na API.',
    'bind_failed': 'O AD recusou a conta técnica ou a senha.',
    'directory_unreachable': 'O servidor de identidade não respondeu pela conexão segura.',
    'directory_connection_failed': 'Não foi possível estabelecer uma conexão LDAPS validada.',
    'base_dn_not_found': 'A base de pesquisa não foi encontrada com essa conta técnica.',
    'directory_search_failed': 'O diretório recusou a pesquisa de usuários.',
    'user_reference_invalid': 'A seleção do usuário expirou. Pesquise a conta novamente.',
    'user_not_found': 'A conta não foi encontrada ou mudou desde a pesquisa.',
    'protected_account': 'Esta conta está na lista de identidades protegidas.',
    'connector_account': 'A própria conta técnica do conector não pode ser suspensa.',
    'privileged_group': 'Contas de grupos administrativos não podem ser suspensas pelo CyberGov.',
    'directory_modify_failed': 'O AD recusou a alteração. Verifique a delegação da conta técnica.',
    'directory_verify_failed': 'A alteração foi enviada, mas o estado não pôde ser relido.',
    'directory_state_mismatch': 'O estado observado após a alteração não corresponde ao solicitado.',
}


def _identity_connector_json(row):
    return {
        'id': str(row[0]), 'name': row[1], 'provider': row[2], 'host': row[3], 'port': row[4],
        'domain': row[5], 'base_dn': row[6], 'bind_username': row[7],
        'credential_configured': bool(row[8]), 'ca_file': row[9], 'certificate_name': row[10],
        'enabled': row[11], 'verification_status': row[12],
        'verified_at': row[13].isoformat() if row[13] else None, 'config_version': row[14],
        'created_at': row[15].isoformat(), 'updated_at': row[16].isoformat(),
    }


def _identity_connector_internal(row):
    item = _identity_connector_json(row)
    item['secret_ciphertext'] = row[8]
    return item


def _load_identity_connector(connector_id):
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(f'SELECT {IDENTITY_CONNECTOR_SELECT} FROM identity_connectors WHERE id=%s',
                           (connector_id,))
            row = cursor.fetchone()
    return _identity_connector_internal(row) if row else None


def _identity_policy(connector_id):
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("""SELECT mode,failure_threshold,window_minutes,minimum_rule_level,
                require_success_after_failures,cooldown_minutes,max_actions_per_hour,
                trusted_agent_names,protected_accounts,dry_run,updated_at
                FROM identity_policies WHERE connector_id=%s""",
                (connector_id,))
            row = cursor.fetchone()
    if not row:
        return None
    return {
        'mode': row[0], 'failure_threshold': row[1], 'window_minutes': row[2],
        'minimum_rule_level': row[3], 'require_success_after_failures': row[4],
        'cooldown_minutes': row[5], 'max_actions_per_hour': row[6],
        'trusted_agent_names': row[7] or [], 'protected_accounts': row[8] or [],
        'dry_run': row[9], 'updated_at': row[10].isoformat(),
    }


def _identity_request_is_https():
    forwarded = request.headers.get('X-Forwarded-Proto', '').split(',', 1)[0].strip().lower()
    return request.is_secure or forwarded == 'https'


def _identity_transport_secure():
    return (_identity_request_is_https()
            or os.environ.get('CYBERGOV_ALLOW_INSECURE_IDENTITY_OPERATIONS', '').lower() == 'true')


def _identity_error(error, status=503):
    code = str(error)
    message = IDENTITY_ERROR_MESSAGES.get(code, 'A operação de identidade não pôde ser concluída.')
    return jsonify(error=code, message=message), status


@app.after_request
def identity_no_store(response):
    if request.path.startswith('/identity/') or request.path.startswith('/firewall/'):
        response.headers['Cache-Control'] = 'no-store, max-age=0'
        response.headers['Pragma'] = 'no-cache'
    return response


@app.get('/identity/connectors')
def identity_connectors_list():
    if not admin_authorized():
        return jsonify(message='Sessão administrativa inválida ou expirada.'), 401
    ensure_assets()
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(f'SELECT {IDENTITY_CONNECTOR_SELECT} FROM identity_connectors ORDER BY name')
            rows = cursor.fetchall()
    return jsonify(connectors=[_identity_connector_json(row) for row in rows],
                   secure_transport=_identity_transport_secure(),
                   https_transport=_identity_request_is_https(),
                   insecure_override=(not _identity_request_is_https() and _identity_transport_secure()),
                   bootstrap_credential_available=bool(read_secret('identity_bootstrap_password', required=False)))


@app.post('/identity/connectors')
def identity_connector_create():
    if not admin_authorized():
        return jsonify(message='Sessão administrativa inválida ou expirada.'), 401
    ensure_assets()
    payload = request.get_json(silent=True) or {}
    try:
        item = validate_connector_payload(payload)
    except ValueError as error:
        return jsonify(message=f'Campo inválido na configuração: {error}.'), 400
    supplied_password = str(payload.get('password') or '')
    bootstrap_password = read_secret('identity_bootstrap_password', required=False)
    with database_connection() as connection:
        existing_connectors = connection.execute('SELECT count(*) FROM identity_connectors').fetchone()[0]
    password = supplied_password or (bootstrap_password if existing_connectors == 0 else '')
    if supplied_password and not _identity_transport_secure():
        return jsonify(error='https_required', message='A senha do AD só pode ser enviada pela interface em HTTPS.'), 426
    try:
        ciphertext = encrypt_secret(password) if password else None
    except (IdentityError, ValueError) as error:
        return _identity_error(error, 400)
    connector_id = uuid.uuid4()
    try:
        with database_connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute("""INSERT INTO identity_connectors
                    (id,name,provider,host,port,domain,base_dn,bind_username,secret_ciphertext,
                     ca_file,certificate_name,enabled) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                    (connector_id, item['name'], item['provider'], item['host'], item['port'],
                     item['domain'], item['base_dn'], item['bind_username'], ciphertext,
                     item['ca_file'], item['certificate_name'], item['enabled']))
                cursor.execute('INSERT INTO identity_policies(connector_id) VALUES(%s)', (connector_id,))
            connection.commit()
    except psycopg.errors.UniqueViolation:
        return jsonify(message='Já existe uma fonte de identidade com esse nome.'), 409
    return jsonify(message='Fonte de identidade cadastrada. Teste a conexão antes de usá-la.',
                   id=str(connector_id), credential_configured=bool(ciphertext)), 201


@app.put('/identity/connectors/<uuid:connector_id>')
def identity_connector_update(connector_id):
    if not admin_authorized():
        return jsonify(message='Sessão administrativa inválida ou expirada.'), 401
    ensure_assets()
    current = _load_identity_connector(connector_id)
    if not current:
        return jsonify(message='Fonte de identidade não encontrada.'), 404
    payload = request.get_json(silent=True) or {}
    try:
        item = validate_connector_payload(payload)
    except ValueError as error:
        return jsonify(message=f'Campo inválido na configuração: {error}.'), 400
    supplied_password = str(payload.get('password') or '')
    if supplied_password and not _identity_transport_secure():
        return jsonify(error='https_required', message='A senha do AD só pode ser enviada pela interface em HTTPS.'), 426
    sensitive_fields = ('provider', 'host', 'port', 'domain', 'base_dn', 'bind_username',
                        'ca_file', 'certificate_name')
    changed = any(item[field] != current[field] for field in sensitive_fields)
    try:
        if supplied_password:
            ciphertext = encrypt_secret(supplied_password)
        elif changed:
            ciphertext = None
        else:
            ciphertext = current['secret_ciphertext']
    except (IdentityError, ValueError) as error:
        return _identity_error(error, 400)
    try:
        with database_connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute("""UPDATE identity_connectors SET
                    name=%s,provider=%s,host=%s,port=%s,domain=%s,base_dn=%s,bind_username=%s,
                    secret_ciphertext=%s,ca_file=%s,certificate_name=%s,enabled=%s,
                    verification_status=CASE WHEN %s THEN 'untested' ELSE verification_status END,
                    verified_at=CASE WHEN %s THEN NULL ELSE verified_at END,
                    config_version=config_version+1,updated_at=NOW() WHERE id=%s""",
                    (item['name'], item['provider'], item['host'], item['port'], item['domain'],
                     item['base_dn'], item['bind_username'], ciphertext, item['ca_file'],
                     item['certificate_name'], item['enabled'], changed or bool(supplied_password),
                     changed or bool(supplied_password), connector_id))
                if changed or supplied_password:
                    cursor.execute("""UPDATE identity_policies SET mode='off',dry_run=TRUE,updated_at=NOW()
                                      WHERE connector_id=%s""", (connector_id,))
            connection.commit()
    except psycopg.errors.UniqueViolation:
        return jsonify(message='Já existe uma fonte de identidade com esse nome.'), 409
    message = 'Fonte atualizada.'
    if changed and not supplied_password:
        message += ' Como o destino mudou, a credencial anterior foi removida e a automação desligada.'
    elif changed or supplied_password:
        message += ' Teste novamente a conexão; a automação foi desligada por segurança.'
    return jsonify(message=message, credential_configured=bool(ciphertext))


@app.post('/identity/connectors/<uuid:connector_id>/test')
def identity_connector_test(connector_id):
    if not admin_authorized():
        return jsonify(message='Sessão administrativa inválida ou expirada.'), 401
    ensure_assets()
    connector = _load_identity_connector(connector_id)
    if not connector:
        return jsonify(message='Fonte de identidade não encontrada.'), 404
    if not connector['enabled'] or not connector['secret_ciphertext']:
        return jsonify(message='Ative a fonte e cadastre a credencial da conta técnica.'), 409
    try:
        result = test_directory(connector, decrypt_secret(connector['secret_ciphertext']))
    except IdentityError as error:
        with database_connection() as connection:
            connection.execute("UPDATE identity_connectors SET verification_status='failed',verified_at=NULL WHERE id=%s",
                               (connector_id,))
            connection.commit()
        return _identity_error(error)
    with database_connection() as connection:
        connection.execute("UPDATE identity_connectors SET verification_status='ready',verified_at=NOW() WHERE id=%s",
                           (connector_id,))
        connection.commit()
    return jsonify(message='Conexão LDAPS validada, inclusive certificado e base de pesquisa.', **result)


@app.get('/identity/connectors/<uuid:connector_id>/users')
def identity_users_search(connector_id):
    if not admin_authorized():
        return jsonify(message='Sessão administrativa inválida ou expirada.'), 401
    ensure_assets()
    connector = _load_identity_connector(connector_id)
    if not connector:
        return jsonify(message='Fonte de identidade não encontrada.'), 404
    if connector['verification_status'] != 'ready' or not connector['secret_ciphertext']:
        return jsonify(message='Teste e valide a fonte antes de pesquisar usuários.'), 409
    query = request.args.get('q', '').strip()
    if len(query) < 2:
        return jsonify(message='Digite pelo menos dois caracteres para pesquisar.'), 400
    policy = _identity_policy(connector_id) or {}
    try:
        users = search_directory_users(connector, decrypt_secret(connector['secret_ciphertext']), query,
                                       policy.get('protected_accounts') or [], limit=20)
        safe_users = [{
            'id': issue_user_ref(connector_id, item['distinguished_name'], item['username']),
            'username': item['username'], 'display_name': item['display_name'],
            'user_principal_name': item['user_principal_name'], 'enabled': item['enabled'],
            'locked': item['locked'],
            'protected': bool(item['protection_reason']),
            'protection_reason': item['protection_reason'],
        } for item in users]
    except (IdentityError, ValueError) as error:
        return _identity_error(error)
    return jsonify(users=safe_users, total=len(safe_users), source=connector['name'])


def _identity_action_permitted_to_enable(connector_id, username):
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("""SELECT action,status FROM identity_actions
                WHERE connector_id=%s AND lower(username)=lower(%s)
                  AND action IN ('disable','enable')
                  AND status IN ('succeeded','no_op') ORDER BY created_at DESC LIMIT 1""",
                (connector_id, username))
            row = cursor.fetchone()
            return bool(row and row[0] == 'disable' and row[1] == 'succeeded')


@app.post('/identity/connectors/<uuid:connector_id>/users/action')
def identity_user_action(connector_id):
    if not admin_authorized():
        return jsonify(message='Sessão administrativa inválida ou expirada.'), 401
    if not _identity_transport_secure():
        return jsonify(error='https_required', message='Bloqueio e desbloqueio de contas exigem acesso HTTPS ao CyberGov.'), 426
    ensure_assets()
    connector = _load_identity_connector(connector_id)
    if not connector or connector['verification_status'] != 'ready' or not connector['secret_ciphertext']:
        return jsonify(message='Fonte de identidade não encontrada ou ainda não validada.'), 409
    payload = request.get_json(silent=True) or {}
    action = str(payload.get('action', '')).lower()
    reason = str(payload.get('reason', '')).strip()
    if action not in {'disable', 'enable', 'unlock'} or not 8 <= len(reason) <= 500:
        return jsonify(message='Informe a ação e uma justificativa de pelo menos oito caracteres.'), 400
    try:
        reference = read_user_ref(payload.get('user_id', ''), connector_id)
    except IdentityError as error:
        return _identity_error(error, 400)
    username = reference['username']
    if str(payload.get('confirmation', '')).strip().casefold() != username.casefold():
        return jsonify(message='Digite exatamente o login do usuário para confirmar a ação.'), 400
    if action == 'enable' and not _identity_action_permitted_to_enable(connector_id, username):
        return jsonify(message='Por segurança, o CyberGov só reativa contas que ele próprio suspendeu com sucesso.'), 409
    incident_id = None
    if payload.get('incident_id'):
        try:
            incident_id = uuid.UUID(str(payload['incident_id']))
        except ValueError:
            return jsonify(message='Incidente inválido.'), 400
    correlation_id, action_id = uuid.uuid4(), uuid.uuid4()
    try:
        with database_connection() as connection:
            connection.execute("""INSERT INTO identity_actions
                (id,connector_id,username,action,origin,actor,reason,incident_id,status,correlation_id)
                VALUES(%s,%s,%s,%s,'manual',%s,%s,%s,'pending',%s)""",
                (action_id, connector_id, username, action, g.auth_actor,
                 reason, incident_id, correlation_id))
            connection.commit()
    except psycopg.errors.UniqueViolation:
        return jsonify(message='Já existe uma ação em andamento para esta conta. Aguarde a conclusão.'), 409
    policy = _identity_policy(connector_id) or {}
    try:
        password = decrypt_secret(connector['secret_ciphertext'])
        if action == 'unlock':
            result = unlock_directory_user(
                connector, password, reference['dn'],
                policy.get('protected_accounts') or [], dry_run=False,
            )
        else:
            result = set_directory_user_enabled(
                connector, password, reference['dn'], action == 'enable',
                policy.get('protected_accounts') or [], dry_run=False,
            )
        status = 'succeeded' if result['changed'] else 'no_op'
        with database_connection() as connection:
            connection.execute("""UPDATE identity_actions SET display_name=%s,previous_enabled=%s,
                resulting_enabled=%s,previous_locked=%s,resulting_locked=%s,status=%s,
                completed_at=NOW() WHERE id=%s""",
                (result['display_name'], result.get('previous_enabled', result['enabled']), result['enabled'],
                 result.get('previous_locked', result.get('locked')),
                 result.get('locked'), status, action_id))
            connection.commit()
    except IdentityError as error:
        code = str(error)
        status = 'denied' if code in {'protected_account','connector_account','privileged_group'} else 'failed'
        with database_connection() as connection:
            connection.execute("""UPDATE identity_actions SET status=%s,error_code=%s,completed_at=NOW() WHERE id=%s""",
                               (status, code, action_id))
            connection.commit()
        return _identity_error(error, 403 if status == 'denied' else 503)
    success_message = ('Bloqueio de login removido no diretório.' if action == 'unlock'
                       else 'Conta atualizada no diretório.')
    no_op_message = ('A conta não estava bloqueada por tentativas; nenhuma alteração foi feita.'
                     if action == 'unlock'
                     else 'A conta já estava no estado solicitado; nenhuma alteração foi feita.')
    return jsonify(message=(success_message if status == 'succeeded' else no_op_message),
                   action_id=str(action_id), correlation_id=str(correlation_id),
                   username=username, enabled=result['enabled'], locked=result.get('locked'), status=status)


@app.get('/identity/actions')
def identity_actions_list():
    if not admin_authorized():
        return jsonify(message='Sessão administrativa inválida ou expirada.'), 401
    ensure_assets()
    connector = request.args.get('connector_id')
    params, where = [], ''
    if connector:
        try:
            params.append(uuid.UUID(connector))
        except ValueError:
            return jsonify(message='Fonte de identidade inválida.'), 400
        where = 'WHERE a.connector_id=%s'
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(f"""SELECT a.id,a.connector_id,c.name,a.username,a.display_name,a.action,a.origin,
                a.actor,a.reason,a.incident_id,a.previous_enabled,a.resulting_enabled,a.status,a.error_code,
                a.correlation_id,a.created_at,a.completed_at,a.previous_locked,a.resulting_locked
                FROM identity_actions a
                LEFT JOIN identity_connectors c ON c.id=a.connector_id {where}
                ORDER BY a.created_at DESC LIMIT 100""", params)
            rows = cursor.fetchall()
    actions = [{
        'id': str(row[0]), 'connector_id': str(row[1]) if row[1] else None,
        'connector_name': row[2] or 'Fonte removida', 'username': row[3], 'display_name': row[4],
        'action': row[5], 'origin': row[6], 'actor': row[7], 'reason': row[8],
        'incident_id': str(row[9]) if row[9] else None, 'previous_enabled': row[10],
        'resulting_enabled': row[11], 'status': row[12], 'error_code': row[13],
        'correlation_id': str(row[14]), 'created_at': row[15].isoformat(),
        'completed_at': row[16].isoformat() if row[16] else None,
        'previous_locked': row[17], 'resulting_locked': row[18],
    } for row in rows]
    return jsonify(actions=actions, total=len(actions))


@app.get('/identity/connectors/<uuid:connector_id>/policy')
def identity_policy_get(connector_id):
    if not admin_authorized():
        return jsonify(message='Sessão administrativa inválida ou expirada.'), 401
    ensure_assets()
    if not _load_identity_connector(connector_id):
        return jsonify(message='Fonte de identidade não encontrada.'), 404
    policy = _identity_policy(connector_id)
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("""SELECT last_started_at,last_completed_at,status,error_code,evaluated_events,
                proposed_actions FROM identity_worker_state WHERE singleton=TRUE""")
            worker = cursor.fetchone()
    return jsonify(**policy, worker={
        'last_started_at': worker[0].isoformat() if worker and worker[0] else None,
        'last_completed_at': worker[1].isoformat() if worker and worker[1] else None,
        'status': worker[2] if worker else 'never_run', 'error_code': worker[3] if worker else None,
        'evaluated_events': worker[4] if worker else 0, 'proposed_actions': worker[5] if worker else 0,
    })


@app.put('/identity/connectors/<uuid:connector_id>/policy')
def identity_policy_update(connector_id):
    if not admin_authorized():
        return jsonify(message='Sessão administrativa inválida ou expirada.'), 401
    ensure_assets()
    connector = _load_identity_connector(connector_id)
    if not connector:
        return jsonify(message='Fonte de identidade não encontrada.'), 404
    payload = request.get_json(silent=True) or {}
    mode = str(payload.get('mode', 'approval_required'))
    if mode not in {'off', 'approval_required', 'automatic'}:
        return jsonify(message='Modo de automação inválido.'), 400
    try:
        threshold = int(payload.get('failure_threshold', 8))
        window = int(payload.get('window_minutes', 10))
        level = int(payload.get('minimum_rule_level', 8))
        cooldown = int(payload.get('cooldown_minutes', 60))
        max_actions = int(payload.get('max_actions_per_hour', 3))
    except (TypeError, ValueError):
        return jsonify(message='Os limites da política devem ser números inteiros.'), 400
    if not (3 <= threshold <= 100 and 5 <= window <= 60 and 1 <= level <= 15
            and 15 <= cooldown <= 1440 and 1 <= max_actions <= 20):
        return jsonify(message='Um ou mais limites da política estão fora da faixa segura.'), 400
    protected = payload.get('protected_accounts') or []
    trusted_agents = payload.get('trusted_agent_names') or []
    if not isinstance(protected, list) or len(protected) > 100 or not isinstance(trusted_agents, list) or len(trusted_agents) > 100:
        return jsonify(message='A lista de contas protegidas é inválida.'), 400
    protected = sorted({str(item).strip() for item in protected if 1 <= len(str(item).strip()) <= 256})
    trusted_agents = sorted({str(item).strip() for item in trusted_agents if 1 <= len(str(item).strip()) <= 128})
    dry_run = payload.get('dry_run') in {True, 1, '1', 'true', 'on'}
    if mode == 'automatic' and connector['verification_status'] != 'ready':
        return jsonify(message='Valide o conector antes de selecionar o modo automático.'), 409
    if mode == 'automatic' and not trusted_agents:
        return jsonify(message='Informe ao menos um agente Wazuh confiável, como o controlador de domínio.'), 409
    if mode == 'automatic' and not dry_run:
        if not _identity_transport_secure():
            return jsonify(message='Ativação automática real exige acesso HTTPS ao CyberGov.'), 426
        if payload.get('confirmation') != 'ATIVAR BLOQUEIO AUTOMATICO':
            return jsonify(message='Digite ATIVAR BLOQUEIO AUTOMATICO para confirmar o modo real.'), 400
    with database_connection() as connection:
        connection.execute("""UPDATE identity_policies SET mode=%s,failure_threshold=%s,
            window_minutes=%s,minimum_rule_level=%s,require_success_after_failures=%s,
            cooldown_minutes=%s,max_actions_per_hour=%s,trusted_agent_names=%s::jsonb,
            protected_accounts=%s::jsonb,dry_run=%s,updated_at=NOW() WHERE connector_id=%s""",
            (mode, threshold, window, level,
             payload.get('require_success_after_failures') in {True, 1, '1', 'true', 'on'},
             cooldown, max_actions, json.dumps(trusted_agents), json.dumps(protected), dry_run, connector_id))
        connection.commit()
    return jsonify(message=('Política salva em simulação; nenhuma conta será alterada.' if dry_run
                            else 'Política salva. O worker poderá suspender contas que atendam a todos os critérios.'),
                   mode=mode, dry_run=dry_run)


def _notification_secret_transport_allowed():
    return (_request_is_https()
            or os.environ.get('CYBERGOV_ALLOW_INSECURE_NOTIFICATION_SETUP', '').strip().lower() == 'true')


def _notification_channel_json(row):
    return {
        'id': str(row[0]), 'name': row[1], 'recipient_email': row[2],
        'sender_email': row[3], 'smtp_host': row[4], 'smtp_port': row[5],
        'security': row[6], 'smtp_username': row[7], 'has_password': bool(row[8]),
        'enabled': row[9], 'verification_status': row[10],
        'verified_at': row[11].isoformat() if row[11] else None,
        'created_at': row[12].isoformat(), 'updated_at': row[13].isoformat(),
    }


def _load_notification_channel(channel_id):
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("""SELECT id,name,recipient_email,sender_email,smtp_host,smtp_port,
                security,smtp_username,secret_ciphertext,enabled,verification_status,
                verified_at,created_at,updated_at FROM notification_channels WHERE id=%s""",
                           (channel_id,))
            return cursor.fetchone()


@app.get('/notification-channels')
def notification_channels_list():
    ensure_assets()
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("""SELECT id,name,recipient_email,sender_email,smtp_host,smtp_port,
                security,smtp_username,secret_ciphertext,enabled,verification_status,
                verified_at,created_at,updated_at FROM notification_channels ORDER BY name""")
            channels = [_notification_channel_json(row) for row in cursor.fetchall()]
    return jsonify(channels=channels, secure_transport=_request_is_https(),
                   secret_transport_allowed=_notification_secret_transport_allowed())


@app.post('/notification-channels')
def notification_channel_create():
    ensure_assets()
    payload = request.get_json(silent=True) or {}
    try:
        values = validate_channel_payload(payload)
    except ValueError:
        return jsonify(message='Revise o destinatário e os dados do servidor de e-mail.'), 400
    password = str(payload.get('password') or '')
    if password and not values['smtp_username']:
        return jsonify(message='Informe o usuário SMTP ou deixe a senha vazia para um relay sem autenticação.'), 400
    if values['smtp_username'] and not password:
        return jsonify(message='Informe a senha do servidor SMTP.'), 400
    if password and not _notification_secret_transport_allowed():
        return jsonify(message='Use HTTPS para cadastrar a senha do servidor de e-mail.'), 426
    try:
        ciphertext = encrypt_secret(password) if password else None
        channel_id = uuid.uuid4()
        with database_connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute("""INSERT INTO notification_channels
                    (id,name,recipient_email,sender_email,smtp_host,smtp_port,security,
                     smtp_username,secret_ciphertext,enabled)
                    VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                    RETURNING id,name,recipient_email,sender_email,smtp_host,smtp_port,security,
                              smtp_username,secret_ciphertext,enabled,verification_status,
                              verified_at,created_at,updated_at""",
                    (channel_id, values['name'], values['recipient_email'], values['sender_email'],
                     values['smtp_host'], values['smtp_port'], values['security'],
                     values['smtp_username'], ciphertext, values['enabled']))
                row = cursor.fetchone()
            connection.commit()
    except IdentityError as error:
        return jsonify(message='A chave de criptografia das credenciais não está disponível.',
                       reason=str(error)), 503
    except psycopg.errors.UniqueViolation:
        return jsonify(message='Já existe um canal com esse nome.'), 409
    return jsonify(message='Canal salvo. Envie um teste antes de usá-lo nas regras.',
                   channel=_notification_channel_json(row)), 201


@app.put('/notification-channels/<uuid:channel_id>')
def notification_channel_update(channel_id):
    ensure_assets()
    existing = _load_notification_channel(channel_id)
    if not existing:
        return jsonify(message='Canal de notificação não encontrado.'), 404
    payload = request.get_json(silent=True) or {}
    try:
        values = validate_channel_payload(payload)
    except ValueError:
        return jsonify(message='Revise o destinatário e os dados do servidor de e-mail.'), 400
    password = str(payload.get('password') or '')
    configuration_changed = any((
        values['recipient_email'] != existing[2], values['sender_email'] != existing[3],
        values['smtp_host'] != existing[4], values['smtp_port'] != existing[5],
        values['security'] != existing[6], values['smtp_username'] != existing[7],
    ))
    destination_changed = any((
        values['smtp_host'] != existing[4], values['smtp_port'] != existing[5],
        values['security'] != existing[6], values['smtp_username'] != existing[7],
    ))
    if password and not values['smtp_username']:
        return jsonify(message='Informe o usuário SMTP ou deixe a senha vazia para um relay sem autenticação.'), 400
    if password and not _notification_secret_transport_allowed():
        return jsonify(message='Use HTTPS para atualizar a senha do servidor de e-mail.'), 426
    if destination_changed and values['smtp_username'] and not password:
        return jsonify(message='Ao alterar o servidor ou usuário SMTP, informe novamente a senha.'), 400
    try:
        ciphertext = (None if not values['smtp_username'] else
                      (encrypt_secret(password) if password else existing[8]))
        verification = 'untested' if configuration_changed or password else existing[10]
        verified_at = None if verification == 'untested' else existing[11]
        with database_connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute("""UPDATE notification_channels SET name=%s,recipient_email=%s,
                    sender_email=%s,smtp_host=%s,smtp_port=%s,security=%s,smtp_username=%s,
                    secret_ciphertext=%s,enabled=%s,verification_status=%s,verified_at=%s,
                    updated_at=NOW() WHERE id=%s
                    RETURNING id,name,recipient_email,sender_email,smtp_host,smtp_port,security,
                              smtp_username,secret_ciphertext,enabled,verification_status,
                              verified_at,created_at,updated_at""",
                    (values['name'], values['recipient_email'], values['sender_email'],
                     values['smtp_host'], values['smtp_port'], values['security'],
                     values['smtp_username'], ciphertext, values['enabled'], verification,
                     verified_at, channel_id))
                row = cursor.fetchone()
            connection.commit()
    except IdentityError as error:
        return jsonify(message='A chave de criptografia das credenciais não está disponível.',
                       reason=str(error)), 503
    except psycopg.errors.UniqueViolation:
        return jsonify(message='Já existe um canal com esse nome.'), 409
    return jsonify(message='Canal atualizado.', channel=_notification_channel_json(row))


@app.post('/notification-channels/<uuid:channel_id>/test')
def notification_channel_test(channel_id):
    ensure_assets()
    row = _load_notification_channel(channel_id)
    if not row:
        return jsonify(message='Canal de notificação não encontrado.'), 404
    channel = _notification_channel_json(row)
    channel['secret_ciphertext'] = row[8]
    try:
        password = decrypt_secret(row[8]) if row[8] else ''
        send_email(channel, password, '[CyberGov] Teste de notificação',
                   'Este e-mail confirma que o canal de alertas do CyberGov está funcionando.')
        status, message, code = 'ready', 'E-mail de teste enviado com sucesso.', None
    except (TriggerError, IdentityError) as error:
        code = str(error)[:80]
        messages = {
            'smtp_authentication_failed': ('O servidor recusou o usuário ou a senha. No Gmail, use '
                                           'uma senha de app de 16 caracteres, não a senha comum.'),
            'smtp_password_missing': 'Nenhuma senha SMTP está salva. Informe a senha e salve novamente.',
            'smtp_tls_failed': ('Não foi possível estabelecer a conexão segura com o servidor SMTP. '
                                'Confirme a porta e o tipo de conexão.'),
            'smtp_delivery_failed': ('A API não conseguiu alcançar o servidor SMTP ou o servidor recusou '
                                     'o envio. Verifique a Internet da VM e tente novamente.'),
            'connector_key_missing': ('A chave usada para abrir a credencial não está disponível. '
                                      'Verifique o secret connector_key do CyberGov.'),
            'connector_key_invalid': ('A chave de credenciais configurada é inválida. '
                                      'Verifique o secret connector_key do CyberGov.'),
            'connector_secret_invalid': ('A senha salva não pode ser aberta com a chave atual. '
                                         'Informe a senha SMTP novamente e salve.'),
        }
        status, message = 'failed', messages.get(
            code, 'Não foi possível enviar o e-mail. Revise os dados e tente novamente.')
    with database_connection() as connection:
        connection.execute("""UPDATE notification_channels SET verification_status=%s,
            verified_at=CASE WHEN %s='ready' THEN NOW() ELSE NULL END,updated_at=NOW() WHERE id=%s""",
                           (status, status, channel_id))
        connection.commit()
    return jsonify(message=message, status=status, reason=code), 200 if status == 'ready' else 503


@app.delete('/notification-channels/<uuid:channel_id>')
def notification_channel_delete(channel_id):
    ensure_assets()
    try:
        with database_connection() as connection:
            with connection.cursor() as cursor:
                cursor.execute('DELETE FROM notification_channels WHERE id=%s RETURNING name', (channel_id,))
                row = cursor.fetchone()
            connection.commit()
    except psycopg.errors.ForeignKeyViolation:
        return jsonify(message='Remova primeiro as regras que usam este canal.'), 409
    if not row:
        return jsonify(message='Canal de notificação não encontrado.'), 404
    return jsonify(message='Canal removido.')


def _trigger_json(row):
    return {
        'id': str(row[0]), 'name': row[1], 'asset_id': str(row[2]), 'asset_name': row[3],
        'asset_type': row[4], 'channel_id': str(row[5]), 'channel_name': row[6],
        'recipient_email': row[7], 'condition_type': row[8],
        'condition_label': CONDITIONS.get(row[8], {}).get('label', row[8]),
        'unit': CONDITIONS.get(row[8], {}).get('unit', ''),
        'threshold': row[9], 'window_minutes': row[10], 'cooldown_minutes': row[11],
        'severity': row[12], 'enabled': row[13], 'last_evaluated_at': row[14].isoformat() if row[14] else None,
        'last_fired_at': row[15].isoformat() if row[15] else None,
        'last_value': row[16], 'last_error': row[17], 'created_by': row[18],
        'created_at': row[19].isoformat(), 'updated_at': row[20].isoformat(),
    }


def _trigger_select(where='', params=()):
    query = """SELECT r.id,r.name,r.asset_id,a.name,a.asset_type,r.channel_id,c.name,
        c.recipient_email,r.condition_type,r.threshold,r.window_minutes,r.cooldown_minutes,
        r.severity,r.enabled,r.last_evaluated_at,r.last_fired_at,r.last_value,r.last_error,
        r.created_by,r.created_at,r.updated_at FROM custom_triggers r
        JOIN monitored_assets a ON a.id=r.asset_id
        JOIN notification_channels c ON c.id=r.channel_id """ + where + ' ORDER BY r.created_at DESC'
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(query, params)
            return [_trigger_json(row) for row in cursor.fetchall()]


@app.get('/triggers')
def triggers_list():
    ensure_assets()
    rules = _trigger_select()
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("""SELECT last_started_at,last_completed_at,status,error_code,
                evaluated_rules,sent_notifications,evaluation_errors
                FROM trigger_worker_state WHERE singleton=TRUE""")
            worker = cursor.fetchone()
    return jsonify(triggers=rules, conditions=condition_catalog(), worker={
        'last_started_at': worker[0].isoformat() if worker and worker[0] else None,
        'last_completed_at': worker[1].isoformat() if worker and worker[1] else None,
        'status': worker[2] if worker else 'never_run', 'error_code': worker[3] if worker else None,
        'evaluated_rules': worker[4] if worker else 0,
        'sent_notifications': worker[5] if worker else 0,
        'evaluation_errors': worker[6] if worker else 0,
    })


def _validate_trigger_references(values):
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("""SELECT asset_type,monitor_profile,wazuh_agent_id
                FROM monitored_assets WHERE id=%s AND active""", (uuid.UUID(values['asset_id']),))
            asset = cursor.fetchone()
            cursor.execute("""SELECT enabled,verification_status FROM notification_channels
                WHERE id=%s""", (uuid.UUID(values['channel_id']),))
            channel = cursor.fetchone()
            cursor.execute("SELECT 1 FROM asset_service_checks WHERE asset_id=%s AND enabled LIMIT 1",
                           (uuid.UUID(values['asset_id']),))
            has_check = bool(cursor.fetchone())
    if not asset:
        raise ValueError('Ativo não encontrado.')
    if not channel or not channel[0]:
        raise ValueError('Selecione um canal de e-mail ativo.')
    if channel[1] != 'ready':
        raise ValueError('Envie um e-mail de teste antes de ativar a regra.')
    condition = values['condition_type']
    if condition == 'authentication_failures' and not (asset[1] == 'syslog' or asset[2]):
        raise ValueError('Este ativo ainda não possui eventos de autenticação vinculados.')
    if condition in {'service_failures', 'latency_ms'} and not (asset[1] in {'http','tcp'} or has_check):
        raise ValueError('Este ativo ainda não possui uma verificação de serviço.')
    if condition in {'cpu_percent','memory_percent','disk_percent','agent_offline_minutes'} and asset[1] != 'agent':
        raise ValueError('Essa condição exige um servidor com agente CyberGov.')


def _save_trigger(trigger_id=None):
    payload = request.get_json(silent=True) or {}
    try:
        values = validate_trigger_payload(payload)
        _validate_trigger_references(values)
    except ValueError as error:
        return jsonify(message=str(error) if str(error) and str(error) not in {
            'name','condition_type','numeric_fields','threshold','window_minutes',
            'cooldown_minutes','severity','reference'} else 'Revise os campos da regra.'), 400
    try:
        with database_connection() as connection:
            with connection.cursor() as cursor:
                if trigger_id:
                    cursor.execute("""UPDATE custom_triggers SET name=%s,asset_id=%s,channel_id=%s,
                        condition_type=%s,threshold=%s,window_minutes=%s,cooldown_minutes=%s,
                        severity=%s,enabled=%s,last_error=NULL,updated_at=NOW() WHERE id=%s
                        RETURNING id""",
                        (values['name'], uuid.UUID(values['asset_id']), uuid.UUID(values['channel_id']),
                         values['condition_type'], values['threshold'], values['window_minutes'],
                         values['cooldown_minutes'], values['severity'], values['enabled'], trigger_id))
                else:
                    trigger_id = uuid.uuid4()
                    cursor.execute("""INSERT INTO custom_triggers
                        (id,name,asset_id,channel_id,condition_type,threshold,window_minutes,
                         cooldown_minutes,severity,enabled,created_by)
                        VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
                        (trigger_id, values['name'], uuid.UUID(values['asset_id']),
                         uuid.UUID(values['channel_id']), values['condition_type'], values['threshold'],
                         values['window_minutes'], values['cooldown_minutes'], values['severity'],
                         values['enabled'], g.auth_actor))
                saved = cursor.fetchone()
            connection.commit()
    except psycopg.errors.UniqueViolation:
        return jsonify(message='Já existe uma regra com esse nome.'), 409
    if not saved:
        return jsonify(message='Regra não encontrada.'), 404
    rule = _trigger_select('WHERE r.id=%s', (trigger_id,))[0]
    return jsonify(message='Regra salva e pronta para avaliação.', trigger=rule), 200 if request.method == 'PUT' else 201


@app.post('/triggers')
def trigger_create():
    return _save_trigger()


@app.put('/triggers/<uuid:trigger_id>')
def trigger_update(trigger_id):
    return _save_trigger(trigger_id)


@app.delete('/triggers/<uuid:trigger_id>')
def trigger_delete(trigger_id):
    ensure_assets()
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute('DELETE FROM custom_triggers WHERE id=%s RETURNING name', (trigger_id,))
            row = cursor.fetchone()
        connection.commit()
    if not row:
        return jsonify(message='Regra não encontrada.'), 404
    return jsonify(message='Regra removida.')


@app.get('/trigger-firings')
def trigger_firings_list():
    ensure_assets()
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("""SELECT f.id,f.trigger_id,r.name,a.name,f.observed_value,f.threshold,
                f.window_minutes,f.status,f.error_code,f.created_at,f.sent_at
                FROM trigger_firings f JOIN custom_triggers r ON r.id=f.trigger_id
                JOIN monitored_assets a ON a.id=f.asset_id ORDER BY f.created_at DESC LIMIT 100""")
            rows = cursor.fetchall()
    firings = [{'id':str(row[0]),'trigger_id':str(row[1]),'trigger_name':row[2],
                'asset_name':row[3],'observed_value':row[4],'threshold':row[5],
                'window_minutes':row[6],'status':row[7],'error_code':row[8],
                'created_at':row[9].isoformat(),'sent_at':row[10].isoformat() if row[10] else None}
               for row in rows]
    return jsonify(firings=firings, total=len(firings))


@app.get('/security/readiness')
def security_readiness():
    if not admin_authorized():
        return jsonify(message='Sessão administrativa inválida ou expirada.'), 401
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
