"""Persistent evaluator for user-configured CyberGov alert rules."""
from datetime import datetime, timezone
import hashlib
import json
import os
import time
import urllib.parse
import urllib.request
import uuid

from identity_connector import decrypt_secret, IdentityError
from secret_store import read_secret
from trigger_engine import CONDITIONS, TriggerError, build_message, send_email
from wazuh_connector import asset_alerts, network_asset_findings, WazuhError

ADVISORY_LOCK = 41763602


def database_connection():
    import psycopg
    return psycopg.connect(
        host=os.environ['PGHOST'], port=os.environ.get('PGPORT', '5432'),
        dbname=os.environ['PGDATABASE'], user=os.environ['PGUSER'],
        password=read_secret('postgres_password'), connect_timeout=3,
    )


def _prometheus(path, parameters):
    base = os.environ.get('PROMETHEUS_URL', 'http://prometheus:9090').rstrip('/')
    url = f"{base}{path}?{urllib.parse.urlencode(parameters)}"
    with urllib.request.urlopen(url, timeout=6) as response:
        payload = json.load(response)
    if payload.get('status') != 'success':
        raise TriggerError('prometheus_unavailable')
    return payload.get('data', {}).get('result', [])


def _instant(expression):
    rows = _prometheus('/api/v1/query', {'query': expression})
    if not rows:
        return None
    try:
        return float(rows[0]['value'][1])
    except (KeyError, IndexError, TypeError, ValueError):
        raise TriggerError('prometheus_invalid_response') from None


def _failed_probes(asset_id, window_minutes):
    end = int(time.time())
    rows = _prometheus('/api/v1/query_range', {
        'query': f'probe_success{{asset_id="{asset_id}"}}',
        'start': end - window_minutes * 60, 'end': end, 'step': 60,
    })
    count = 0
    for row in rows:
        for sample in row.get('values', []):
            try:
                if float(sample[1]) == 0:
                    count += 1
            except (IndexError, TypeError, ValueError):
                continue
    return float(count)


def collect_value(rule, asset):
    condition = rule['condition_type']
    window = int(rule['window_minutes'])
    if condition == 'authentication_failures':
        if asset['monitor_profile'] == 'syslog':
            result = network_asset_findings(asset['target'], f'now-{window}m')
        elif asset.get('wazuh_agent_id'):
            result = asset_alerts(asset['wazuh_agent_id'], f'now-{window}m')
        else:
            raise TriggerError('security_source_not_linked')
        failures = [item for item in result.get('alerts', [])
                    if item.get('category') == 'authentication_failure']
        return float(len(failures)), {
            'source': 'Wazuh', 'events': len(failures),
            'source_ips': sorted({str(item.get('source_ip')) for item in failures
                                  if item.get('source_ip')})[:20],
            'users': sorted({str(item.get('user')) for item in failures
                             if item.get('user')})[:20],
        }
    if condition == 'service_failures':
        value = _failed_probes(asset['id'], window)
        return value, {'source': 'Prometheus / Blackbox', 'failed_samples': int(value)}
    if condition == 'latency_ms':
        value = _instant(
            f'max(max_over_time(probe_duration_seconds{{asset_id="{asset["id"]}"}}[{window}m])) * 1000'
        )
        if value is None:
            raise TriggerError('metric_no_data')
        return value, {'source': 'Prometheus / Blackbox', 'maximum_latency_ms': round(value, 2)}
    last_seen = asset.get('agent_last_seen')
    if not last_seen:
        raise TriggerError('agent_no_data')
    age_minutes = max(0.0, (datetime.now(timezone.utc) - last_seen).total_seconds() / 60)
    if condition == 'agent_offline_minutes':
        return age_minutes, {'source': 'Agente CyberGov', 'age_minutes': round(age_minutes, 2)}
    if age_minutes > 2:
        raise TriggerError('agent_data_stale')
    snapshot = asset.get('agent_snapshot') if isinstance(asset.get('agent_snapshot'), dict) else {}
    metrics = snapshot.get('metrics') if isinstance(snapshot.get('metrics'), dict) else {}
    key = condition.replace('_percent', '_percent')
    try:
        value = float(metrics[key])
    except (KeyError, TypeError, ValueError):
        raise TriggerError('metric_no_data') from None
    return value, {'source': 'Agente CyberGov', 'metric': condition, 'value': round(value, 2)}


def _row_objects(row):
    rule = {
        'id': str(row[0]), 'name': row[1], 'condition_type': row[2],
        'threshold': float(row[3]), 'window_minutes': row[4],
        'cooldown_minutes': row[5], 'severity': row[6],
    }
    channel = {
        'id': str(row[7]), 'name': row[8], 'recipient_email': row[9],
        'sender_email': row[10], 'smtp_host': row[11], 'smtp_port': row[12],
        'security': row[13], 'smtp_username': row[14], 'secret_ciphertext': row[15],
    }
    asset = {
        'id': str(row[16]), 'name': row[17], 'asset_type': row[18], 'target': row[19],
        'monitor_profile': row[20], 'agent_last_seen': row[21],
        'agent_snapshot': row[22], 'wazuh_agent_id': row[23],
    }
    return rule, channel, asset


def evaluate_once(connection):
    with connection.cursor() as cursor:
        cursor.execute("""SELECT r.id,r.name,r.condition_type,r.threshold,r.window_minutes,
            r.cooldown_minutes,r.severity,c.id,c.name,c.recipient_email,c.sender_email,
            c.smtp_host,c.smtp_port,c.security,c.smtp_username,c.secret_ciphertext,
            a.id,a.name,a.asset_type,a.target,a.monitor_profile,a.agent_last_seen,
            a.agent_snapshot,a.wazuh_agent_id
            FROM custom_triggers r
            JOIN notification_channels c ON c.id=r.channel_id
            JOIN monitored_assets a ON a.id=r.asset_id
            WHERE r.enabled AND c.enabled AND c.verification_status='ready' AND a.active
            ORDER BY r.created_at""")
        rows = cursor.fetchall()
    evaluated = fired = errors = 0
    for row in rows:
        rule, channel, asset = _row_objects(row)
        evaluated += 1
        try:
            value, evidence = collect_value(rule, asset)
            with connection.cursor() as cursor:
                cursor.execute("""UPDATE custom_triggers SET last_evaluated_at=NOW(),last_value=%s,
                    last_error=NULL,updated_at=NOW() WHERE id=%s""", (value, uuid.UUID(rule['id'])))
            connection.commit()
        except (TriggerError, WazuhError) as error:
            errors += 1
            with connection.cursor() as cursor:
                cursor.execute("""UPDATE custom_triggers SET last_evaluated_at=NOW(),last_error=%s,
                    updated_at=NOW() WHERE id=%s""", (str(error)[:80], uuid.UUID(rule['id'])))
            connection.commit()
            continue
        if value < rule['threshold']:
            continue
        with connection.cursor() as cursor:
            cursor.execute("""SELECT 1 FROM trigger_firings WHERE trigger_id=%s AND status='sent'
                AND created_at >= NOW() - (%s * INTERVAL '1 minute') LIMIT 1""",
                           (uuid.UUID(rule['id']), rule['cooldown_minutes']))
            if cursor.fetchone():
                continue
        bucket = int(time.time() // (max(1, rule['window_minutes']) * 60))
        fingerprint = hashlib.sha256(f"{rule['id']}|{bucket}".encode()).hexdigest()
        firing_id = uuid.uuid4()
        with connection.cursor() as cursor:
            cursor.execute("""INSERT INTO trigger_firings
                (id,trigger_id,asset_id,observed_value,threshold,window_minutes,status,
                 event_fingerprint,evidence)
                VALUES(%s,%s,%s,%s,%s,%s,'pending',%s,%s::jsonb)
                ON CONFLICT(event_fingerprint) DO NOTHING RETURNING id""",
                (firing_id, uuid.UUID(rule['id']), uuid.UUID(asset['id']), value,
                 rule['threshold'], rule['window_minutes'], fingerprint, json.dumps(evidence)))
            inserted = cursor.fetchone()
        connection.commit()
        if not inserted:
            continue
        occurred_at = datetime.now(timezone.utc).isoformat()
        subject, body = build_message(rule, asset, value, occurred_at)
        try:
            password = decrypt_secret(channel['secret_ciphertext']) if channel['secret_ciphertext'] else ''
            send_email(channel, password, subject, body)
            with connection.cursor() as cursor:
                cursor.execute("""UPDATE trigger_firings SET status='sent',sent_at=NOW()
                    WHERE id=%s AND status='pending'""", (firing_id,))
                cursor.execute("UPDATE custom_triggers SET last_fired_at=NOW() WHERE id=%s",
                               (uuid.UUID(rule['id']),))
            connection.commit()
            fired += 1
        except (TriggerError, IdentityError) as error:
            errors += 1
            with connection.cursor() as cursor:
                cursor.execute("""UPDATE trigger_firings SET status='failed',error_code=%s
                    WHERE id=%s AND status='pending'""", (str(error)[:80], firing_id))
            connection.commit()
    return evaluated, fired, errors


def cycle():
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute('SELECT pg_try_advisory_lock(%s)', (ADVISORY_LOCK,))
            if not cursor.fetchone()[0]:
                return
            cursor.execute("""UPDATE trigger_worker_state SET last_started_at=NOW(),status='running',
                error_code=NULL WHERE singleton=TRUE""")
            cursor.execute("""UPDATE trigger_firings SET status='failed',error_code='interrupted_state_unknown'
                WHERE status='pending' AND created_at < NOW() - INTERVAL '5 minutes'""")
        connection.commit()
        try:
            evaluated, fired, errors = evaluate_once(connection)
            with connection.cursor() as cursor:
                cursor.execute("""UPDATE trigger_worker_state SET last_completed_at=NOW(),status='ok',
                    evaluated_rules=%s,sent_notifications=%s,evaluation_errors=%s,error_code=NULL
                    WHERE singleton=TRUE""", (evaluated, fired, errors))
            connection.commit()
        except Exception as error:
            code = ('internal_' + type(error).__name__)[:80]
            connection.rollback()
            with connection.cursor() as cursor:
                cursor.execute("""UPDATE trigger_worker_state SET last_completed_at=NOW(),status='failed',
                    error_code=%s WHERE singleton=TRUE""", (code,))
            connection.commit()
            print(f'trigger_worker_failed code={code}', flush=True)
        finally:
            with connection.cursor() as cursor:
                cursor.execute('SELECT pg_advisory_unlock(%s)', (ADVISORY_LOCK,))


def run_forever():
    try:
        interval = max(30, min(int(os.environ.get('TRIGGER_POLL_SECONDS', '60')), 600))
    except ValueError:
        interval = 60
    while True:
        try:
            cycle()
        except Exception as error:
            print(f'trigger_worker_cycle_unavailable code={type(error).__name__}', flush=True)
        time.sleep(interval)


if __name__ == '__main__':
    run_forever()
