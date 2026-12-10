"""Worker persistente e fail-closed para a automação de identidade."""
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json
import os
import time
import uuid

from identity_connector import (
    IdentityError, decrypt_secret, normalized_account_name,
    search_directory_users, set_directory_user_enabled,
)
from wazuh_connector import WazuhError, identity_authentication_events
from secret_store import read_secret

ADVISORY_LOCK = 41763601


def database_connection():
    import psycopg
    return psycopg.connect(
        host=os.environ["PGHOST"], port=os.environ.get("PGPORT", "5432"),
        dbname=os.environ["PGDATABASE"], user=os.environ["PGUSER"],
        password=read_secret('postgres_password'), connect_timeout=3,
    )


def _timestamp(value):
    try:
        return datetime.fromisoformat(str(value).replace('Z', '+00:00')).astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


def _identity_sequence(events, threshold, require_success):
    failures = sorted((item for item in events if item.get('category') == 'authentication_failure'),
                      key=lambda item: _timestamp(item.get('timestamp')) or datetime.min.replace(tzinfo=timezone.utc))
    if len(failures) < threshold:
        return None
    selected = failures[-threshold:]
    if not all(item.get('event_id') for item in selected):
        return None
    if require_success:
        last_failure = _timestamp(selected[-1].get('timestamp'))
        origins = {str(item.get('source_ip')) for item in selected if item.get('source_ip')}
        if not origins:
            return None
        accepted = [item for item in events if item.get('category') == 'authentication_success'
                    and item.get('event_id') and _timestamp(item.get('timestamp'))
                    and last_failure and _timestamp(item.get('timestamp')) >= last_failure
                    and str(item.get('source_ip')) in origins]
        if not accepted:
            return None
        selected.append(sorted(accepted, key=lambda item: _timestamp(item['timestamp']))[0])
    return selected


def _action_exists(connection, key):
    with connection.cursor() as cursor:
        cursor.execute('SELECT 1 FROM identity_actions WHERE idempotency_key=%s', (key,))
        return bool(cursor.fetchone())


def _record_action(connection, connector_id, username, origin, status, key, evidence,
                   reason, error_code=None, display_name=None, previous=None, resulting=None):
    action_id, correlation_id = uuid.uuid4(), uuid.uuid4()
    with connection.cursor() as cursor:
        cursor.execute("""INSERT INTO identity_actions
            (id,connector_id,username,display_name,action,origin,actor,reason,status,error_code,
             previous_enabled,resulting_enabled,correlation_id,idempotency_key,evidence,completed_at)
            VALUES(%s,%s,%s,%s,'disable',%s,'identity_worker',%s,%s,%s,%s,%s,%s,%s,%s::jsonb,NOW())
            ON CONFLICT(idempotency_key) DO NOTHING RETURNING id""",
            (action_id, connector_id, username, display_name, origin, reason, status, error_code,
             previous, resulting, correlation_id, key, json.dumps(evidence)))
        return bool(cursor.fetchone())


def _prepare_action(connection, connector_id, username, origin, key, evidence, reason):
    action_id, correlation_id = uuid.uuid4(), uuid.uuid4()
    with connection.cursor() as cursor:
        cursor.execute("""INSERT INTO identity_actions
            (id,connector_id,username,action,origin,actor,reason,status,correlation_id,
             idempotency_key,evidence)
            VALUES(%s,%s,%s,'disable',%s,'identity_worker',%s,'pending',%s,%s,%s::jsonb)
            ON CONFLICT DO NOTHING RETURNING id""",
            (action_id, connector_id, username, origin, reason, correlation_id, key, json.dumps(evidence)))
        row = cursor.fetchone()
    connection.commit()
    return row[0] if row else None


def _complete_action(connection, action_id, status, error_code=None, display_name=None,
                     previous=None, resulting=None):
    with connection.cursor() as cursor:
        cursor.execute("""UPDATE identity_actions SET status=%s,error_code=%s,display_name=%s,
            previous_enabled=%s,resulting_enabled=%s,completed_at=NOW() WHERE id=%s AND status='pending'""",
            (status, error_code, display_name, previous, resulting, action_id))
    connection.commit()


def _connector(row):
    return {
        'id': str(row[0]), 'name': row[1], 'provider': row[2], 'host': row[3], 'port': row[4],
        'domain': row[5], 'base_dn': row[6], 'bind_username': row[7],
        'secret_ciphertext': row[8], 'ca_file': row[9], 'certificate_name': row[10],
        'enabled': row[11], 'verification_status': row[12],
    }


def evaluate_once(connection):
    with connection.cursor() as cursor:
        cursor.execute("""SELECT c.id,c.name,c.provider,c.host,c.port,c.domain,c.base_dn,c.bind_username,
            c.secret_ciphertext,c.ca_file,c.certificate_name,c.enabled,c.verification_status,
            p.failure_threshold,p.window_minutes,p.minimum_rule_level,p.require_success_after_failures,
            p.cooldown_minutes,p.max_actions_per_hour,p.trusted_agent_names,p.protected_accounts,p.dry_run
            FROM identity_connectors c JOIN identity_policies p ON p.connector_id=c.id
            WHERE c.enabled AND c.verification_status='ready' AND c.secret_ciphertext IS NOT NULL
              AND p.mode='automatic' AND c.verified_at >= NOW() - INTERVAL '24 hours'""")
        rows = cursor.fetchall()
    evaluated, proposed = 0, 0
    cache = {}
    for row in rows:
        connector = _connector(row)
        threshold, window, minimum_level = row[13], row[14], row[15]
        require_success, cooldown, hourly_limit = row[16], row[17], row[18]
        trusted_agents = {str(item).casefold() for item in (row[19] or [])}
        protected, dry_run = row[20] or [], row[21]
        if window not in cache:
            cache[window] = identity_authentication_events(window, size=1000)
        sample = cache[window]
        if sample.get('events_truncated'):
            raise RuntimeError('wazuh_identity_sample_truncated')
        events = [item for item in sample.get('alerts', [])
                  if int(item.get('level') or 0) >= minimum_level
                  and str(item.get('agent_name') or '').casefold() in trusted_agents]
        evaluated += len(events)
        grouped = defaultdict(list)
        for event in events:
            canonical = normalized_account_name(event.get('user'))
            if canonical and not canonical.endswith('$') and canonical not in {'anonymous logon', '-'}:
                grouped[canonical].append(event)
        with connection.cursor() as cursor:
            cursor.execute("""SELECT count(*) FROM identity_actions WHERE connector_id=%s
                AND origin='automatic' AND status='succeeded' AND created_at >= NOW() - INTERVAL '1 hour'""",
                (uuid.UUID(connector['id']),))
            actions_last_hour = cursor.fetchone()[0]
        for username, user_events in grouped.items():
            selected = _identity_sequence(user_events, threshold, require_success)
            if not selected:
                continue
            event_ids = sorted({item['event_id'] for item in selected})
            key = hashlib.sha256(
                f"{connector['id']}|{username}|disable|{'|'.join(event_ids)}".encode()
            ).hexdigest()
            if _action_exists(connection, key):
                continue
            evidence = {
                'event_ids': event_ids, 'failure_count': sum(
                    item.get('category') == 'authentication_failure' for item in selected),
                'success_after_failures': any(
                    item.get('category') == 'authentication_success' for item in selected),
                'window_minutes': window, 'rule_levels': sorted({int(item.get('level') or 0)
                                                                 for item in selected}),
                'source_ips': sorted({str(item.get('source_ip')) for item in selected
                                      if item.get('source_ip')}),
            }
            if actions_last_hour >= hourly_limit:
                _record_action(connection, uuid.UUID(connector['id']), username, 'automatic', 'denied',
                               key, evidence, 'Limite de ações automáticas atingido.', 'rate_limit')
                connection.commit()
                continue
            with connection.cursor() as cursor:
                cursor.execute("""SELECT 1 FROM identity_actions WHERE connector_id=%s
                    AND lower(username)=lower(%s) AND action='disable' AND status='succeeded'
                    AND created_at >= NOW() - (%s * INTERVAL '1 minute') LIMIT 1""",
                    (uuid.UUID(connector['id']), username, cooldown))
                if cursor.fetchone():
                    _record_action(connection, uuid.UUID(connector['id']), username, 'automatic', 'denied',
                                   key, evidence, 'Conta dentro do período de cooldown.', 'cooldown')
                    connection.commit()
                    continue
            origin = 'dry_run' if dry_run else 'automatic'
            action_id = _prepare_action(
                connection, uuid.UUID(connector['id']), username, origin, key, evidence,
                'Política automática: falhas de autenticação correlacionadas por usuário.',
            )
            if not action_id:
                continue
            try:
                password = decrypt_secret(connector['secret_ciphertext'])
                users = search_directory_users(connector, password, username, protected,
                                               exact=True, limit=2)
                exact = [item for item in users if normalized_account_name(item['username']) == username]
                if len(exact) != 1:
                    raise IdentityError('ambiguous_identity')
                user = exact[0]
                result = set_directory_user_enabled(
                    connector, password, user['distinguished_name'], False, protected, dry_run=dry_run,
                )
                status = 'dry_run' if dry_run else ('succeeded' if result['changed'] else 'no_op')
                _complete_action(connection, action_id, status, display_name=result['display_name'],
                                 previous=result['previous_enabled'], resulting=result['enabled'])
                proposed += 1
                if status == 'succeeded':
                    actions_last_hour += 1
            except IdentityError as error:
                code = str(error)
                denied = code in {'protected_account', 'connector_account', 'privileged_group',
                                  'ambiguous_identity'}
                _complete_action(connection, action_id, 'denied' if denied else 'failed', code)
    return evaluated, proposed


def cycle():
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute('SELECT pg_try_advisory_lock(%s)', (ADVISORY_LOCK,))
            if not cursor.fetchone()[0]:
                return
            cursor.execute("""UPDATE identity_worker_state SET last_started_at=NOW(),status='running',
                              error_code=NULL WHERE singleton=TRUE""")
            cursor.execute("""UPDATE identity_actions SET status='failed',
                error_code='interrupted_state_unknown',completed_at=NOW()
                WHERE status='pending' AND created_at < NOW() - INTERVAL '5 minutes'""")
        connection.commit()
        try:
            evaluated, proposed = evaluate_once(connection)
            with connection.cursor() as cursor:
                cursor.execute("""UPDATE identity_worker_state SET last_completed_at=NOW(),status='ok',
                    evaluated_events=%s,proposed_actions=%s,error_code=NULL WHERE singleton=TRUE""",
                    (evaluated, proposed))
            connection.commit()
        except (IdentityError, WazuhError, RuntimeError) as error:
            code = str(error)[:80]
            with connection.cursor() as cursor:
                cursor.execute("""UPDATE identity_worker_state SET last_completed_at=NOW(),status='failed',
                    error_code=%s WHERE singleton=TRUE""", (code,))
            connection.commit()
            print(f'identity_worker_failed code={code}', flush=True)
        except Exception as error:
            code = ('internal_' + type(error).__name__)[:80]
            connection.rollback()
            with connection.cursor() as cursor:
                cursor.execute("""UPDATE identity_worker_state SET last_completed_at=NOW(),status='failed',
                    error_code=%s WHERE singleton=TRUE""", (code,))
            connection.commit()
            print(f'identity_worker_failed code={code}', flush=True)
        finally:
            with connection.cursor() as cursor:
                cursor.execute('SELECT pg_advisory_unlock(%s)', (ADVISORY_LOCK,))


def run_forever():
    try:
        interval = max(30, min(int(os.environ.get('IDENTITY_AUTOMATION_POLL_SECONDS', '60')), 600))
    except ValueError:
        interval = 60
    while True:
        try:
            cycle()
        except Exception as error:
            print(f'identity_worker_cycle_unavailable code={type(error).__name__}', flush=True)
        time.sleep(interval)


if __name__ == '__main__':
    run_forever()
