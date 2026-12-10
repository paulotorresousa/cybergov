#!/usr/bin/env python3
"""Manage local CyberGov administrators without accepting secrets in arguments or environment."""
import argparse
import getpass
import secrets
import sys
import uuid
from datetime import datetime, timedelta, timezone

import psycopg
from werkzeug.security import generate_password_hash

from main import (AUTH_SETUP_SECONDS, _auth_digest, database_connection, ensure_assets,
                  normalize_web_username, validate_web_password)


def prompt_username():
    value = input('Usuário administrativo: ')
    return normalize_web_username(value)


def prompt_password(username):
    password = getpass.getpass('Nova senha: ')
    confirmation = getpass.getpass('Confirme a nova senha: ')
    if password != confirmation:
        raise ValueError('As senhas não conferem.')
    return validate_web_password(password, username)


def revoke_sessions(cursor, user_id):
    cursor.execute("UPDATE web_sessions SET revoked_at=NOW() WHERE user_id=%s AND revoked_at IS NULL", (user_id,))


def create_admin():
    username, username_key = prompt_username()
    password_hash = generate_password_hash(prompt_password(username), method='scrypt')
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("""INSERT INTO web_users(id,username,username_key,password_hash,role)
                VALUES(%s,%s,%s,%s,'admin')""",
                           (uuid.uuid4(), username, username_key, password_hash))
        connection.commit()
    print(f'Administrador {username} criado. A senha não foi exibida nem armazenada em configuração.')


def reset_password():
    username, username_key = prompt_username()
    password_hash = generate_password_hash(prompt_password(username), method='scrypt')
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("""UPDATE web_users SET password_hash=%s,password_changed_at=NOW(),
                updated_at=NOW() WHERE username_key=%s RETURNING id""", (password_hash, username_key))
            row = cursor.fetchone()
            if not row:
                raise ValueError('Administrador não encontrado.')
            revoke_sessions(cursor, row[0])
        connection.commit()
    print(f'Senha de {username} alterada e sessões anteriores revogadas.')


def set_active(active):
    username, username_key = prompt_username()
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT id,active FROM web_users WHERE username_key=%s", (username_key,))
            row = cursor.fetchone()
            if not row:
                raise ValueError('Administrador não encontrado.')
            if not active and row[1]:
                cursor.execute("SELECT COUNT(*) FROM web_users WHERE active AND role='admin'")
                if cursor.fetchone()[0] <= 1:
                    raise ValueError('Não é permitido desativar o último administrador ativo.')
            cursor.execute("UPDATE web_users SET active=%s,updated_at=NOW() WHERE id=%s", (active, row[0]))
            revoke_sessions(cursor, row[0])
        connection.commit()
    state = 'ativado' if active else 'desativado'
    print(f'Administrador {username} {state}; sessões anteriores foram revogadas.')


def list_admins():
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT username,active,last_login_at FROM web_users ORDER BY username_key")
            rows = cursor.fetchall()
    if not rows:
        print('Nenhum administrador cadastrado.')
        return
    for username, active, last_login in rows:
        print(f'{username}\t{"ativo" if active else "inativo"}\túltimo login: {last_login or "nunca"}')


def issue_setup_code():
    code = secrets.token_urlsafe(24)
    expires_at = datetime.now(timezone.utc) + timedelta(seconds=AUTH_SETUP_SECONDS)
    with database_connection() as connection:
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_advisory_xact_lock(%s)", (2026111601,))
            cursor.execute("SELECT COUNT(*) FROM web_users WHERE active AND role='admin'")
            if cursor.fetchone()[0] > 0:
                print('CONFIGURED')
                return
            cursor.execute("""INSERT INTO web_setup_challenge
                (singleton,code_hash,attempts,created_at,expires_at,consumed_at)
                VALUES(TRUE,%s,0,NOW(),%s,NULL)
                ON CONFLICT(singleton) DO UPDATE SET code_hash=EXCLUDED.code_hash,
                attempts=0,created_at=NOW(),expires_at=EXCLUDED.expires_at,consumed_at=NULL""",
                           (_auth_digest(code), expires_at))
        connection.commit()
    print(code)


def main():
    parser = argparse.ArgumentParser(description='Gerenciar administradores locais do CyberGov.')
    parser.add_argument('action', choices=('issue-setup-code', 'create-admin', 'reset-password',
                                           'disable-admin', 'enable-admin', 'list-admins'))
    arguments = parser.parse_args()
    ensure_assets()
    actions = {
        'issue-setup-code': issue_setup_code,
        'create-admin': create_admin,
        'reset-password': reset_password,
        'disable-admin': lambda: set_active(False),
        'enable-admin': lambda: set_active(True),
        'list-admins': list_admins,
    }
    try:
        actions[arguments.action]()
    except psycopg.errors.UniqueViolation:
        raise SystemExit('ERRO: já existe um administrador com esse usuário.') from None
    except (EOFError, KeyboardInterrupt, ValueError) as error:
        raise SystemExit(f'ERRO: {error}') from None


if __name__ == '__main__':
    main()
