#!/usr/bin/env python3
"""Move CyberGov technical credentials out of .env without printing them."""
import argparse
import base64
import os
from pathlib import Path
import secrets
import stat
import subprocess


PROJECT = Path(__file__).resolve().parents[1]
DEFAULT_SECRET_DIRECTORY = Path('/var/lib/cybergov/secrets')
SECRET_ENVIRONMENT = {
    'POSTGRES_PASSWORD': 'postgres_password',
    'WAZUH_INDEXER_PASSWORD': 'wazuh_indexer_password',
    'WAZUH_API_PASSWORD': 'wazuh_api_password',
    'CYBERGOV_CONNECTOR_KEY': 'connector_key',
    'CYBERGOV_IDENTITY_BOOTSTRAP_PASSWORD': 'identity_bootstrap_password',
}
RETIRED_SECRET_KEYS = {
    'CYBERGOV_ADMIN_TOKEN', 'CYBERGOV_ADMIN_PASSWORD', 'CYBERGOV_ADMIN_PASSWORD_HASH',
    'GRAFANA_ADMIN_PASSWORD',
}
RETIRED_CONFIGURATION_KEYS = {
    # O Grafana deixou de fazer parte da arquitetura funcional do produto.
    'GRAFANA_ADMIN_USER',
}


def dotenv_value(value):
    value = str(value or '').strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def read_env(path):
    values, lines = {}, []
    for line in path.read_text(encoding='utf-8').splitlines() if path.exists() else []:
        lines.append(line)
        if line and not line.lstrip().startswith('#') and '=' in line:
            key, value = line.split('=', 1)
            values[key] = dotenv_value(value)
    return values, lines


def _safe_secret(value, name):
    if not isinstance(value, str) or len(value.encode('utf-8')) > 4096:
        raise RuntimeError(f'Segredo inválido: {name}.')
    if any(character in value for character in ('\n', '\r', '\0')):
        raise RuntimeError(f'Segredo inválido: {name}.')
    return value


def prepare_secret_directory(path):
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink() or not path.is_dir():
        raise RuntimeError('O diretório de segredos não é um diretório local válido.')
    if hasattr(os, 'chown'):
        os.chown(path, 0, 0)
    os.chmod(path, 0o700)


def read_secret(path, name):
    destination = path / name
    if not destination.exists():
        return None
    if destination.is_symlink() or not destination.is_file():
        raise RuntimeError(f'Arquivo de segredo inválido: {name}.')
    return _safe_secret(destination.read_text(encoding='utf-8').rstrip('\r\n'), name)


def write_secret(path, name, value, replace=False):
    value = _safe_secret(value, name)
    current = read_secret(path, name)
    if current is not None and current != value and not replace:
        raise RuntimeError(f'O segredo {name} já existe com outro valor; migração interrompida.')
    temporary = path / f'.{name}.tmp'
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_NOFOLLOW', 0), 0o400)
    try:
        with os.fdopen(descriptor, 'w', encoding='utf-8') as stream:
            stream.write(value)
        if hasattr(os, 'chown'):
            os.chown(temporary, 0, 0)
        os.chmod(temporary, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
        os.replace(temporary, path / name)
    finally:
        if temporary.exists():
            temporary.unlink()


def sanitize_env(path, secret_directory, extra_updates=None):
    _, lines = read_env(path)
    removed = set(SECRET_ENVIRONMENT) | RETIRED_SECRET_KEYS | RETIRED_CONFIGURATION_KEYS
    updates = {'CYBERGOV_SECRETS_DIR': str(secret_directory)}
    updates.update(extra_updates or {})
    output = []
    for line in lines:
        if line and not line.lstrip().startswith('#') and '=' in line:
            if line.split('=', 1)[0] in removed | set(updates):
                continue
        output.append(line)
    if output and output[-1] != '':
        output.append('')
    output.extend(f'{key}={value}' for key, value in updates.items())
    temporary = path.with_name('.env.cybergov.tmp')
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    with os.fdopen(descriptor, 'w', encoding='utf-8') as stream:
        stream.write('\n'.join(output) + '\n')
    os.replace(temporary, path)
    os.chmod(path, 0o600)


def migrate(project=PROJECT, secret_directory=DEFAULT_SECRET_DIRECTORY):
    if hasattr(os, 'geteuid') and os.geteuid() != 0:
        raise RuntimeError('Execute a migração com sudo.')
    env_path = project / '.env'
    values, _ = read_env(env_path)
    configured_directory = values.get('CYBERGOV_SECRETS_DIR')
    if configured_directory:
        secret_directory = Path(configured_directory)
    if not secret_directory.is_absolute():
        raise RuntimeError('CYBERGOV_SECRETS_DIR deve ser um caminho absoluto.')
    resolved_project = project.resolve()
    resolved_secret_directory = secret_directory.resolve()
    try:
        resolved_secret_directory.relative_to(resolved_project)
    except ValueError:
        pass
    else:
        raise RuntimeError('O diretório de segredos deve ficar fora do projeto e do HGFS.')
    secret_directory = resolved_secret_directory
    prepare_secret_directory(secret_directory)

    migrated = []
    for environment_name, secret_name in SECRET_ENVIRONMENT.items():
        supplied = values.get(environment_name, '')
        current = read_secret(secret_directory, secret_name)
        if supplied:
            write_secret(secret_directory, secret_name, supplied)
            migrated.append(secret_name)
        elif current is None:
            if secret_name == 'postgres_password':
                existing_database = subprocess.run(
                    ['docker', 'volume', 'inspect', 'cybergov_postgres_data'],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
                ).returncode == 0
                if existing_database:
                    raise RuntimeError('POSTGRES_PASSWORD não foi encontrado; não é seguro gerar outro para um banco existente.')
                write_secret(secret_directory, secret_name, secrets.token_urlsafe(48))
            if secret_name == 'connector_key':
                generated = base64.urlsafe_b64encode(os.urandom(32)).decode('ascii')
                write_secret(secret_directory, secret_name, generated)
            elif secret_name != 'postgres_password':
                write_secret(secret_directory, secret_name, '')
    sanitize_env(env_path, secret_directory)
    return migrated


def main():
    parser = argparse.ArgumentParser(description='Migrar segredos técnicos do CyberGov para arquivos protegidos.')
    parser.add_argument('--directory', type=Path, default=DEFAULT_SECRET_DIRECTORY)
    arguments = parser.parse_args()
    migrated = migrate(secret_directory=arguments.directory)
    print('Migração concluída sem exibir valores.')
    print('Segredos removidos do .env: ' + (', '.join(sorted(migrated)) if migrated else 'nenhum valor legado encontrado'))


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print(f'ERRO: {error}', file=os.sys.stderr)
        raise SystemExit(1)
