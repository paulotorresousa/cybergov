#!/usr/bin/env python3
"""Prepare Wazuh and CyberGov without printing persistent technical credentials.

On an unconfigured installation, the script displays one short-lived activation code
whose digest, rather than the code itself, is stored by the API.
"""
import getpass
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parent))
from migrate_secrets import (DEFAULT_SECRET_DIRECTORY, migrate as migrate_secrets,
                             read_env as read_migration_env, sanitize_env, write_secret)

PROJECT = Path(__file__).resolve().parents[1]
CENTRAL = Path(os.environ.get('CYBERGOV_WAZUH_DIR', '/opt/cybergov-wazuh/single-node'))
FIRST_INSTALL_MIN_FREE_GIB = 30
EXISTING_INSTALL_MIN_FREE_GIB = 20
RECOMMENDED_FREE_GIB = 50


def run(command, cwd=None, quiet=False, check=True):
    return subprocess.run(command, cwd=cwd, check=check, text=True,
                          stdout=subprocess.DEVNULL if quiet else None,
                          stderr=subprocess.DEVNULL if quiet else None)


def wazuh_is_provisioned():
    result = subprocess.run(
        ['docker', 'volume', 'inspect', 'cybergov-wazuh_wazuh-indexer-data'],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    return result.returncode == 0


def required_free_gib(provisioned):
    return EXISTING_INSTALL_MIN_FREE_GIB if provisioned else FIRST_INSTALL_MIN_FREE_GIB


def parse_container_environment(items):
    values = {}
    for item in items:
        if isinstance(item, str) and '=' in item:
            key, value = item.split('=', 1)
            values[key] = value
    return values


def service_environment(compose, service):
    container = subprocess.run(
        compose + ['ps', '-q', service], cwd=CENTRAL, text=True,
        capture_output=True, check=True
    ).stdout.strip()
    if not container:
        raise RuntimeError(f'Contêiner obrigatório ausente: {service}')
    raw = subprocess.run(
        ['docker', 'inspect', '--format', '{{json .Config.Env}}', container],
        text=True, capture_output=True, check=True
    ).stdout
    try:
        return parse_container_environment(json.loads(raw))
    except (ValueError, TypeError):
        raise RuntimeError(f'Não foi possível ler a configuração interna de {service}.') from None


def extract_compose_environment(configuration, service):
    environment = configuration.get('services', {}).get(service, {}).get('environment', {})
    if isinstance(environment, dict):
        return {str(key): '' if value is None else str(value) for key, value in environment.items()}
    if isinstance(environment, list):
        return parse_container_environment(environment)
    return {}


def compose_environment(compose, service):
    raw = subprocess.run(
        compose + ['config', '--format', 'json'], cwd=CENTRAL, text=True,
        capture_output=True, check=True
    ).stdout
    try:
        return extract_compose_environment(json.loads(raw), service)
    except (ValueError, TypeError):
        raise RuntimeError('Não foi possível interpretar a configuração resolvida do Wazuh.') from None


def complete_missing_passwords(credentials, secret_reader=getpass.getpass):
    completed = dict(credentials)
    labels = {
        'INDEXER_PASSWORD': 'Senha atual do usuário técnico do Indexer',
        'API_PASSWORD': 'Senha atual do usuário técnico da API Wazuh',
    }
    for key, label in labels.items():
        if not completed.get(key):
            completed[key] = secret_reader(label + ': ').strip()
    return completed


def merge_wazuh_credentials(dashboard, container, compose_manager):
    """Combine credential sources, preferring the current Compose definition.

    A running manager may still contain the environment from before a password
    rotation.  The resolved Compose configuration is the source used on the
    next recreation and must therefore win over that stale container value.
    """
    credentials = dict(dashboard)
    credentials.update(container)
    credentials.update(compose_manager)
    return credentials


def require_environment():
    if os.geteuid() != 0:
        raise RuntimeError('Execute com sudo.')
    for command in ('docker', 'openssl'):
        if not shutil.which(command):
            raise RuntimeError(f'Comando obrigatório ausente: {command}')
    if not (CENTRAL / 'docker-compose.yml').is_file():
        raise RuntimeError(f'Pilha Wazuh não encontrada em {CENTRAL}.')
    memory_gib = os.sysconf('SC_PAGE_SIZE') * os.sysconf('SC_PHYS_PAGES') / 1024**3
    cpu_count = os.cpu_count() or 0
    free_gib = shutil.disk_usage('/').free / 1024**3
    provisioned = wazuh_is_provisioned()
    minimum_free_gib = required_free_gib(provisioned)
    if cpu_count < 4 or memory_gib < 10 or free_gib < minimum_free_gib:
        raise RuntimeError(
            f'Recursos insuficientes: {cpu_count} CPUs, {memory_gib:.1f} GiB RAM, '
            f'{free_gib:.1f} GiB livres. O perfil leve requer 4 CPUs, 10 GiB RAM e '
            f'{minimum_free_gib} GiB livres nesta etapa.'
        )
    if free_gib < RECOMMENDED_FREE_GIB:
        stage = 'reexecução' if provisioned else 'primeira instalação'
        print(
            f'AVISO: {free_gib:.1f} GiB livres ({stage}). O perfil leve será usado '
            'com retenção reduzida e sem Grafana, Loki, Alloy, cAdvisor e Wazuh Dashboard.'
        )


def wait_services(compose, services, timeout=240):
    deadline = time.time() + timeout
    while time.time() < deadline:
        ready = True
        for service in services:
            container = subprocess.run(compose + ['ps', '-q', service], cwd=CENTRAL,
                                       text=True, capture_output=True, check=True).stdout.strip()
            if not container:
                ready = False
                break
            state = subprocess.run(['docker', 'inspect', '--format',
                '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}', container],
                text=True, capture_output=True, check=True).stdout.strip().split()
            if not state or state[0] != 'running' or (len(state) > 1 and state[1] != 'healthy'):
                ready = False
                break
        if ready:
            return
        time.sleep(5)
    raise RuntimeError('A pilha Wazuh não ficou saudável dentro do tempo esperado.')


def detect_lan_ip():
    connection = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        connection.connect(('1.1.1.1', 53))
        return connection.getsockname()[0]
    except OSError:
        return ''
    finally:
        connection.close()


def install_api_certificate(compose):
    cert_dir = PROJECT / 'security' / 'certs'
    cert_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='cybergov-wazuh-cert-') as directory:
        certificate = Path(directory) / 'server.crt'
        private_key = Path(directory) / 'server.key'
        run(['openssl', 'req', '-x509', '-nodes', '-newkey', 'rsa:3072', '-sha256', '-days', '365',
             '-subj', '/CN=wazuh.manager', '-addext', 'subjectAltName=DNS:wazuh.manager',
             '-keyout', str(private_key), '-out', str(certificate)], quiet=True)
        # Preserve the first API certificate for recovery without exposing its private key outside the volume.
        run(compose + ['exec', '-T', 'wazuh.manager', 'cp', '-n',
            '/var/ossec/api/configuration/ssl/server.crt',
            '/var/ossec/api/configuration/ssl/server.crt.pre-cybergov'], cwd=CENTRAL, quiet=True, check=False)
        run(compose + ['exec', '-T', 'wazuh.manager', 'cp', '-n',
            '/var/ossec/api/configuration/ssl/server.key',
            '/var/ossec/api/configuration/ssl/server.key.pre-cybergov'], cwd=CENTRAL, quiet=True, check=False)
        run(compose + ['cp', str(certificate), 'wazuh.manager:/var/ossec/api/configuration/ssl/server.crt'], cwd=CENTRAL, quiet=True)
        run(compose + ['cp', str(private_key), 'wazuh.manager:/var/ossec/api/configuration/ssl/server.key'], cwd=CENTRAL, quiet=True)
        run(compose + ['exec', '-T', 'wazuh.manager', 'chown', 'wazuh:wazuh',
            '/var/ossec/api/configuration/ssl/server.crt',
            '/var/ossec/api/configuration/ssl/server.key'], cwd=CENTRAL, quiet=True)
        run(compose + ['exec', '-T', 'wazuh.manager', 'chmod', '640',
            '/var/ossec/api/configuration/ssl/server.crt',
            '/var/ossec/api/configuration/ssl/server.key'], cwd=CENTRAL, quiet=True)
        shutil.copyfile(certificate, cert_dir / 'wazuh-api-ca.pem')
    shutil.copyfile(CENTRAL / 'config' / 'wazuh_indexer_ssl_certs' / 'root-ca.pem', cert_dir / 'root-ca.pem')
    run(compose + ['restart', 'wazuh.manager'], cwd=CENTRAL, quiet=True)
    wait_services(compose, ['wazuh.manager'])


def check_cybergov(compose, timeout=150):
    deadline = time.time() + timeout
    api_available = False
    engine_available = False
    probe = (
        'from wazuh_connector import manager_status,indexer_status; '
        'manager_status(); indexer_status()'
    )
    while time.time() < deadline:
        try:
            with urllib.request.urlopen('http://127.0.0.1:8080/api/health', timeout=10) as response:
                api_available = response.status == 200
        except (OSError, ValueError):
            api_available = False
        if api_available:
            result = subprocess.run(
                compose + ['exec', '-T', 'api', 'python', '-c', probe],
                cwd=PROJECT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            engine_available = result.returncode == 0
            if engine_available:
                return
        time.sleep(5)
    suffix = ('API indisponível' if not api_available
              else 'Manager ou Indexer indisponível para a API')
    raise RuntimeError(
        'CyberGov iniciou, mas a validação de segurança falhou: ' + suffix +
        '. Nenhuma credencial foi exibida.'
    )


def main():
    require_environment()
    env_path = PROJECT / '.env'
    existing, _ = read_migration_env(env_path)
    secret_directory = Path(existing.get('CYBERGOV_SECRETS_DIR') or DEFAULT_SECRET_DIRECTORY)
    migrate_secrets(PROJECT, secret_directory)
    print('As credenciais serão obtidas da configuração interna do Wazuh, sem exibição nos logs.')
    default_address = detect_lan_ip()
    manager_address = input(f'IP/DNS do Manager acessível pelos servidores [{default_address}]: ').strip() or default_address
    if not manager_address:
        raise RuntimeError('O endereço do Manager é obrigatório.')

    compose = ['docker', 'compose', '-p', 'cybergov-wazuh']
    run(compose + ['config', '--quiet'], cwd=CENTRAL)
    # O CyberGov usa somente Manager e Indexer. O Dashboard oficial é técnico e
    # desnecessário no laboratório leve, pois a interface apresentada é a nossa.
    run(compose + ['up', '-d', 'wazuh.indexer', 'wazuh.manager'], cwd=CENTRAL)
    wait_services(compose, ['wazuh.manager', 'wazuh.indexer'])
    dashboard_credentials = compose_environment(compose, 'wazuh.dashboard')
    container_credentials = service_environment(compose, 'wazuh.manager')
    manager_credentials = compose_environment(compose, 'wazuh.manager')
    # O contêiner pode carregar a senha anterior depois de uma rotação. A
    # configuração resolvida do Compose é a fonte atual e deve prevalecer.
    # O Dashboard não precisa ser iniciado para fornecer o fallback da API.
    credentials = merge_wazuh_credentials(
        dashboard_credentials, container_credentials, manager_credentials
    )
    credentials = complete_missing_passwords(credentials)
    required_credentials = ('INDEXER_USERNAME', 'INDEXER_PASSWORD', 'API_USERNAME', 'API_PASSWORD')
    missing = [key for key in required_credentials if not credentials.get(key)]
    if missing:
        raise RuntimeError(
            'A configuração Wazuh não contém as chaves técnicas esperadas: ' + ', '.join(missing)
        )
    indexer_user = credentials['INDEXER_USERNAME']
    indexer_password = credentials['INDEXER_PASSWORD']
    api_user = credentials['API_USERNAME']
    api_password = credentials['API_PASSWORD']
    install_api_certificate(compose)

    write_secret(secret_directory, 'wazuh_indexer_password', indexer_password, replace=True)
    write_secret(secret_directory, 'wazuh_api_password', api_password, replace=True)
    sanitize_env(env_path, secret_directory, {
        'WAZUH_INDEXER_URL':'https://wazuh.indexer:9200',
        'WAZUH_INDEXER_USER':indexer_user,
        'WAZUH_CA_FILE':'/app/security-certs/root-ca.pem',
        'WAZUH_API_URL':'https://wazuh.manager:55000',
        'WAZUH_API_USER':api_user,
        'WAZUH_API_CA_FILE':'/app/security-certs/wazuh-api-ca.pem',
        'WAZUH_MANAGER_ADDRESS':manager_address,
        'WAZUH_DOCKER_NETWORK':'cybergov-wazuh_default',
    })
    cyber = ['docker', 'compose', '-f', 'docker-compose.yml',
             '-f', 'security/docker-compose.light.yml',
             '-f', 'security/docker-compose.wazuh-link.yml', '-p', 'cybergov']
    run(['docker', 'network', 'inspect', 'cybergov-wazuh_default'], quiet=True)
    run(cyber + ['config', '--quiet'], cwd=PROJECT)
    run(cyber + ['up', '-d', '--build', '--force-recreate',
        'postgres', 'api', 'identity-worker', 'trigger-worker', 'dashboard', 'portal', 'blackbox-exporter', 'snmp-exporter',
        'node-exporter', 'postgres-exporter', 'prometheus', 'alertmanager'], cwd=PROJECT)
    # Estes componentes são úteis para diagnóstico avançado, mas duplicam a UI
    # ou adicionam armazenamento que não é necessário para validar esta sprint.
    run(cyber + ['stop', 'loki', 'alloy', 'cadvisor'], cwd=PROJECT,
        quiet=True, check=False)
    check_cybergov(cyber)
    activation = subprocess.run(
        cyber + ['exec', '-T', 'api', 'python', 'manage_admin.py', 'issue-setup-code'],
        cwd=PROJECT, text=True, capture_output=True, check=True,
    ).stdout.strip()
    print('Engine central e CyberGov conectados. O painel está pronto para matricular um servidor.')
    if activation and activation != 'CONFIGURED':
        print('Código de ativação inicial do painel (uso único, válido por 30 minutos):')
        print(activation)
        print('Abra o CyberGov e defina o usuário e a senha na tela de primeiro acesso.')


if __name__ == '__main__':
    try:
        main()
    except (RuntimeError, subprocess.CalledProcessError) as error:
        print(f'ERRO: {error}', file=sys.stderr)
        raise SystemExit(1)
