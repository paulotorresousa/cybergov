#!/usr/bin/env python3
"""Prepare the existing Wazuh 4.14.7 lab and connect it to CyberGov without printing secrets."""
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


def read_env(path):
    values, lines = {}, []
    for line in path.read_text(encoding='utf-8').splitlines() if path.exists() else []:
        lines.append(line)
        if line and not line.lstrip().startswith('#') and '=' in line:
            key, value = line.split('=', 1)
            values[key] = value
    return values, lines


def write_env(path, updates):
    _, lines = read_env(path)
    remaining = dict(updates)
    output = []
    for line in lines:
        if line and not line.lstrip().startswith('#') and '=' in line:
            key = line.split('=', 1)[0]
            if key in remaining:
                output.append(f'{key}={remaining.pop(key)}')
                continue
        output.append(line)
    if output and output[-1] != '':
        output.append('')
    output.extend(f'{key}={value}' for key, value in remaining.items())
    temporary = path.with_name('.env.cybergov.tmp')
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    with os.fdopen(descriptor, 'w', encoding='utf-8') as stream:
        stream.write('\n'.join(output) + '\n')
    os.replace(temporary, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def secret_literal(value):
    if any(character in value for character in ('\n', '\r', '\0')):
        raise RuntimeError('Credencial contém caractere não permitido em arquivo de ambiente.')
    if "'" in value:
        raise RuntimeError("Para esta validação, escolha uma credencial sem aspas simples (').")
    return "'" + value + "'"


def dotenv_value(value):
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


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


def check_cybergov(admin_token, timeout=150):
    deadline = time.time() + timeout
    last_result = {}
    terminal_reasons = {
        'authentication_failed', 'tls_verification_failed', 'tls_failed',
        'dns_failed', 'configure_https', 'configure_ca', 'configure_manager',
        'configure_credentials', 'unexpected_http_status',
    }
    while time.time() < deadline:
        request = urllib.request.Request('http://127.0.0.1:8080/api/security/readiness',
                                         headers={'X-Admin-Token': admin_token})
        try:
            with urllib.request.urlopen(request, timeout=15) as response:
                result = json.load(response)
            last_result = result
            if result.get('ready'):
                return
        except urllib.error.HTTPError as error:
            try:
                last_result = json.loads(error.read(65537))
            except (ValueError, OSError):
                last_result = {'http_status': error.code}
        except (OSError, ValueError):
            pass
        reasons = {
            component.get('reason')
            for component in last_result.values()
            if isinstance(component, dict) and component.get('reason')
        } if isinstance(last_result, dict) else set()
        if reasons & terminal_reasons:
            break
        time.sleep(5)
    details = []
    for name in ('manager', 'indexer'):
        component = last_result.get(name, {}) if isinstance(last_result, dict) else {}
        if not component.get('available'):
            details.append(f'{name}={component.get("reason", "sem resposta")}')
    suffix = '; '.join(details) or 'API de prontidão sem resposta'
    raise RuntimeError(
        'CyberGov iniciou, mas a validação de segurança falhou: ' + suffix +
        '. Nenhuma credencial foi exibida.'
    )


def main():
    require_environment()
    env_path = PROJECT / '.env'
    existing, _ = read_env(env_path)
    admin_token = dotenv_value(existing.get('CYBERGOV_ADMIN_TOKEN', ''))
    if len(admin_token) < 20:
        raise RuntimeError('CYBERGOV_ADMIN_TOKEN existente está ausente ou muito curto.')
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

    write_env(env_path, {
        'WAZUH_INDEXER_URL':'https://wazuh.indexer:9200',
        'WAZUH_INDEXER_USER':indexer_user,
        'WAZUH_INDEXER_PASSWORD':secret_literal(indexer_password),
        'WAZUH_CA_FILE':'/app/security-certs/root-ca.pem',
        'WAZUH_API_URL':'https://wazuh.manager:55000',
        'WAZUH_API_USER':api_user,
        'WAZUH_API_PASSWORD':secret_literal(api_password),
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
        'postgres', 'api', 'dashboard', 'portal', 'blackbox-exporter', 'snmp-exporter',
        'node-exporter', 'postgres-exporter', 'prometheus', 'alertmanager'], cwd=PROJECT)
    # Estes componentes são úteis para diagnóstico avançado, mas duplicam a UI
    # ou adicionam armazenamento que não é necessário para validar esta sprint.
    run(cyber + ['stop', 'loki', 'alloy', 'cadvisor'], cwd=PROJECT,
        quiet=True, check=False)
    check_cybergov(admin_token)
    print('Engine central e CyberGov conectados. O painel está pronto para matricular um servidor.')


if __name__ == '__main__':
    try:
        main()
    except (RuntimeError, subprocess.CalledProcessError) as error:
        print(f'ERRO: {error}', file=sys.stderr)
        raise SystemExit(1)
