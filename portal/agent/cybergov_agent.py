#!/usr/bin/env python3
"""Agente Linux CyberGov. Sem comandos remotos ou portas abertas."""
import argparse
import base64
import getpass
import json
import os
import platform
import re
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

VERSION = '0.3.0'
WAZUH_PACKAGE_VERSION = '4.14.7-1'

SERVICE_UNIT = '''[Unit]
Description=CyberGov Linux telemetry agent
Wants=network-online.target
After=network-online.target
[Service]
User=cybergov-agent
Group=cybergov-agent
ExecStart=/usr/bin/python3 -u /opt/cybergov-agent/cybergov_agent.py run --config /etc/cybergov-agent/agent.json
Restart=on-failure
RestartSec=15
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
CapabilityBoundingSet=
UMask=0077
[Install]
WantedBy=multi-user.target
'''


def install_service(args):
    if platform.system() != 'Linux' or not os.path.isdir('/run/systemd/system'):
        raise ValueError('A instalação automática requer Linux com systemd.')
    if os.geteuid() != 0:
        raise ValueError('Autorize a instalação uma vez: sudo python3 cybergov_agent.py install --config agent.json')
    import pwd
    source = os.path.abspath(args.config)
    if os.stat(source).st_mode & 0o077:
        raise ValueError('Proteja a configuração com chmod 600 antes de instalar.')
    with open(source, encoding='utf-8') as stream:
        config = json.load(stream)
    validate_server(config['server'], config.get('allow_insecure_http', False))
    if len(config.get('token', '')) < 20 or not config.get('asset_id'):
        raise ValueError('Configure o agente antes de instalar.')
    try:
        account = pwd.getpwnam('cybergov-agent')
    except KeyError:
        subprocess.run(['useradd', '--system', '--user-group', '--no-create-home', '--shell', '/usr/sbin/nologin', 'cybergov-agent'], check=True)
        account = pwd.getpwnam('cybergov-agent')
    if account.pw_uid == 0:
        raise ValueError('O usuário do serviço não pode ser root.')
    for directory in ('/opt/cybergov-agent', '/etc/cybergov-agent'):
        os.makedirs(directory, exist_ok=True)
    os.chmod('/opt/cybergov-agent', 0o755)
    os.chown('/opt/cybergov-agent', 0, 0)
    os.chmod('/etc/cybergov-agent', 0o700)
    os.chown('/etc/cybergov-agent', account.pw_uid, account.pw_gid)
    # Conteúdo em memória permite reinstalar a partir do próprio diretório.
    with open(__file__, 'rb') as stream:
        script = stream.read()
    subprocess.run(['systemctl', 'stop', 'cybergov-agent.service'], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    files = [('/opt/cybergov-agent/cybergov_agent.py', script, 0o644, 0, 0),
             ('/etc/cybergov-agent/agent.json', json.dumps(config).encode(), 0o600, account.pw_uid, account.pw_gid),
             ('/etc/systemd/system/cybergov-agent.service', SERVICE_UNIT.encode(), 0o644, 0, 0)]
    for path, content, mode, uid, gid in files:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
        with os.fdopen(descriptor, 'wb') as stream:
            os.fchmod(stream.fileno(), mode)
            os.fchown(stream.fileno(), uid, gid)
            stream.write(content)
    subprocess.run(['systemctl', 'daemon-reload'], check=True)
    subprocess.run(['systemctl', 'enable', '--now', 'cybergov-agent.service'], check=True)
    subprocess.run(['systemctl', 'is-active', '--quiet', 'cybergov-agent.service'], check=True)
    print('Agente instalado e ativo. Pode fechar o terminal; ele iniciará automaticamente no boot.')


def _run(command, **kwargs):
    return subprocess.run(command, check=True, **kwargs)


def install_wazuh_package():
    """Install the official Wazuh agent on Debian-family Linux without enrolling it."""
    if not shutil.which('apt-get') or not os.path.exists('/etc/debian_version'):
        raise ValueError('O instalador unificado v0.2 suporta Debian, Ubuntu e derivados com apt.')
    if os.path.exists('/var/ossec/bin/wazuh-control'):
        return
    environment = dict(os.environ, DEBIAN_FRONTEND='noninteractive')
    _run(['apt-get', 'update'], env=environment)
    _run(['apt-get', 'install', '-y', '--no-install-recommends', 'ca-certificates', 'curl', 'gnupg', 'apt-transport-https'], env=environment)
    with tempfile.NamedTemporaryFile(prefix='wazuh-key-', delete=False) as temporary:
        key_path = temporary.name
    try:
        request = urllib.request.Request('https://packages.wazuh.com/key/GPG-KEY-WAZUH',
                                         headers={'User-Agent': 'CyberGov-Agent/0.2'})
        with urllib.request.urlopen(request, timeout=30) as response, open(key_path, 'wb') as output:
            data = response.read(1024 * 1024 + 1)
            if len(data) > 1024 * 1024:
                raise ValueError('Chave de assinatura do repositório excedeu o limite esperado.')
            output.write(data)
        _run(['gpg', '--batch', '--yes', '--no-default-keyring',
              '--keyring', '/usr/share/keyrings/wazuh.gpg', '--import', key_path],
             stdout=subprocess.DEVNULL)
        os.chmod('/usr/share/keyrings/wazuh.gpg', 0o644)
    finally:
        try:
            os.unlink(key_path)
        except OSError:
            pass
    repository = '/etc/apt/sources.list.d/wazuh.list'
    descriptor = os.open(repository, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
    with os.fdopen(descriptor, 'w', encoding='utf-8') as stream:
        stream.write('deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main\n')
    _run(['apt-get', 'update'], env=environment)
    _run(['apt-get', 'install', '-y', '--no-install-recommends', f'wazuh-agent={WAZUH_PACKAGE_VERSION}'], env=environment)
    _run(['apt-mark', 'hold', 'wazuh-agent'])
    # Keep the repository disabled after installation to avoid an incompatible unattended upgrade.
    with open(repository, 'w', encoding='utf-8') as stream:
        stream.write('# deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main\n')


def request_enrollment(server, asset_id, token, allow_http):
    server = validate_server(server, allow_http)
    payload = json.dumps({'asset_id': asset_id, 'hostname': platform.node().lower()}).encode()
    request = urllib.request.Request(server + '/api/agent/enroll', data=payload,
        headers={'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token}, method='POST')
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *unused):
            return None
    try:
        with urllib.request.build_opener(NoRedirect()).open(request, timeout=15) as response:
            raw = response.read(128 * 1024 + 1)
        if len(raw) > 128 * 1024:
            raise ValueError('Resposta de matrícula inválida.')
        result = json.loads(raw)
        security = result['security']
        if (result.get('asset_id') != asset_id or len(result.get('telemetry_token', '')) < 20
                or not str(security.get('agent_id', '')).isdigit() or len(security.get('agent_key', '')) < 64):
            raise ValueError('Resposta de matrícula inválida.')
        return result
    except urllib.error.HTTPError as error:
        try:
            result = json.loads(error.read(32768))
            message = result.get('message', '')
            reason = result.get('reason', '')
        except Exception:
            message, reason = '', ''
        detail = f' Código técnico: {reason}.' if reason else ''
        raise ValueError((message + detail).strip() or f'Matrícula recusada (HTTP {error.code}).') from None
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError):
        raise ValueError('Não foi possível concluir a matrícula segura no CyberGov.') from None


def validate_wazuh_identity(security):
    manager = str(security['manager']).strip()
    parsed = urllib.parse.urlparse('//' + manager)
    if (not parsed.hostname or parsed.port or parsed.username or parsed.password or parsed.path
            or parsed.query or parsed.fragment or manager != parsed.hostname):
        raise ValueError('Endereço do Wazuh Manager inválido.')
    try:
        decoded = base64.b64decode(security['agent_key'], validate=True).decode()
    except (ValueError, UnicodeError):
        raise ValueError('Chave específica do agente Wazuh inválida.') from None
    fields = decoded.strip().split(' ')
    if (len(fields) != 4 or fields[0] != str(security['agent_id'])
            or fields[1] != security['agent_name'] or fields[2].lower() != 'any'):
        raise ValueError('Identidade Wazuh não corresponde ao ativo matriculado.')
    return manager, decoded.strip()


def update_wazuh_config_text(content, manager):
    """Update one client block while preserving Wazuh's multi-root config file."""
    client_match = re.search(r'<client(?:\s[^>]*)?>.*?</client\s*>', content,
                             flags=re.DOTALL | re.IGNORECASE)
    if client_match:
        try:
            client = ET.fromstring(client_match.group(0))
        except ET.ParseError:
            raise ValueError('Bloco client da configuração Wazuh é inválido.') from None
        server = client.find('server')
        if server is None:
            server = ET.SubElement(client, 'server')
        address = server.find('address')
        if address is None:
            address = ET.SubElement(server, 'address')
        address.text = manager
        updated = content[:client_match.start()] + ET.tostring(
            client, encoding='unicode'
        ) + content[client_match.end():]
    else:
        closing = re.search(r'</ossec_config\s*>', content, flags=re.IGNORECASE)
        if not closing:
            raise ValueError('Configuração Wazuh não contém bloco ossec_config.')
        fragment = ('  <client>\n    <server>\n'
                    f'      <address>{manager}</address>\n'
                    '    </server>\n  </client>\n')
        updated = content[:closing.start()] + fragment + content[closing.start():]
    marker = 'cybergov-security-monitoring-v1'
    if marker not in updated:
        journald = ''
        if not re.search(r'<location\s*>\s*journald\s*</location\s*>', updated,
                         flags=re.IGNORECASE):
            journald = ('  <localfile>\n'
                        '    <location>journald</location>\n'
                        '    <log_format>journald</log_format>\n'
                        '  </localfile>\n')
        # report_changes is intentionally omitted: record metadata and hashes,
        # but do not copy the contents of sensitive configuration files.
        monitoring = (f'\n<!-- {marker} -->\n<ossec_config>\n'
                      '  <syscheck>\n'
                      '    <disabled>no</disabled>\n'
                      '    <frequency>43200</frequency>\n'
                      '    <scan_on_start>yes</scan_on_start>\n'
                      '    <directories check_all="yes" realtime="yes">/etc</directories>\n'
                      '    <directories check_all="yes" realtime="yes">/usr/local/bin,/usr/local/sbin</directories>\n'
                      '  </syscheck>\n'
                      f'{journald}'
                      '</ossec_config>\n')
        updated = updated.rstrip() + monitoring
    try:
        ET.fromstring('<cybergov_root>' + updated + '</cybergov_root>')
    except ET.ParseError:
        raise ValueError('Configuração Wazuh resultante é inválida.') from None
    return updated


def configure_wazuh(security):
    import grp
    manager, decoded = validate_wazuh_identity(security)
    config_path = '/var/ossec/etc/ossec.conf'
    original_stat = os.stat(config_path, follow_symlinks=False)
    if not os.path.isfile(config_path) or os.path.islink(config_path):
        raise ValueError('Configuração Wazuh local inválida.')
    with open(config_path, encoding='utf-8') as stream:
        updated = update_wazuh_config_text(stream.read(), manager)
    temporary = config_path + '.cybergov.tmp'
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
                         original_stat.st_mode & 0o777)
    with os.fdopen(descriptor, 'w', encoding='utf-8') as stream:
        stream.write(updated)
    os.chmod(temporary, original_stat.st_mode & 0o777)
    os.chown(temporary, original_stat.st_uid, original_stat.st_gid)
    os.replace(temporary, config_path)
    group = grp.getgrnam('wazuh')
    key_path = '/var/ossec/etc/client.keys'
    descriptor = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o640)
    with os.fdopen(descriptor, 'w', encoding='utf-8') as stream:
        os.fchmod(stream.fileno(), 0o640)
        os.fchown(stream.fileno(), 0, group.gr_gid)
        stream.write(decoded + '\n')
    _run(['systemctl', 'daemon-reload'])
    _run(['systemctl', 'enable', '--now', 'wazuh-agent.service'])
    _run(['systemctl', 'is-active', '--quiet', 'wazuh-agent.service'])


def unified_install(args):
    if platform.system() != 'Linux' or not os.path.isdir('/run/systemd/system'):
        raise ValueError('A instalação unificada requer Linux com systemd.')
    if os.geteuid() != 0:
        raise ValueError('Execute o instalador com sudo.')
    server = validate_server(args.server, args.allow_insecure_http)
    install_wazuh_package()
    enrollment_token = getpass.getpass('Código temporário de instalação (não aparece na tela): ').strip()
    if len(enrollment_token) < 20:
        raise ValueError('Código temporário inválido.')
    result = request_enrollment(server, args.asset_id, enrollment_token, args.allow_insecure_http)
    configure_wazuh(result['security'])
    with tempfile.NamedTemporaryFile(mode='w', prefix='cybergov-agent-', delete=False, encoding='utf-8') as stream:
        temporary_config = stream.name
        json.dump({'server': server, 'asset_id': args.asset_id, 'token': result['telemetry_token'],
                   'allow_insecure_http': args.allow_insecure_http}, stream)
    os.chmod(temporary_config, 0o600)
    try:
        install_service(argparse.Namespace(config=temporary_config))
    finally:
        try:
            os.unlink(temporary_config)
        except OSError:
            pass
    print('Proteção CyberGov concluída: infraestrutura e segurança vinculadas automaticamente.')


def cpu_ticks():
    with open('/proc/stat', encoding='utf-8') as stream:
        values = [int(value) for value in stream.readline().split()[1:9]]
    return sum(values), values[3] + values[4]


SAFE_NAME = re.compile(r'^[A-Za-z0-9_.@-]{1,120}$')


def collect_network_totals():
    received = sent = 0
    with open('/proc/net/dev', encoding='utf-8') as stream:
        for line in stream:
            if ':' not in line:
                continue
            interface, values = line.split(':', 1)
            if interface.strip() == 'lo':
                continue
            fields = values.split()
            if len(fields) >= 9:
                received += int(fields[0])
                sent += int(fields[8])
    return received, sent


def collect_partitions():
    result, seen = [], set()
    with open('/proc/mounts', encoding='utf-8') as stream:
        for line in stream:
            fields = line.split()
            if len(fields) < 3 or not fields[0].startswith('/dev/'):
                continue
            device, mount = fields[0], fields[1].replace('\\040', ' ')
            if mount in seen:
                continue
            seen.add(mount)
            try:
                usage = shutil.disk_usage(mount)
            except OSError:
                continue
            result.append({'mount': mount, 'filesystem': device,
                           'percent': 100 * usage.used / max(1, usage.total)})
            if len(result) >= 32:
                break
    return result


def collect_process_states(names):
    requested = {name for name in names if SAFE_NAME.fullmatch(str(name))}
    running = set()
    if requested:
        for entry in os.listdir('/proc'):
            if not entry.isdigit():
                continue
            try:
                with open(f'/proc/{entry}/comm', encoding='utf-8') as stream:
                    running.add(stream.read(121).strip())
            except (OSError, UnicodeError):
                continue
    return [{'name': name, 'state': 'running' if name in running else 'not_running'}
            for name in sorted(requested)]


def collect_service_states(names):
    result = []
    for name in names:
        name = str(name)
        if not SAFE_NAME.fullmatch(name):
            continue
        try:
            completed = subprocess.run(
                ['systemctl', 'is-active', name], check=False, text=True,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=3,
            )
            state = completed.stdout.strip()[:30] or 'unknown'
        except (OSError, subprocess.TimeoutExpired):
            state = 'unknown'
        result.append({'name': name, 'state': state})
    return result


def collect(policy=None):
    policy = policy or {'collect_network': True, 'collect_partitions': True,
                        'services': [], 'processes': []}
    total_before, idle_before = cpu_ticks()
    time.sleep(1)
    total_after, idle_after = cpu_ticks()
    cpu = 100 * (1 - (idle_after - idle_before) / max(1, total_after - total_before))
    with open('/proc/meminfo', encoding='utf-8') as stream:
        memory = {line.split(':')[0]: int(line.split()[1]) for line in stream}
    memory_used = 100 * (1 - memory['MemAvailable'] / memory['MemTotal'])
    disk = shutil.disk_usage('/')
    os_name = platform.system()
    if os.path.exists('/etc/os-release'):
        with open('/etc/os-release', encoding='utf-8') as stream:
            for line in stream:
                if line.startswith('PRETTY_NAME='):
                    os_name = line.partition('=')[2].strip().strip('"')
    metrics = {'cpu_percent': cpu, 'memory_percent': memory_used,
               'disk_percent': 100 * disk.used / disk.total}
    with open('/proc/uptime', encoding='utf-8') as stream:
        metrics['uptime_seconds'] = float(stream.read().split()[0])
    load_1m, load_5m, load_15m = os.getloadavg()
    metrics.update(load_1m=load_1m, load_5m=load_5m, load_15m=load_15m)
    if policy.get('collect_network', True):
        metrics['network_rx_bytes'], metrics['network_tx_bytes'] = collect_network_totals()
    return {
        'agent_version': VERSION,
        'metrics': metrics,
        'inventory': {'hostname': platform.node(), 'kernel': platform.release(), 'os': os_name, 'architecture': platform.machine()},
        'partitions': collect_partitions() if policy.get('collect_partitions', True) else [],
        'services': collect_service_states(policy.get('services', [])),
        'processes': collect_process_states(policy.get('processes', [])),
    }


def validate_server(server, allow_http=False):
    parsed = urllib.parse.urlparse(server)
    if not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError('Endereço do CyberGov inválido.')
    if parsed.scheme != 'https' and not (allow_http and parsed.scheme == 'http'):
        raise ValueError('HTTPS obrigatório. HTTP exige --allow-insecure-http e não deve ser usado em produção.')
    return server.rstrip('/')


def configure(args):
    server = validate_server(args.server, args.allow_insecure_http)
    token = getpass.getpass('Credencial exclusiva do agente (não aparece na tela): ').strip()
    if len(token) < 20:
        raise ValueError('Credencial inválida.')
    path = os.path.abspath(args.config)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.chmod(path, 0o600)
    with os.fdopen(descriptor, 'w', encoding='utf-8') as stream:
        json.dump({'server':server,'asset_id':args.asset_id,'token':token,'allow_insecure_http':args.allow_insecure_http}, stream)
    print('Configuração salva com permissão 600. Não compartilhe este arquivo.')


def run(args):
    if platform.system() != 'Linux':
        raise ValueError('Esta versão requer Linux com /proc.')
    with open(args.config, encoding='utf-8') as stream:
        config = json.load(stream)
    if os.stat(args.config).st_mode & 0o077:
        raise ValueError('Configuração exposta. Execute chmod 600 no arquivo.')
    server = validate_server(config['server'], config.get('allow_insecure_http', False))
    policy = {'collect_network': True, 'collect_partitions': True, 'services': [], 'processes': []}
    interval = 15
    while True:
        try:
            payload = collect(policy)
            payload['asset_id'] = config['asset_id']
            request = urllib.request.Request(server + '/api/agent/heartbeat', data=json.dumps(payload).encode(), headers={'Content-Type':'application/json','Authorization':'Bearer ' + config['token']}, method='POST')
            # Não seguir redirects: evita enviar a credencial a outro destino.
            class NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, *unused):
                    return None
            with urllib.request.build_opener(NoRedirect()).open(request, timeout=10) as response:
                result = json.loads(response.read(65536))
                next_policy = result.get('collection_policy')
                if isinstance(next_policy, dict):
                    policy = next_policy
                interval = max(15, min(300, int(result.get('interval_seconds', 15))))
                print(f'Heartbeat enviado: HTTP {response.status}', flush=True)
        except urllib.error.HTTPError as error:
            print(f'Envio recusado: HTTP {error.code}. Confira credencial e ativo.', flush=True)
            if args.once:
                raise SystemExit(1)
        except (OSError, ValueError):
            print('Falha de comunicação. Nenhuma credencial foi registrada no log.', flush=True)
            if args.once:
                raise SystemExit(1)
        if args.once:
            return
        time.sleep(max(1, interval - 1))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest='command', required=True)
    configuration = subcommands.add_parser('configure')
    configuration.add_argument('--server', required=True)
    configuration.add_argument('--asset-id', required=True)
    configuration.add_argument('--config', default='agent.json')
    configuration.add_argument('--allow-insecure-http', action='store_true')
    execution = subcommands.add_parser('run')
    execution.add_argument('--config', default='agent.json')
    execution.add_argument('--once', action='store_true')
    installation = subcommands.add_parser('install', help='Instala e inicia o serviço em segundo plano (sudo).')
    installation.add_argument('--config', default='agent.json')
    enrollment = subcommands.add_parser('enroll', help='Instala e vincula telemetria e segurança em uma única etapa.')
    enrollment.add_argument('--server', required=True)
    enrollment.add_argument('--asset-id', required=True)
    enrollment.add_argument('--allow-insecure-http', action='store_true')
    args = parser.parse_args()
    try:
        {'configure': configure, 'run': run, 'install': install_service, 'enroll': unified_install}[args.command](args)
    except ValueError as error:
        parser.error(str(error))
    except (OSError, subprocess.CalledProcessError, KeyError):
        parser.error('Operação falhou. Confira arquivos, permissões e systemd; nenhuma credencial foi exibida.')


if __name__ == '__main__':
    main()
