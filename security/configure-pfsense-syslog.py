#!/usr/bin/env python3
"""Enable a restricted Wazuh remote-syslog listener for one authorized pfSense."""
import argparse
import ipaddress
import re
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
from pathlib import Path


def _validate_fragments(content):
    """Wazuh accepts several top-level ossec_config blocks in one file."""
    try:
        ET.fromstring(f'<cybergov_root>{content}</cybergov_root>')
    except ET.ParseError as error:
        raise ValueError(f'Configuração Wazuh inválida: {error}') from None


def update_remote_syslog_text(content, allowed_ip, protocol='udp', port=514):
    ipaddress.ip_address(allowed_ip)
    if protocol not in {'udp', 'tcp'} or not 1 <= port <= 65535:
        raise ValueError('Protocolo ou porta inválida.')
    _validate_fragments(content)
    for match in re.finditer(r'<remote\b[^>]*>.*?</remote\s*>', content,
                             flags=re.IGNORECASE | re.DOTALL):
        remote_text = match.group(0)
        remote = ET.fromstring(remote_text)
        connection = remote.findtext('connection', '').strip().lower()
        existing_ip = remote.findtext('allowed-ips', '').strip()
        if connection == 'syslog' and existing_ip == allowed_ip:
            updated_remote = re.sub(r'(<port\b[^>]*>).*?(</port\s*>)',
                                    rf'\g<1>{port}\g<2>', remote_text, count=1,
                                    flags=re.IGNORECASE | re.DOTALL)
            updated_remote = re.sub(r'(<protocol\b[^>]*>).*?(</protocol\s*>)',
                                    rf'\g<1>{protocol}\g<2>', updated_remote, count=1,
                                    flags=re.IGNORECASE | re.DOTALL)
            updated = content[:match.start()] + updated_remote + content[match.end():]
            _validate_fragments(updated)
            return updated, False
    fragment = (f'\n\n<ossec_config>\n  <remote>\n'
                f'    <connection>syslog</connection>\n'
                f'    <port>{port}</port>\n'
                f'    <protocol>{protocol}</protocol>\n'
                f'    <allowed-ips>{allowed_ip}</allowed-ips>\n'
                f'  </remote>\n</ossec_config>\n')
    updated = content.rstrip() + fragment
    _validate_fragments(updated)
    return updated, True


def configure_remote_syslog(config_path, allowed_ip, protocol='udp', port=514):
    content = Path(config_path).read_text(encoding='utf-8')
    updated, created = update_remote_syslog_text(content, allowed_ip, protocol, port)
    Path(config_path).write_text(updated, encoding='utf-8')
    return created


def apply_manager_config(central_dir, allowed_ip, timeout=60):
    """Recreate the Manager so its declarative config reaches the persistent etc volume."""
    compose = ['docker', 'compose', '-p', 'cybergov-wazuh']
    subprocess.run(compose + ['up', '-d', '--force-recreate', 'wazuh.manager'],
                   cwd=central_dir, check=True)
    marker = f'<allowed-ips>{allowed_ip}</allowed-ips>'
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        check = subprocess.run(
            compose + ['exec', '-T', 'wazuh.manager', 'grep', '-Fq', marker,
                       '/var/ossec/etc/ossec.conf'],
            cwd=central_dir, check=False)
        if check.returncode == 0:
            return
        time.sleep(2)
    raise RuntimeError(
        'O Manager reiniciou, mas o listener Syslog não apareceu na configuração ativa.')


def _pfsense_logtest_ok(output):
    return ('cybergov-pfsense-webgui-success' in output and
            "id: '100510'" in output and
            'Alert to be generated' in output)


def install_pfsense_rules(central_dir):
    """Install versioned CyberGov decoders/rules in the Manager persistent volume."""
    compose = ['docker', 'compose', '-p', 'cybergov-wazuh']
    assets = Path(__file__).resolve().parent / 'wazuh'
    files = (
        (assets / 'pfsense_decoders.xml',
         'wazuh.manager:/var/ossec/etc/decoders/0600-cybergov-pfsense_decoders.xml'),
        (assets / 'pfsense_rules.xml',
         'wazuh.manager:/var/ossec/etc/rules/0600-cybergov-pfsense_rules.xml'),
    )
    for source, destination in files:
        if not source.is_file():
            raise RuntimeError(f'Arquivo de integração ausente: {source.name}')
        subprocess.run(compose + ['cp', str(source), destination],
                       cwd=central_dir, check=True)
    subprocess.run(compose + ['exec', '-T', 'wazuh.manager', 'chown',
                              'root:wazuh',
                              '/var/ossec/etc/decoders/0600-cybergov-pfsense_decoders.xml',
                              '/var/ossec/etc/rules/0600-cybergov-pfsense_rules.xml'],
                   cwd=central_dir, check=True)
    subprocess.run(compose + ['exec', '-T', 'wazuh.manager', 'chmod', '640',
                              '/var/ossec/etc/decoders/0600-cybergov-pfsense_decoders.xml',
                              '/var/ossec/etc/rules/0600-cybergov-pfsense_rules.xml'],
                   cwd=central_dir, check=True)
    subprocess.run(compose + ['restart', 'wazuh.manager'],
                   cwd=central_dir, check=True)
    sample = ("Oct 23 23:44:13 php-fpm[395]: /index.php: Successful login "
              "for user 'cybergov-validation' from: 192.0.2.10 (Local Database)\n")
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        check = subprocess.run(
            compose + ['exec', '-T', 'wazuh.manager',
                       '/var/ossec/bin/wazuh-logtest'],
            cwd=central_dir, input=sample, text=True,
            capture_output=True, check=False)
        output = (check.stdout or '') + '\n' + (check.stderr or '')
        if check.returncode == 0 and _pfsense_logtest_ok(output):
            return
        time.sleep(2)
    raise RuntimeError(
        'As regras foram copiadas, mas o Wazuh não reconheceu o login aceito de validação.')


def main():
    parser = argparse.ArgumentParser(description='Autoriza um pfSense a enviar Syslog ao Wazuh Manager.')
    parser.add_argument('--pfsense-ip', required=True, help='IP de origem exato do pfSense')
    parser.add_argument('--central-dir', default='/opt/cybergov-wazuh/single-node')
    parser.add_argument('--protocol', choices=('udp', 'tcp'), default='udp')
    parser.add_argument('--port', type=int, default=514)
    parser.add_argument('--no-restart', action='store_true')
    args = parser.parse_args()
    config = Path(args.central_dir) / 'config' / 'wazuh_cluster' / 'wazuh_manager.conf'
    if not config.is_file():
        parser.error(f'Configuração do Manager não encontrada em {config}')
    backup = config.with_suffix(config.suffix + '.before-pfsense')
    if not backup.exists():
        shutil.copy2(config, backup)
    created = configure_remote_syslog(config, args.pfsense_ip, args.protocol, args.port)
    if not args.no_restart:
        apply_manager_config(args.central_dir, args.pfsense_ip)
        install_pfsense_rules(args.central_dir)
    action = 'criada' if created else 'atualizada'
    print(f'Coleta Syslog {action} para a origem autorizada. Nenhuma credencial foi exibida.')


if __name__ == '__main__':
    main()
