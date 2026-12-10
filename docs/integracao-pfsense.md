# Integração pfSense — eventos reais no CyberGov

O pfSense não recebe o agente Linux. Ele envia seus eventos por **Syslog remoto**
ao Wazuh Manager; o CyberGov consulta o Wazuh Indexer e correlaciona os registros
pelo IP de origem cadastrado. O painel separa falhas e sucessos de autenticação,
eventos de firewall, possíveis intrusões, configuração e outras ocorrências, além
de mostrar os IPs de origem mais frequentes.

## 1. Autorizar somente o pfSense no Manager

Na VM do CyberGov, substitua o IP pelo endereço real do pfSense:

```bash
cd /mnt/hgfs/cyber
sudo python3 security/configure-pfsense-syslog.py --pfsense-ip 192.168.1.1
```

O script altera a configuração declarativa do Manager, guarda uma cópia anterior,
recria somente o `wazuh.manager` e confirma o listener na configuração ativa antes
de concluir. Ele também instala os decoders e regras locais versionados do CyberGov
para eventos conhecidos da interface pfSense. O listener padrão usa UDP/514 e aceita
somente o IP informado. Confirme que a pilha oficial publica `514:514/udp` e que
o firewall da VM permite essa porta apenas a partir do pfSense. Não publique essa
porta na Internet.

## 2. Configurar o pfSense

Em **Status > System Logs > Settings > Remote Logging Options**:

1. habilite o envio de logs remotos;
2. informe o IP LAN da VM que executa o Wazuh Manager e a porta 514;
3. selecione inicialmente Firewall Events e System Events;
4. inclua eventos de autenticação/VPN quando esses serviços forem utilizados;
5. salve e gere uma tentativa de login inválida controlada para validar a coleta.

Os nomes podem variar conforme a versão do pfSense. Use o mesmo endereço de
origem cadastrado no CyberGov; NAT ou múltiplas interfaces podem alterar o IP que
chega ao Manager.

## 3. Cadastrar no CyberGov

Na aba **Ativos**:

- Tipo: `Rede`;
- Perfil de proteção: `Firewall / equipamento de rede`;
- Modo de coleta: `pfSense / firewall via Syslog`;
- Destino: IP de origem do pfSense, sem porta ou URL.

Depois, abra **Segurança**, selecione o ativo e consulte. Um resultado vazio não
prova ausência de eventos: valide primeiro o recebimento no índice `wazuh-alerts*`.

## Limites atuais

- O fluxo de eventos desta página é somente leitura. A contenção por alias é um
  conector separado, autenticado e auditado; consulte `automacao-firewall.md`.
- O CyberGov exibe até 100 eventos recentes das últimas 24 horas; o total vem do índice.
- A precisão das categorias depende dos decoders/regras Wazuh que processarem o log.
- Métricas de interface, estado de gateway e tráfego por enlace exigem SNMP/Telegraf,
  que ainda não fazem parte desta integração.
