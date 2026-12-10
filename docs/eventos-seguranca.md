# Eventos de segurança por ativo

O CyberGov consulta eventos reais no índice `wazuh-alerts*`. Servidores Linux usam o agente oficial Wazuh; firewalls e equipamentos de rede enviam Syslog ao Manager. A aba **Eventos** mantém essas fontes separadas por ativo e permite consultar uma hora, 24 horas ou sete dias.

## Cobertura apresentada

- integridade de arquivos: criação, alteração e remoção detectadas pelo FIM;
- autenticação: logins aceitos e rejeitados;
- firewall: bloqueios e decisões decodificadas do pfSense;
- privilégios e contas: eventos de sudo, usuários e grupos quando houver regra Wazuh correspondente;
- serviços: inicialização, parada e falha quando houver log e regra correspondente;
- configuração, política, intrusão e demais alertas produzidos pela engine.

O painel mostra até 100 eventos recentes no recorte consultado e informa o total retornado pelo índice. Resultado vazio não comprova ausência de atividade: confirme agente ativo, Syslog, Journald, regras e período.

## Configuração do servidor Linux

O instalador unificado acrescenta uma seção identificada por `cybergov-security-monitoring-v1` ao `ossec.conf`. Ela habilita FIM em tempo real para `/etc`, `/usr/local/bin` e `/usr/local/sbin`, com verificação de atributos e hashes. O instalador preserva Journald quando já existe e o habilita quando ausente.

`report_changes` não é habilitado. Assim, o Wazuh registra caminho, metadados e hashes sem copiar para a central o conteúdo alterado de arquivos de configuração potencialmente sensíveis.

Servidores já matriculados precisam executar novamente o instalador atualizado para receber a seção. A operação é idempotente e preserva a identidade Wazuh existente.

## Validação controlada

No servidor autorizado, depois de atualizar o instalador:

```bash
sudo systemctl restart wazuh-agent
sudo systemctl is-active wazuh-agent
sudo grep -F 'cybergov-security-monitoring-v1' /var/ossec/etc/ossec.conf
```

Para testar FIM sem modificar um arquivo crítico:

```bash
sudo touch /etc/cybergov-fim-test
sudo sh -c 'printf "teste\n" > /etc/cybergov-fim-test'
sudo rm /etc/cybergov-fim-test
```

Para autenticação, faça uma tentativa inválida controlada por SSH a partir de uma origem autorizada. Não execute força bruta nem teste terceiros. Para firewall, gere uma conexão bloqueada autorizada e confirme que o pfSense enviou o evento por Syslog.

Depois, abra **Eventos**, selecione o ativo e consulte **24 horas**. Registre horário, regra, categoria, origem e caminho afetado nas evidências da sprint.

## Limites

- O Indexer armazena alertas, não todos os eventos brutos do sistema. Um log só aparece quando a coleta, o decoder e uma regra produzem alerta.
- O CyberGov não altera arquivos, bloqueia usuários nem executa resposta ativa nesta etapa.
- FIM não registra alterações realizadas enquanto o agente está parado.
- Retenção depende da configuração e do espaço do Indexer.

Referências oficiais:

- https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/basic-settings.html
- https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/journald.html
