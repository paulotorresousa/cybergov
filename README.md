# CyberGov — Security Operations

Plataforma de monitoramento e segurança de ativos. A interface própria reúne disponibilidade HTTP/TCP, telemetria de servidores, inventário, eventos e vulnerabilidades, sempre identificando a fonte e o estado da coleta.

> Projeto acadêmico em desenvolvimento. O painel possui contas administrativas individuais e sessões protegidas, mas ainda requer HTTPS, RBAC por função, gestão externa dos segredos técnicos e revisão de retenção antes de uso em produção.

Servidores Linux podem usar o instalador unificado CyberGov: uma única matrícula instala a telemetria de infraestrutura e o agente oficial Wazuh, vinculando automaticamente métricas, inventário, eventos e vulnerabilidades ao mesmo ativo. A engine central Wazuh é uma implantação separada; consulte `docs/integracao-wazuh.md` antes de habilitar essa função.

Firewalls pfSense são integrados sem agente por Syslog remoto restrito ao IP do equipamento. O painel categoriza autenticações, bloqueios e demais eventos recebidos pelo Wazuh. A coleta SNMP complementar alimenta gráficos nativos de disponibilidade, uptime, interfaces, tráfego e erros. Consulte `docs/integracao-pfsense.md` e `docs/integracao-snmp.md`.

O playbook **Conter origem maliciosa** adiciona ou remove IPs de um alias dedicado no pfSense após aprovação manual. A API Key é cadastrada pela interface, permanece cifrada e nunca é gravada no `.env`. Antes de habilitar ações reais, prepare a regra, o alias, a conta de menor privilégio, as redes protegidas e a CA conforme `docs/automacao-firewall.md`.

O playbook de identidade integra Active Directory ou Samba AD por LDAPS, oferece suspensão/reativação manual auditada e um worker de detecção Wazuh que inicia em simulação. Antes de configurar credenciais ou ações reais, consulte `docs/automacao-identidade.md`; HTTPS, conta técnica de menor privilégio e CA validada são requisitos de segurança.

## Pré-requisitos

- Docker Engine 24 ou superior
- Docker Compose v2
- Portas 8080 e 8081 livres
- Para proteção de servidores: Wazuh 4.14.7 central operacional, recursos adicionais e configuração segura descrita na documentação

## Preparar o ambiente

Crie sua configuração local a partir do modelo; o arquivo `.env` nunca deve ser enviado ao Git:

```bash
cp .env.example .env
```

Substitua todos os valores de exemplo por credenciais exclusivas do seu ambiente. Certificados, tokens de matrícula, dados de agentes e alvos cadastrados também são locais e não devem ser versionados.

Credenciais humanas não são definidas no `.env`. O instalador emite um código de ativação temporário e de uso único; usuário e senha são definidos na tela de primeiro acesso. Somente o hash `scrypt` da senha é salvo no PostgreSQL. Consulte `docs/autenticacao.md` para ativação, troca de senha, sessões e HTTPS.

## Iniciar

1. Copie `.env.example` para `.env`. O arquivo contém somente configurações não secretas.
2. Prepare ou migre os segredos técnicos para o diretório protegido do host:

   ```bash
   sudo python3 security/migrate_secrets.py
   ```

   Em uma instalação existente, o comando preserva os valores atuais, grava-os fora da pasta compartilhada e remove as linhas sensíveis do `.env` sem exibi-las.
3. Execute:

   ```bash
   docker compose up -d --build
   ```

4. No primeiro uso, copie o código de ativação exibido pelo instalador e abra o CyberGov. A própria tela solicitará o usuário e a senha administrativa; o código expira em 30 minutos e funciona uma vez.

5. Acesse:

   - CyberGov: http://localhost:8080
   - Portal educacional monitorado: http://localhost:8081
   - Saúde da API: http://localhost:8080/api/health
Os gráficos operacionais são exibidos no próprio CyberGov. Prometheus e exporters permanecem internos, e o Grafana não é necessário.

## Validar a coleta

```bash
docker compose ps
docker compose logs --tail=50 prometheus
docker compose exec prometheus wget -qO- http://localhost:9090/api/v1/targets
```

## Testar o alerta de indisponibilidade

```bash
docker compose stop api
```

Após cerca de dois minutos, o painel deve indicar indisponibilidade. Para recuperar:

```bash
docker compose start api
```

## Encerrar

```bash
docker compose down
```

Use `docker compose down -v` somente se quiser apagar também todos os dados persistidos da plataforma.

## Colaborar

Consulte [CONTRIBUTING.md](CONTRIBUTING.md) antes de enviar alterações. As mudanças devem preservar a separação entre disponibilidade externa, telemetria do agente e dados de segurança do Wazuh.

## Portas publicadas

São publicados somente o CyberGov (`8080`) e o portal educacional (`8081`). Banco, Prometheus e exporters permanecem nas redes internas do Docker. O Grafana não integra a implantação.

## Equipe do projeto

- [Paulo Torres](https://github.com/paulotorresousa)
- [Victor Djalma](https://github.com/Victor-Djalma)
- [Vinicius Marson](https://github.com/ViniMarson)
