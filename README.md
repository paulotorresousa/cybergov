# CyberGov — Security Operations

Plataforma de monitoramento e segurança de ativos. A interface própria reúne disponibilidade HTTP/TCP, telemetria de servidores, inventário, eventos e vulnerabilidades, sempre identificando a fonte e o estado da coleta.

> Projeto acadêmico em desenvolvimento. Não utilize esta versão como serviço de segurança de produção sem revisar autenticação, TLS, isolamento de rede, gestão de segredos e retenção de dados.

Servidores Linux podem usar o instalador unificado CyberGov: uma única matrícula instala a telemetria de infraestrutura e o agente oficial Wazuh, vinculando automaticamente métricas, inventário, eventos e vulnerabilidades ao mesmo ativo. A engine central Wazuh é uma implantação separada; consulte `docs/integracao-wazuh.md` antes de habilitar essa função.

## Pré-requisitos

- Docker Engine 24 ou superior
- Docker Compose v2
- Portas 8080, 8081 e 3001 livres
- Para proteção de servidores: Wazuh 4.14.7 central operacional, recursos adicionais e configuração segura descrita na documentação

## Preparar o ambiente

Crie sua configuração local a partir do modelo; o arquivo `.env` nunca deve ser enviado ao Git:

```bash
cp .env.example .env
```

Substitua todos os valores de exemplo por credenciais exclusivas do seu ambiente. Certificados, tokens de matrícula, dados de agentes e alvos cadastrados também são locais e não devem ser versionados.

## Iniciar

1. Copie `.env.example` para `.env` e troque as senhas.
2. Execute:

   ```bash
   docker compose up -d --build
   ```

3. Acesse:

   - CyberGov: http://localhost:8080
   - Portal educacional monitorado: http://localhost:8081
   - Saúde da API: http://localhost:8080/api/health
   - Grafana: http://localhost:3001

O dashboard **CyberGov — Operação** é provisionado automaticamente.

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

São publicados o CyberGov (`8080`), o portal educacional (`8081`) e o Grafana técnico (`3001`). Banco, Prometheus e exporters permanecem nas redes internas do Docker.
