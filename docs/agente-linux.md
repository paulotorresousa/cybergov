# Instalador unificado CyberGov para Linux v0.2

## Experiência do usuário

O usuário cadastra um servidor com modo **Servidor com agente**, seleciona **Instalar proteção** e executa os dois comandos exibidos. O segundo comando solicita um código temporário sem mostrá-lo. Não há ID Wazuh para informar nem dois agentes para instalar manualmente.

```bash
curl -fS 'https://CYBERGOV/agent/cybergov_agent.py' -o cybergov_agent.py
sudo python3 cybergov_agent.py enroll --server 'https://CYBERGOV' --asset-id 'UUID'
```

Quando o painel ainda estiver publicado por HTTP, o comando inclui `--allow-insecure-http`. Essa exceção não deve ser usada em produção; ambientes operacionais exigem HTTPS válido.

## O que o instalador faz

1. Confirma Linux com systemd, privilégios administrativos e `apt`.
2. Instala o pacote oficial `wazuh-agent` 4.14.7, compatível com a engine central configurada, e bloqueia atualização automática incompatível.
3. Envia ao CyberGov o código de matrícula de uso único, UUID e hostname.
4. O backend cria ou recupera exclusivamente a identidade Wazuh daquele ativo pela API do Manager.
5. O instalador valida se ID, nome e chave retornados correspondem entre si, configura o Manager e protege `client.keys`.
6. Instala o coletor de CPU, RAM e disco como usuário sem privilégios.
7. Habilita `wazuh-agent` e `cybergov-agent` no boot e confirma ambos ativos.

O código temporário expira em 15 minutos e é invalidado após uso. O backend armazena somente seu hash. A credencial permanente de telemetria e a chave específica Wazuh são devolvidas uma vez ao instalador e gravadas em arquivos restritos; credenciais administrativas da engine nunca são enviadas ao endpoint.

## Cobertura

- CyberGov: CPU, memória, disco raiz, sistema operacional, kernel, arquitetura e heartbeat.
- Wazuh: inventário, pacotes, eventos, detecção de vulnerabilidades e demais capacidades habilitadas centralmente.
- Integridade de arquivos: o instalador garante FIM em tempo real para `/etc`, `/usr/local/bin` e `/usr/local/sbin`, registrando caminho, tipo da alteração, metadados e hashes. O conteúdo alterado não é copiado pelo CyberGov.
- Eventos do sistema: o instalador preserva a coleta Journald existente e a habilita quando ausente, permitindo que regras Wazuh identifiquem logins, sudo, serviços e outras ocorrências futuras.
- Interface CyberGov: infraestrutura e consulta de CVEs/eventos associadas automaticamente ao mesmo ativo.

Ausência de achados não significa ausência de vulnerabilidades. É necessário aguardar o primeiro inventário e confirmar suporte da distribuição. Kali rolling não deve ser usado como prova definitiva de cobertura de vulnerabilidades; para evidência acadêmica, usar também uma distribuição suportada.

## Requisitos e limites atuais

- Instalador v0.2: Debian, Ubuntu e derivados com `apt`, Python 3, systemd e acesso ao repositório oficial Wazuh.
- Pilha Wazuh Manager/Indexer operacional e acessível pelo servidor monitorado.
- API CyberGov configurada com API do Manager, Indexer, CAs e contas técnicas.
- Uma autorização `sudo` é necessária para instalar pacotes e serviços; a telemetria CyberGov roda sem root. O agente oficial Wazuh segue o modelo de serviço do próprio pacote.
- Reinstalação é repetível: para ativo já vinculado, o backend recupera a mesma identidade e emite nova credencial de telemetria.
- Desinstalação e remoção automática da identidade Wazuh ainda não fazem parte deste instalador.

## Validação operacional

```bash
sudo systemctl is-active cybergov-agent wazuh-agent
sudo journalctl -u cybergov-agent -n 30 --no-pager
sudo journalctl -u wazuh-agent -n 30 --no-pager
```

Depois, confirmar no CyberGov: agente online, CPU/RAM/disco, segurança vinculada e consulta da engine. Fechar o terminal e reiniciar o servidor para comprovar persistência.

Na aba **Eventos**, selecione o ativo e valide separadamente: uma tentativa de login inválida controlada, a criação/alteração de um arquivo de teste dentro de `/etc` e o reinício de um serviço autorizado. Nunca altere um arquivo crítico apenas para gerar evidência; use um arquivo de laboratório como `/etc/cybergov-fim-test` e remova-o depois do teste.

Na aba Segurança, a consulta exibe separadamente o estado informado pelo Wazuh Manager (`conectado`, `desconectado`, `aguardando conexão` ou `nunca conectado`), o último contato do agente oficial e os achados obtidos do Indexer. Um vínculo salvo no banco não é apresentado como agente conectado.

Não registrar códigos, tokens, chaves ou conteúdo do `.env` em prints, Git ou vault.
