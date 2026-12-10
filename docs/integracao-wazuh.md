# Integração Wazuh — CyberGov

## Estado real (2026-09-18)

Conector implementado, não implantado no Kali pelo desenvolvimento. Requer Wazuh Manager + Indexer operacionais e agente oficial no host monitorado. O agente Python CyberGov continua destinado a CPU/RAM/disco; não fornece inventário Wazuh ou detecção de CVEs.

O conector lê `wazuh-states-vulnerabilities*` e `wazuh-alerts*` por `agent.id`. Cada vínculo UUID CyberGov → ID Wazuh é salvo no PostgreSQL, exclusivo por ativo. Identidade deve ser conferida pelo administrador; não inferir por IP DHCP. Credenciais ficam apenas no backend. Leituras exigem uma sessão administrativa autenticada; RBAC ainda não está implementado.

## 1. Pré-verificação na VM

```bash
free -h
df -h /
nproc
```

A pilha oficial single-node exige pelo menos 4 cores, 8 GB de RAM no host Docker e 50 GB de armazenamento. O CyberGov também consome recursos: confirmar capacidade antes de implantar junto. Usar disco local e preferencialmente VM dedicada ao Wazuh; não instalar em HGFS. Não apagar volumes CyberGov ou recriar o `.env`.

## 2. Implantação oficial, após confirmar capacidade

Versão consultada na documentação oficial: v4.14.7. Não executar este bloco até revisar as credenciais, exposição de portas e certificados da pilha.

```bash
cd /opt
sudo git clone --branch v4.14.7 --depth 1 https://github.com/wazuh/wazuh-docker.git cybergov-wazuh
cd /opt/cybergov-wazuh/single-node
sudo docker compose -f generate-indexer-certs.yml run --rm generator
```

Antes do `up`: seguir o procedimento oficial de troca de senhas; não usar as senhas padrão. Revisar `docker-compose.yml`, certificados e SAN do Indexer, conector Indexer no Manager e Vulnerability Detection habilitado. O host pode precisar de `vm.max_map_count=262144`, conforme a documentação. Tornar essa configuração persistente em arquivo específico de `/etc/sysctl.d` se necessária.

Restringir 9200 (Indexer), 55000 (API Manager) e dashboard técnico a administração e rede interna. Agentes precisam alcançar o Manager nas portas configuradas (normalmente 1514/TCP e enrollment 1515/TCP). Isso é configuração da implantação, não portas exigidas no cadastro do ativo. Não expor a pilha à internet e não desabilitar TLS. O nome usado em WAZUH_INDEXER_URL precisa existir no SAN do certificado. Usar rede Docker compartilhada ou endereço LAN com certificado correspondente; `localhost` dentro da API CyberGov aponta para a própria API, não para a VM.

Após revisão:

```bash
sudo docker compose -p cybergov-wazuh up -d
sudo docker compose -p cybergov-wazuh ps
```

Fontes: https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html
https://documentation.wazuh.com/current/deployment-options/docker/changing-default-password.html

## 3. Agente de segurança no servidor real

Instalar o pacote oficial na distribuição monitorada, não um agente em contêiner para fingir cobertura do host. Registrar no Manager, habilitar `wazuh-agent` no systemd e confirmar estado ativo. Confirmar Syscollector e inventário de pacotes, SCA e logs desejados. Verificar suporte do sistema e dos pacotes à detecção de vulnerabilidades; Kali rolling não deve ser presumido coberto apenas por ser Linux. Para o primeiro teste de CVEs, usar distribuição suportada em VM de laboratório autorizada. Não instalar pacotes vulneráveis deliberadamente no servidor principal.

Fonte: https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-linux.html
https://documentation.wazuh.com/current/user-manual/capabilities/vulnerability-detection/how-it-works.html

## 4. Conectar o backend CyberGov

### Preparação automatizada do laboratório

Com o repositório oficial já preparado em `/opt/cybergov-wazuh/single-node`, execute a partir do projeto CyberGov:

```bash
cd /mnt/hgfs/cyber
sudo python3 security/deploy-lab.py
```

O preparador usa por padrão o perfil leve do laboratório: inicia apenas Wazuh
Manager e Indexer, reduz a retenção do Prometheus para 3 dias/2 GB e deixa
Grafana, Loki, Alloy, cAdvisor e Wazuh Dashboard desligados. Esses componentes
são auxiliares; o painel CyberGov, o portal, as métricas obrigatórias, alertas e
a detecção de vulnerabilidades continuam disponíveis. O mínimo operacional do
perfil leve é 4 CPUs, 10 GiB de RAM e 30 GiB livres na primeira instalação.
Depois que as imagens e volumes já existem, reexecuções exigem 20 GiB livres.
50 GiB continuam sendo a recomendação para uso prolongado.

As credenciais técnicas não precisam ser digitadas. O preparador, executado como
root, lê `INDEXER_USERNAME`, `INDEXER_PASSWORD`, `API_USERNAME` e `API_PASSWORD`
da configuração interna do contêiner Wazuh Manager, sem imprimi-las. Usuários e
endereços não secretos permanecem no `.env`; as senhas são gravadas fora do
projeto em `/var/lib/cybergov/secrets` e montadas somente nos serviços autorizados.

Se uma senha tiver sido removida do Compose depois da troca das credenciais
padrão, ela não pode ser recuperada do hash do Indexer. Nesse caso, o preparador
solicita de forma oculta somente a senha ausente e mantém as demais obtidas
automaticamente.

O preparador verifica CPU/RAM/disco, solicita as credenciais sem exibi-las, inicia a pilha oficial, gera um certificado dedicado da API com SAN `wazuh.manager`, copia apenas certificados públicos, atualiza as variáveis Wazuh preservando o `.env`, conecta a API à rede privada da engine, recria API/dashboard e consulta `/api/security/readiness`. Ele não imprime senhas. Para o primeiro teste acadêmico, as contas existentes podem ser usadas; antes de produção, substituí-las por contas técnicas com os privilégios mínimos descritos abaixo.

Criar conta técnica com acesso somente leitura aos dois padrões de índices (permissões de pesquisa/leitura, sem exclusão ou administração). Não usar a conta admin permanente. Copiar somente a CA pública para `security/certs/root-ca.pem`; não copiar chaves privadas. Essa pasta é montada somente leitura no container API. Não versionar certificados privados nem credenciais.

Manter no `.env` somente os campos não secretos:

```text
WAZUH_INDEXER_URL=https://NOME_PRESENTE_NO_CERTIFICADO:9200
WAZUH_INDEXER_USER=CONTA_DE_LEITURA
WAZUH_CA_FILE=/app/security-certs/root-ca.pem
WAZUH_API_URL=https://wazuh.manager:55000
WAZUH_API_USER=CONTA_TECNICA_DE_MATRICULA
WAZUH_API_CA_FILE=/app/security-certs/wazuh-api-ca.pem
WAZUH_MANAGER_ADDRESS=IP_OU_DNS_ACESSIVEL_PELOS_SERVIDORES
```

`security/deploy-lab.py` sincroniza as duas senhas com os arquivos protegidos. Não copie os valores manualmente para o `.env`.

`WAZUH_API_USER` precisa somente das permissões necessárias para criar agentes e recuperar a chave de um agente já vinculado. Não reutilizar usuário humano ou senha padrão. `WAZUH_MANAGER_ADDRESS` é o endereço alcançável pelos endpoints na porta de comunicação do agente; não pode ser `wazuh.manager` quando os servidores estão fora da rede Docker. Copiar para `wazuh-api-ca.pem` apenas a CA/certificado público que valida a API do Manager; nunca copiar a chave privada. O certificado deve corresponder ao hostname de `WAZUH_API_URL`.

Recriar API e dashboard:

```bash
cd /mnt/hgfs/cyber
sudo docker compose -p cybergov up -d --build --force-recreate api dashboard
```

No painel: entrar com uma conta administrativa; cadastrar um servidor com modo de coleta por agente; selecionar **Instalar proteção**; executar o instalador único e colar o código temporário quando solicitado. O backend cria/recupera o agente pela API do Manager, associa o ID automaticamente e emite a credencial de telemetria. Depois, Infraestrutura e Segurança usam o mesmo ativo. Remover o ativo CyberGov ainda não desinstala serviços nem remove a identidade Wazuh do Manager.

Se a pilha oficial estiver no mesmo Docker, existe um override opcional para unir a API à rede privada da engine. Confirmar o nome real da rede (default do projeto cybergov-wazuh) e o SAN do certificado. Se o certificado incluir `wazuh.indexer`, usar `WAZUH_INDEXER_URL=https://wazuh.indexer:9200` e:

```bash
sudo docker network inspect cybergov-wazuh_default
sudo docker compose -f docker-compose.yml -f security/docker-compose.wazuh-link.yml -p cybergov up -d --build --force-recreate api dashboard
```

Se o nome da rede for diferente, adicionar `WAZUH_DOCKER_NETWORK=NOME_REAL` ao `.env`. Manter o override em comandos futuros de atualização da API para não perder a rede de acesso ao Indexer. A rede compartilhada não restringe automaticamente as portas publicadas da pilha oficial: revisar essas portas separadamente.

## Cobertura e limitações do conector v0.1

- Consulta explícita, somente leitura, por ativo; sem varredura remota ou correção automática.
- Até 100 achados por consulta, total informado e aviso de truncamento; até 20 eventos nas últimas 24h.
- Exibe CVE, gravidade, pacote/versão, estado e data quando fornecidos, responsável e recomendação genérica de consultar fabricante. Não inventa versão corrigida.
- Ausência de achados não comprova primeiro scan concluído ou cobertura completa. A consulta selecionada verifica separadamente no Manager o estado e o último contato do agente oficial; nenhum ativo é contado como avaliado só por estar vinculado.
- Índice ausente, credencial inválida, TLS inválido, timeout ou resultado parcial geram indisponibilidade, nunca zero riscos.
- Enrollment automático implementado para Linux Debian/Ubuntu e derivados; sem sincronização agendada dos achados, histórico local, lifecycle de correções ou SCA/FIM normalizados nesta etapa.
- TLS validado, sem redirects com credenciais; não há opção de ignorar certificado.
- Engine identifica riscos; melhorar segurança requer revisar e aplicar correções. Active Response não foi habilitado automaticamente.

## Aceite pendente no laboratório

1. Manager/Indexer e agente oficial ativos após reboot.
2. Certificado confiável e credencial de leitura aceitos; credencial inválida e CA errada rejeitadas.
3. ID vinculado retorna somente os achados do servidor correto; IDs duplicados rejeitados.
4. Comparar CVE/pacote com consulta oficial no Indexer, sem usar resultados fictícios como evidência.
5. Após atualizar pacote, confirmar reavaliação na engine e nova consulta refletindo o estado.
6. Índice ausente ou engine parada aparece como indisponível no CyberGov; desvínculo limpa a associação.
7. Revisar visual da tela e vazamento de informações; não compartilhar prints com tokens.

API de referência: https://documentation.wazuh.com/current/user-manual/indexer-api/use-case.html
