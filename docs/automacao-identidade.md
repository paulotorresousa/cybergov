# Automação de identidade — Active Directory e Samba AD

## O que foi implementado

O playbook **Suspender identidade comprometida** possui quatro áreas na aplicação:

1. fonte de identidade editável;
2. pesquisa, suspensão e reativação manual de contas;
3. política de detecção automática baseada em eventos do Wazuh;
4. trilha de auditoria das ações, recusas e simulações.

O primeiro driver atende Microsoft Active Directory e Samba AD. A fonte é armazenada como um conector substituível; adicionar Entra ID ou outro provedor exige um driver próprio, sem alterar o fluxo da interface.

## Garantias de segurança

- somente LDAPS, sem fallback para LDAP simples;
- validação obrigatória da CA e do nome do certificado;
- destino limitado por `IDENTITY_ALLOWED_NETWORKS`;
- senha cifrada no banco com uma chave que fica fora do banco;
- a senha nunca é devolvida pela API, colocada no `localStorage` ou gravada no vault;
- o painel usa uma sessão revogável associada ao administrador cadastrado no PostgreSQL;
- filtros LDAP escapados e atributos definidos no backend;
- a referência do usuário é cifrada, vinculada ao conector e expira;
- a ação preserva todos os demais flags de `userAccountControl` e altera somente `ACCOUNTDISABLE` (`0x0002`);
- a própria conta técnica, contas protegidas e membros de grupos administrativos não podem ser suspensos;
- reativação manual somente para uma conta que o CyberGov suspendeu com sucesso anteriormente;
- alteração de host, domínio, fornecedor, base DN, conta técnica ou CA remove a credencial anterior, invalida o teste e desliga a automação;
- toda intenção é persistida antes da alteração e recebe resultado, correlação e código de erro limitado.

## Preparação do ambiente

Execute `sudo python3 security/migrate_secrets.py`. O preparador gera a chave Fernet quando necessário e a mantém como segredo montado em `/run/secrets/connector_key`; o valor não entra no `.env`, no Compose resolvido nem nos metadados de ambiente do contêiner. `IDENTITY_ALLOWED_NETWORKS` e `IDENTITY_AUTOMATION_POLL_SECONDS` continuam no `.env` porque não são credenciais.

Copie somente o certificado público da CA que emitiu o certificado LDAPS do controlador para:

```text
security/certs/ad-ca.pem
```

Nunca copie a chave privada do controlador de domínio. O certificado do LDAPS deve conter no SAN o valor informado em **Nome presente no certificado**. Para `192.0.2.76`, prefira o hostname do controlador, como `dc01.example.test`, a menos que o certificado contenha explicitamente o IP.

Recrie os componentes:

```bash
sudo docker compose -p cybergov up -d --build --force-recreate api identity-worker dashboard
```

O preparador `security/deploy-lab.py` também executa essa migração de forma idempotente e inicia o worker.

## Credencial inicial e HTTPS

O CyberGov não aceita a senha do AD pelo navegador quando o painel está em HTTP. Há duas opções:

1. publicar o painel por HTTPS e cadastrar a senha normalmente na interface;
2. no laboratório isolado, usar a exceção HTTP explícita e cadastrar a senha pela interface, aceitando o risco temporário de transporte; nunca colocar a senha no `.env`.

Uma credencial de bootstrap legada encontrada durante a migração é movida para um arquivo de segredo, mas esse mecanismo deve permanecer vazio depois que a fonte for cadastrada.

Bloqueio e reativação pela interface também exigem HTTPS. Existe a chave de compatibilidade `CYBERGOV_ALLOW_INSECURE_IDENTITY_OPERATIONS=true`, mas ela só deve ser usada em uma rede de laboratório isolada: nesse modo, a sessão e dados de identidade podem ser interceptados.

## Conta técnica no AD

Crie uma conta exclusiva, por exemplo `svc-cybergov@example.test`. Não use Domain Admin. Delegue somente:

- leitura dos usuários da OU gerenciada;
- leitura de `memberOf` e `userAccountControl`;
- gravação de `userAccountControl` nos usuários da OU gerenciada.
- leitura de `lockoutTime` e `msDS-User-Account-Control-Computed`;
- gravação de `lockoutTime` nos usuários da OU gerenciada para desbloqueio manual.

Não delegue criação/exclusão de usuários, reset de senha, edição de grupos, GPO ou administração do domínio.

## Configuração na aplicação

Na aba **Automação**, abra **Suspender identidade comprometida** e informe:

- servidor: `192.0.2.76`;
- porta: `636`;
- domínio: `example.test`;
- base de pesquisa: `DC=example,DC=test` ou uma OU mais restrita;
- conta técnica;
- arquivo da CA: `ad-ca.pem`;
- nome existente no SAN do certificado.

Salve e clique em **Testar LDAPS**. Somente uma fonte com estado **LDAPS validado** permite pesquisar contas ou ativar automação.

## Ação manual

Pesquise pelo nome, `sAMAccountName` ou UPN. O resultado separa o estado habilitado/suspenso do bloqueio por tentativas. Ações disponíveis:

- **Suspender conta** altera somente `ACCOUNTDISABLE`;
- **Reativar conta** só desfaz uma suspensão concluída anteriormente pelo CyberGov;
- **Desbloquear login** grava `lockoutTime=0`, sem trocar a senha e sem reativar uma conta suspensa.

Para executar uma ação é obrigatório:

- justificar a ação;
- digitar exatamente o login exibido;
- confirmar a operação;
- opcionalmente relacionar um incidente.

A auditoria identifica o executor pelo usuário autenticado. RBAC continua necessário para separar permissões entre operadores, analistas e administradores.

## Automação e Wazuh

O `identity-worker` consulta o Wazuh a cada 60 segundos. Uma conta só é elegível quando:

- os eventos possuem usuário decodificado e ID persistente;
- vêm de um agente Wazuh cujo nome está na lista de fontes confiáveis;
- estão dentro da janela configurada;
- atendem ao nível e ao total mínimo de falhas;
- quando exigido, há login aceito depois das falhas e correlacionado à origem;
- a amostra não está truncada;
- o usuário resolve para exatamente uma conta no diretório;
- a conta não é protegida;
- cooldown e limite por hora permitem a ação;
- o conector foi testado com sucesso nas últimas 24 horas.

O modo inicial é **Somente ações manuais** e **Modo de simulação**. Para validar a detecção, selecione **Automática** mantendo a simulação. O modo real exige HTTPS e a frase explícita `ATIVAR BLOQUEIO AUTOMATICO`. O worker nunca reativa contas automaticamente.

Instale e conecte o agente Wazuh no controlador de domínio e confirme que eventos de falha/sucesso de logon do Windows chegam com `targetUserName`. Informe na política o nome exato desse agente, por exemplo `dc01`.

## Verificação

```bash
sudo docker compose -p cybergov ps api identity-worker dashboard
sudo docker compose -p cybergov logs identity-worker --tail=100
```

Na interface:

1. teste o conector;
2. pesquise uma conta de teste não privilegiada;
3. suspenda e reative a conta;
4. provoque um lockout autorizado na conta de teste e valide **Desbloquear login**;
5. confira a auditoria;
6. ative a automação apenas em simulação;
7. gere eventos de autenticação autorizados e confirme uma entrada `dry_run` antes de considerar o modo real.

Referências de implementação: [Microsoft — flags de userAccountControl](https://learn.microsoft.com/en-US/troubleshoot/windows-server/identity/useraccountcontrol-manipulate-account-properties) e [Microsoft — certificados para LDAPS](https://learn.microsoft.com/windows-server/identity/ad-ds/configure-ldap-signing-certificates).
