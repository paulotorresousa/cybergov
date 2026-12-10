# Segredos técnicos do CyberGov

O `.env` contém somente endereços, usuários técnicos, limites e opções não secretas. Senhas e chaves são entregues aos contêineres como arquivos de segredo, com acesso concedido individualmente a cada serviço.

## Migração segura

Na raiz do projeto:

```bash
sudo python3 security/migrate_secrets.py
```

O comando:

- lê valores legados sem mostrá-los;
- grava os arquivos em `/var/lib/cybergov/secrets`, fora do HGFS e do repositório;
- preserva exatamente a senha atual do PostgreSQL e a chave que cifra o conector de identidade;
- interrompe a migração se encontrar um valor divergente, evitando rotação silenciosa;
- remove do `.env` as senhas do PostgreSQL e Wazuh, a chave do conector, o bootstrap do AD e credenciais antigas sem uso;
- mantém o `.env` com permissão restrita mesmo depois de sanitizado.

Depois, recrie os serviços:

```bash
sudo docker compose -p cybergov up -d --build --force-recreate postgres api identity-worker postgres-exporter
```

Não use `docker compose down -v`: os ativos, usuários e configurações persistem no volume PostgreSQL existente.

## Limite do Docker Compose

Segredos por arquivo deixam de aparecer no ambiente do processo, em `docker inspect` e no `.env`. No Compose clássico, a origem continua sendo um arquivo em texto claro protegido pelo diretório `root` do host. Criptografia de segredos em repouso e distribuição centralizada exigem uma etapa posterior com Docker Swarm Secrets, HashiCorp Vault ou serviço equivalente. Usuários com acesso ao daemon Docker já possuem poder equivalente a `root` e permanecem dentro da fronteira administrativa confiável.
