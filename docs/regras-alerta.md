# Regras personalizadas de alerta

As regras ficam na aba **Automação**, na área **Alertas por e-mail**. O fluxo destinado ao usuário é:

1. cadastrar o destinatário e o servidor SMTP;
2. enviar um e-mail de teste;
3. escolher o ativo e o evento;
4. informar limite, período e intervalo mínimo entre mensagens;
5. salvar e acompanhar os disparos no histórico.

Exemplo: quando o servidor registrar cinco falhas de login em dez minutos, enviar um e-mail para a equipe de segurança e aguardar uma hora antes de repetir a mensagem.

## Condições disponíveis

- falhas de login, consultadas no Wazuh;
- falhas de disponibilidade e latência, consultadas no Prometheus/Blackbox;
- CPU, memória e disco, recebidos do agente CyberGov;
- agente sem comunicação, calculado pelo último heartbeat.

O backend impede regras incompatíveis com o ativo. Uma regra de CPU exige servidor com agente; disponibilidade exige uma verificação de serviço; falhas de login exigem agente Wazuh ou coleta Syslog.

## Proteções

- SMTP aceita somente STARTTLS ou TLS direto; não há opção sem criptografia.
- A senha SMTP é cifrada com a chave externa do conector e nunca retorna pela API ou pela interface.
- Alterar servidor, porta, segurança ou usuário exige informar novamente a senha e refazer o teste.
- Somente canais ativos e testados podem ser associados a regras.
- O cooldown evita repetição contínua do mesmo alerta.
- Cada avaliação e tentativa de envio fica registrada no PostgreSQL, sem armazenar a senha.
- O `trigger-worker` não publica portas e executa separadamente da API.

Por padrão, o cadastro de senha exige HTTPS. A variável `CYBERGOV_ALLOW_INSECURE_NOTIFICATION_SETUP=true` existe apenas para uma rede temporária e isolada; ela não desabilita o TLS entre CyberGov e SMTP.

## Aplicação

```bash
cd /mnt/hgfs/cyber
sudo docker compose -p cybergov up -d --build --force-recreate api trigger-worker dashboard
```

Para acompanhar o avaliador:

```bash
sudo docker compose -p cybergov logs trigger-worker --tail=100
```
