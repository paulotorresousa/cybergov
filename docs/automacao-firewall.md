# Automação de firewall — contenção controlada no pfSense

O playbook **Conter origem maliciosa** usa um alias dedicado no pfSense. O CyberGov
não cria regras, não altera NAT e não executa comandos arbitrários: ele adiciona ou
remove um IP individual do alias configurado e confirma o estado pela API.

## Modelo de segurança

- ação real somente por administrador autenticado e com CSRF válido;
- aprovação manual, justificativa e confirmação digitando o IP;
- API Key cifrada com a chave externa do conector e nunca devolvida ao navegador;
- HTTPS validado entre CyberGov e pfSense, usando uma CA pública montada em
  `security/certs`;
- allowlist de redes em que a API pode alcançar firewalls;
- lista editável de redes que nunca podem ser bloqueadas;
- limite máximo de membros no alias;
- releitura do alias depois da alteração;
- auditoria com executor, motivo, incidente e identificador de correlação.

## 1. Preparar o pfSense

O pfSense precisa oferecer a REST API v2 compatível com o conector. O pacote
comunitário `pfSense-pkg-RESTAPI` não é mantido pela Netgate; confirme a versão
compatível com seu pfSense e avalie a futura API oficial antes de usar fora do MVP.

Na interface do pfSense:

1. Ative autenticação por API Key na REST API.
2. Crie um usuário técnico exclusivo para o CyberGov.
3. Conceda somente leitura de aliases, atualização de um alias e aplicação das
   mudanças do firewall. Não conceda `WebCfg - All pages`.
4. Gere uma API Key para esse usuário.
5. Crie um alias do tipo **Host** chamado `CyberGov_Blocked`.
6. Crie uma regra de bloqueio, antes das regras permissivas, usando
   `CyberGov_Blocked` como origem. Habilite log nessa regra.
7. Exporte a CA pública que assina o certificado HTTPS do pfSense e salve como
   `security/certs/pfsense-ca.pem` no host do CyberGov.

O teste do CyberGov confirma API, credencial, certificado e existência do alias.
Ele não afirma que a regra está na ordem correta; isso deve ser revisado no pfSense.

## 2. Limitar o destino do conector

No `.env`, informe somente configuração não secreta:

```dotenv
FIREWALL_ALLOWED_NETWORKS=192.0.2.30/32
CYBERGOV_ALLOW_INSECURE_FIREWALL_OPERATIONS=false
```

Troque o endereço de exemplo pelo IP ou pela rede de gerenciamento autorizada.
Não grave a API Key no `.env`. Ela é cadastrada pela interface. O modo inseguro
existe apenas para uma rede de testes isolada e deve permanecer `false` por padrão.

## 3. Configurar no CyberGov

Abra **Automação → Conter origem maliciosa → Configurar e operar**:

1. Informe hostname do pfSense que corresponda ao certificado, porta e CA.
2. Informe `CyberGov_Blocked` como alias.
3. Cadastre a API Key.
4. Proteja todas as redes administrativas, incluindo pfSense e CyberGov.
5. Salve e selecione **Testar API e alias**.

Somente depois do estado **Pronto para ação** é possível executar a contenção.

## 4. Bloquear e liberar

Informe o IP, justificativa e, quando existir, o UUID do incidente. Digite novamente
o IP para confirmar. A liberação remove somente a ocorrência exata do endereço no
alias; as demais entradas são preservadas.

Uma alteração no alias pode interromper tráfego legítimo e pode não derrubar todos
os estados já estabelecidos imediatamente. Valide o log e os estados do pfSense após
a resposta. Automação sem aprovação humana permanece fora deste incremento.
