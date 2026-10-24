# Integração SNMP

O SNMP complementa o Syslog. Syslog fornece eventos de segurança; SNMP fornece estado e desempenho do equipamento. Ambos podem pertencer ao mesmo ativo no CyberGov.

## Fluxo

Equipamento → UDP 161 → SNMP Exporter → Prometheus → API CyberGov → gráficos nativos.

O navegador não acessa o Prometheus nem o exporter diretamente.

## Preparação do equipamento

1. Habilite SNMP somente na interface de administração.
2. Autorize exclusivamente o endereço do servidor CyberGov.
3. Prefira SNMPv3 quando o equipamento oferecer suporte.
4. Para equipamentos limitados a SNMPv2c, use uma comunidade exclusiva, longa, somente leitura e restrinja UDP 161 por firewall.
5. Nunca publique UDP 161 na Internet.

O perfil inicial do coletor usa o módulo `if_mib`, disponível na configuração padrão do SNMP Exporter. Antes de uso fora de uma rede isolada, substitua o perfil padrão `public_v2` por um perfil protegido mantido somente no servidor. Credenciais SNMP não devem ser cadastradas no navegador, enviadas ao Git ou registradas no vault.

## Cadastro

No ativo de rede, mantenha **pfSense / firewall via Syslog** como modo de coleta e marque **Coletar métricas via SNMP**. Para um ativo já cadastrado, informe o token administrativo na aba Ativos e selecione **Ativar SNMP**.

O CyberGov gera a descoberta dinâmica `snmp.json`. Em até alguns ciclos de coleta, a aba Infraestrutura passa a apresentar disponibilidade, uptime, interfaces, tráfego e erros. Métricas não expostas pelo MIB do equipamento aparecem como sem dados, nunca como zero.

## Verificação técnica

No servidor CyberGov, confirme que `snmp-exporter` e `prometheus` estão ativos. Em seguida, consulte os alvos do Prometheus e procure o job `snmp`. Um alvo indisponível normalmente indica ACL, comunidade/perfil, UDP 161 bloqueada ou SNMP desabilitado no equipamento.
