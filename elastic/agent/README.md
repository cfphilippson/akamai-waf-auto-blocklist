# Agente de blocklist (Kibana Agent Builder)

Permite que o analista bloqueie ou desbloqueie IPs conversando com um agente no Kibana,
sem editar JSON. O agente conduz o pedido passo a passo: ação → IPs → justificativa →
chamado → resumo → confirmação.

## Componentes

| Tipo | ID | Função |
|---|---|---|
| Ferramenta (workflow) | `soc.bloquear_ips_waf` | Chama o workflow de bloqueio manual (confirmação obrigatória) |
| Ferramenta (workflow) | `soc.desbloquear_ips_waf` | Chama o workflow de desbloqueio manual (confirmação obrigatória) |
| Ferramenta (ES\|QL) | `soc.status_bloqueios_waf` | Lista os 30 pedidos mais recentes da fila |
| Agente | `soc-bloqueio-waf` | Conversa guiada e acompanhamento de status |

Crie as ferramentas com `confirmation.askUser: always`: o Kibana pede **Allow** antes de executar.
Restrinja o acesso do agente aos grupos que podem alterar o WAF.

## Desbloqueio

O workflow grava `acao: desbloquear`. O orquestrador remove o IP da client list
(`delete` na API Client Lists), ativa a lista, marca o pedido como `desbloqueado` e os
bloqueios anteriores do IP como `removido`. IP que não está na lista é `recusado`.
Um novo alerta de alta confiança volta a bloquear o IP.

> Implante o orquestrador com suporte a `acao` **antes** de habilitar o workflow de
> desbloqueio: versões antigas tratariam o pedido como bloqueio.

## Instalação (Kibana Dev Tools)

O console do Dev Tools chama a API do Kibana com o prefixo `kbn:`. Crie primeiro os
workflows (`../workflow_manual_bloqueio.yaml` e `../workflow_manual_desbloqueio.yaml`),
depois cada ferramenta de [`tools.json`](tools.json) e por fim o agente de
[`agent.json`](agent.json):

```
POST kbn:/api/agent_builder/tools
{ ...um item de tools.json... }

POST kbn:/api/agent_builder/agents
{ ...conteúdo de agent.json... }
```

`confirmation.askUser: always` faz o Kibana pedir **Allow** antes de cada bloqueio ou desbloqueio.
O login de quem executa fica gravado no campo `solicitante` do pedido (`execution.executedBy`).

> Modelo: o agente usa o conector de IA padrão do space. Modelos muito leves podem
> "narrar" em vez de agir; as instruções foram escritas para evitar isso, mas um
> modelo de porte médio deixa o fluxo mais estável.
