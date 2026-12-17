# akamai-waf-auto-blocklist

SOAR leve para bloquear automaticamente, no WAF Akamai, IPs maliciosos detectados por regras do Elastic SIEM.
Um alerta de alta confiança vira um bloqueio em cerca de 1 minuto, válido em todas as políticas de segurança,
com expiração automática e trilha de auditoria completa.

## Demonstração

> Imagens e vídeos ilustrativos, com dados fictícios (IPs de documentação, RFC 5737).

![Fluxo do autoblock com personagens](docs/media/fluxo_personagens.gif)

![Bloqueio e desbloqueio: automático e manual](docs/media/fluxo_bloqueio_desbloqueio.png)

Vídeos (1080×1080):

- [Fluxo com personagens, narrado em PT-BR](docs/media/fluxo_personagens_narrado.mp4) (~65 s)
- [Fluxo com personagens, sem áudio](docs/media/fluxo_personagens.mp4) (~39 s)
- [Fluxo em diagrama](docs/media/fluxo_diagrama.mp4) (~30 s)

| | |
|---|---|
| ![Visão geral](docs/media/print_1.png) | ![1 · O SIEM detecta o IP malicioso](docs/media/print_2.png) |
| **Visão geral:** do alerta ao bloqueio em ~1 minuto | **1 · Detecção:** só regras de alta confiança disparam o Workflow |
| ![2 · O Workflow enfileira o pedido](docs/media/print_3.png) | ![3 · O orquestrador aplica o bloqueio](docs/media/print_4.png) |
| **2 · Workflow:** pedido gravado na fila, ID do documento = ID do alerta | **3 · Orquestrador:** valida, adiciona o IP à client list e ativa em Staging e Production |

## Arquitetura

```
 Regra de detecção (Elastic Security)
        │  alerta com source.ip
        ▼
 Workflow "Autoblock Akamai (fila)"  ── Kibana / Elastic Cloud
        │  grava pedido {ip, regra, alerta_id, status: pendente}
        ▼
 Índice soc-autoblock-queue          ── fila + auditoria
        ▲  lê pendentes / atualiza status (API key só neste índice)
        │
 Orquestrador autoblock.py           ── servidor interno (systemd timer, 1 min)
        │  EdgeGrid: append do IP (expiração) + ativação
        ▼
 Akamai Client List "AUTOBLOCK"      ── IP Controls › Blocked IP › Deny, em todas as políticas
```

**Modelo pull.** O Kibana no Elastic Cloud não alcança a rede interna, e a API do Akamai exige assinatura
EdgeGrid (HMAC), que o passo `http` dos Workflows não calcula. O Workflow só grava na fila; o orquestrador
interno consome a fila com conexões de saída. Não há porta de entrada aberta, e o segredo do Akamai nunca fica
no Kibana.

## Componentes

| Caminho | O que é |
| --- | --- |
| `elastic/workflow.yaml` | Workflow com trigger de alerta; grava um pedido por alerta (ID do doc = ID do alerta, `op_type: create`) |
| `elastic/queue_index.md` | Mapeamento da fila e API key de privilégio mínimo |
| `elastic/ingest/` | Pipeline e mapping que normalizam o User-Agent do Akamai em `user_agent.original` |
| `elastic/rules/` | Regras de exemplo (NDJSON para importar) que alimentam o autoblock |
| `orchestrator/autoblock.py` | Lê a fila, aplica allowlist, adiciona o IP com expiração, ativa a lista e atualiza o status |
| `systemd/` | Service e timer (execução a cada minuto) |
| `akamai/` | API client, criação da client list, vínculo nas políticas e scripts de teste |
| `docs/teste-e2e.md` | Teste ponta a ponta sem bloquear ninguém |

## Fluxo de um pedido

1. A regra gera alerta com `source.ip`; a ação **Run Workflow** grava o pedido com `status: pendente`.
2. O orquestrador lê até 50 pendentes por ciclo (lock de arquivo impede execuções sobrepostas).
3. IP inválido, não público (`ipaddress.is_global`) ou presente na allowlist vira `recusado`.
4. Os demais entram de uma vez na client list, com `expirationDate` = agora + `AUTOBLOCK_EXPIRA_DIAS`.
5. A lista é ativada nas redes de `AUTOBLOCK_REDES` quando há versão nova e nenhuma ativação em andamento.
6. O pedido vira `bloqueado` (`lista_id`, `expira_em`, `ativacao_id`) ou `erro` (mensagem). A atualização é
   otimista (`if_seq_no`), então nenhum pedido é processado duas vezes.

## Instalação

1. **Elastic:** crie a fila e a API key (`elastic/queue_index.md`); opcionalmente aplique `elastic/ingest/`.
2. **Akamai:** API client só com Client Lists READ-WRITE, client list dedicada e vínculo em Deny em todas as
   políticas (`akamai/setup.md`).
3. **Orquestrador** (Linux, Python 3.9+):

   ```bash
   mkdir -p /opt/autoblock && cd /opt/autoblock
   python3.11 -m venv venv && ./venv/bin/pip install -r orchestrator/requirements.txt
   cp orchestrator/autoblock.py /opt/autoblock/ && chmod 700 /opt/autoblock/autoblock.py
   cp orchestrator/config.example.env /opt/autoblock/autoblock.env    # ajuste
   cp orchestrator/allowlist.example.txt /opt/autoblock/allowlist.txt # ajuste
   # /opt/autoblock/.edgerc e /opt/autoblock/.es_api_key com chmod 600
   cp systemd/autoblock.* /etc/systemd/system/
   systemctl daemon-reload && systemctl enable --now autoblock.timer
   ```

4. **Workflow:** importe `elastic/workflow.yaml` e adicione a ação **Run Workflow** (For each alert) nas regras
   escolhidas.
5. **Teste:** `docs/teste-e2e.md`.

## Quais regras ligar

O bloqueio é automático, sem revisão humana, e vale para todos os hosts. Ligue só regras com **`source.ip`
externo e baixo falso positivo**:

| Ligar | Não ligar (triagem humana) |
| --- | --- |
| Marcadores específicos de ferramenta ofensiva (User-Agent do kit, por exemplo) | Regras comportamentais (rajada, rotação de User-Agent, scanner horizontal) |
| Ataque que passou pelo WAF (evasão não bloqueada) | IPs de CDN, nuvem ou VPN compartilhada |
| | Regras sem IP externo (endpoint, configuração, origem interna) |

Comece com poucas regras e amplie depois de algumas semanas sem falso positivo.

## Operação

- **Pedidos com problema:** `GET soc-autoblock-queue/_search?q=status:pendente OR status:erro`
- **Liberar um IP:** remova o item da client list (Control Center ou API `items` com `delete`), ative a lista e
  inclua o IP na allowlist para não voltar.
- **Pausar:** `systemctl stop autoblock.timer`; os pedidos ficam `pendente` até a retomada.
- **Monitorar:** crie uma regra de saúde para pedidos `pendente` há mais de 5 minutos ou com `status: erro`.
- **Rollback:** reative a versão anterior da configuração de segurança (a nova só acrescenta a lista).

## Bloqueio e desbloqueio manual

O fluxo automático usa sempre a lista padrão (`AUTOBLOCK_LIST_ID`). No manual, o analista
escolhe entre a lista padrão (temporária) e as listas de `AUTOBLOCK_LISTAS_MANUAIS`
(ex.: uma blacklist permanente). Pedido para lista fora dessa relação é recusado: uma
client list usada como allowlist liberaria o IP em vez de bloquear.

Além dos alertas, o time pode bloquear ou desbloquear IPs por um agente no Kibana
(Agent Builder) que conduz o pedido passo a passo e pede confirmação antes de executar.
O acompanhamento é feito no dashboard [`elastic/dashboard`](elastic/dashboard/README.md).
Ver [`elastic/agent/README.md`](elastic/agent/README.md) e os workflows
`elastic/workflow_manual_bloqueio.yaml` e `elastic/workflow_manual_desbloqueio.yaml`.

## Alta disponibilidade (ativo-ativo)

Rode o orquestrador em dois ou mais coletores, com a mesma configuração.
Cada pedido é reivindicado (`pendente` → `processando`, update com `if_seq_no`)
antes da chamada à API; só o nó que vence o claim processa o pedido. Ativação
concorrente da lista é tratada como transitória e refeita no ciclo seguinte.
Use uma API key do Elasticsearch por nó, para revogação e auditoria independentes.

## Segurança

- Credenciais com privilégio mínimo: API client só com Client Lists; API key só com `read`/`write` no índice da fila.
- Segredos fora do repositório (`.gitignore`) e com `chmod 600` no servidor.
- Nenhuma porta de entrada no servidor do orquestrador.
- Bloqueio temporário e reversível; IPs não públicos e allowlist nunca são bloqueados.

## Ganhos

- **Contenção:** de minutos ou horas (triagem, escalonamento, bloqueio manual) para cerca de 1 minuto.
- **24x7:** bloqueio fora do horário comercial, sem depender de analista disponível.
- **Ataques automatizados:** frameworks ofensivos com IA trocam de IP; cada IP novo é bloqueado assim que detectado.
- **Carga operacional:** SOC e CSIRT deixam de executar bloqueios repetitivos.
- **Auditoria:** cada bloqueio rastreável do alerta ao commit no WAF.

## Referências

- [Elastic Security Labs — Agentic offensive frameworks detection (ARTEX)](https://www.elastic.co/security-labs/threat-command/agentic-offensive-frameworks-detection-artex)
- [Akamai Client Lists API](https://techdocs.akamai.com/client-lists/reference/api)
- [Elastic Workflows](https://www.elastic.co/docs/explore-analyze/workflows)

## Licença

[MIT](LICENSE)
