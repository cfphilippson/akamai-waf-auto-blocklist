# Teste ponta a ponta

## 1. Orquestrador com a fila vazia

```bash
/opt/autoblock/autoblock.py; echo "exit=$?"; tail -5 /var/log/autoblock.log
```

Esperado: `exit=0`.

## 2. Workflow → fila → orquestrador, sem bloquear ninguem

No Workflow: **Run** → **Manual** → cole (o JSON precisa estar dentro de `event`):

```json
{
  "event": {
    "alerts": [
      {
        "_id": "teste-workflow-001",
        "_index": ".alerts-security.alerts-default",
        "@timestamp": "2026-01-01T00:00:00Z",
        "kibana": { "alert": { "rule": { "name": "TESTE" } } },
        "source": { "ip": "203.0.113.10" }
      }
    ],
    "rule": { "id": "teste", "name": "TESTE", "tags": [], "consumer": "siem", "producer": "siem", "ruleTypeId": "siem.newTermsRule" },
    "params": {},
    "spaceId": "default"
  }
}
```

`203.0.113.10` e de documentacao (TEST-NET-3): o orquestrador deve recusa-lo.

Apos ~1 minuto, no Dev Tools:

```
GET soc-autoblock-queue/_doc/teste-workflow-001
```

Esperado: `status: recusado`, `erro: IP nao publico...`.

## 3. Bloqueio real (opcional)

Grave um pedido com o IP de um atacante confirmado e confira `status: bloqueado`, `expira_em` e
`ativacao_id` no documento, e o IP na client list.

```
POST soc-autoblock-queue/_doc?refresh=true
{ "@timestamp": "2026-01-01T00:00:00Z", "ip": "<IP do atacante>", "regra": "TESTE MANUAL", "alerta_id": "teste-manual-001", "status": "pendente" }
```
