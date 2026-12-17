# Fila de bloqueio e API key do orquestrador

Rodar no Kibana → Dev Tools.

## Indice da fila

```
PUT soc-autoblock-queue
{
  "settings": { "number_of_replicas": 1 },
  "mappings": {
    "properties": {
      "@timestamp":    { "type": "date" },
      "ip":            { "type": "ip" },
      "regra":         { "type": "keyword" },
      "alerta_id":     { "type": "keyword" },
      "status":        { "type": "keyword" },
      "lista_id":      { "type": "keyword" },
      "expira_em":     { "type": "date" },
      "processado_em": { "type": "date" },
      "ativacao_id":   { "type": "keyword" },
      "erro":          { "type": "text" },
      "processando_por": { "type": "keyword" },
      "processando_em":  { "type": "date" },
      "tentativas":      { "type": "integer" },
      "origem":          { "type": "keyword" },
      "acao":            { "type": "keyword" },
      "removido_em":     { "type": "date" },
      "removido_por_pedido": { "type": "keyword" },
      "solicitante":     { "type": "keyword" },
      "permanente":      { "type": "boolean" }
    }
  }
}
```

Ciclo de `status`: `pendente` → `processando` → `bloqueado` | `desbloqueado` | `recusado` | `erro`.

`acao`: `bloquear` (padrão, quando ausente) ou `desbloquear`. Um desbloqueio bem-sucedido
marca os pedidos `bloqueado` anteriores do mesmo IP como `removido`.

`processando` é o claim do modo ativo-ativo: o nó que consegue mudar o pedido
(update com `if_seq_no`) é o único que chama a API Akamai. Pedido parado em
`processando` por mais de `AUTOBLOCK_CLAIM_TTL_MIN` (padrão 10 min) volta para
`pendente`; após `AUTOBLOCK_MAX_TENTATIVAS` (padrão 3) vira `erro`.

Índice já existente: adicione só os campos novos.

```
PUT soc-autoblock-queue/_mapping
{
  "properties": {
    "processando_por": { "type": "keyword" },
    "processando_em":  { "type": "date" },
    "tentativas":      { "type": "integer" },
    "origem":          { "type": "keyword" },
    "acao":            { "type": "keyword" },
    "removido_em":     { "type": "date" },
    "removido_por_pedido": { "type": "keyword" },
    "solicitante":     { "type": "keyword" }
  }
}
```

## API key do orquestrador (privilegio minimo)

```
POST /_security/api_key
{
  "name": "autoblock-orquestrador",
  "role_descriptors": {
    "autoblock_queue": {
      "cluster": [],
      "indices": [
        { "names": ["soc-autoblock-queue"], "privileges": ["read", "write"] }
      ]
    }
  }
}
```

Grave somente o valor do campo `encoded` em `/opt/autoblock/.es_api_key` (`chmod 600`).

## Consultas uteis

```
GET soc-autoblock-queue/_search?q=status:pendente OR status:erro
GET soc-autoblock-queue/_search?q=ip:"198.51.100.25"
```
