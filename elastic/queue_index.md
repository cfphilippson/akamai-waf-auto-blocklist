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
      "erro":          { "type": "text" }
    }
  }
}
```

Ciclo de `status`: `pendente` → `bloqueado` | `recusado` | `erro`.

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
