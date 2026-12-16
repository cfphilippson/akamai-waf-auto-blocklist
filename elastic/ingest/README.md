# Normalizacao do User-Agent do Akamai (opcional, recomendado)

A integracao Akamai SIEM do Elastic guarda os headers da requisicao em `akamai.siem.request.headers`
(flattened). Regras que olham o User-Agent precisam de `TO_STRING(headers) LIKE ...`, caro e sujeito
a falso positivo (o texto pode estar em outro header). O pipeline abaixo copia o User-Agent para o
campo ECS `user_agent.original` e o analisa com o processor `user_agent`.

## Pipeline `logs-akamai.siem@custom`

```
PUT _ingest/pipeline/logs-akamai.siem@custom
{
  "processors": [
    {
      "script": {
        "lang": "painless",
        "tag": "ua_from_headers",
        "source": """
          def h = ctx.akamai?.siem?.request?.headers;
          if (h instanceof Map) {
            for (e in h.entrySet()) {
              if (e.getKey().equalsIgnoreCase('user-agent')) {
                def v = e.getValue();
                if (v instanceof List) { v = v.size() > 0 ? v[0] : null; }
                if (v != null) {
                  if (ctx.user_agent == null) { ctx.user_agent = [:]; }
                  ctx.user_agent.original = v.toString();
                }
                break;
              }
            }
          }
        """
      }
    },
    { "user_agent": { "field": "user_agent.original", "ignore_missing": true } }
  ]
}
```

## Component template `logs-akamai.siem@custom`

```
PUT _component_template/logs-akamai.siem@custom
{
  "template": {
    "mappings": {
      "properties": {
        "user_agent": {
          "properties": {
            "original": { "type": "keyword", "ignore_above": 1024,
                          "fields": { "text": { "type": "match_only_text" } } },
            "name":    { "type": "keyword", "ignore_above": 1024 },
            "version": { "type": "keyword", "ignore_above": 1024 },
            "device":  { "properties": { "name": { "type": "keyword", "ignore_above": 1024 } } },
            "os": { "properties": {
              "name":    { "type": "keyword", "ignore_above": 1024 },
              "version": { "type": "keyword", "ignore_above": 1024 },
              "full":    { "type": "keyword", "ignore_above": 1024 } } }
          }
        }
      }
    }
  }
}
```

Depois: `POST logs-akamai.siem-<namespace>/_rollover`. Indices antigos nao sao reprocessados; use
`COALESCE(user_agent.original, TO_STRING(akamai.siem.request.headers))` nas regras durante a janela de lookback.

Teste: `POST _ingest/pipeline/logs-akamai.siem@custom/_simulate` com um documento contendo
`akamai.siem.request.headers.User-Agent`.
