# Dashboard de operação

`[SOC] Bloqueio de IPs no WAF Akamai`: painéis Lens ES|QL sobre a fila `soc-autoblock-queue`.

- **Ações:** links para o assistente (agente do Kibana), histórico de execuções e workflows.
- **Cards:** bloqueados agora (IPs distintos ainda válidos), na fila, desbloqueados, recusados e erros.
- **IPs bloqueados por regra.**
- **Últimos pedidos:** quando, IP, ação, status, quem pediu (🤖 alerta / 👤 login do analista),
  validade, motivo, alerta/chamado e coletor que processou.

## Importar

```bash
python3 build_dashboard.py --kibana-url https://<seu-kibana> > dashboard.ndjson
```

Kibana → Stack Management → Saved Objects → **Import** → `dashboard.ndjson`.
O arquivo `dashboard.ndjson` deste diretório já vem gerado com `https://<seu-kibana>` nos links.
