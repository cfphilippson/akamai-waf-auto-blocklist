#!/usr/bin/env python3
"""
Gera o dashboard "[SOC] Bloqueio de IPs no WAF Akamai" (saved object NDJSON) para
importar em Kibana > Stack Management > Saved Objects > Import.

Uso: python3 build_dashboard.py [--kibana-url https://<seu-kibana>] > dashboard.ndjson
Os paineis sao Lens ES|QL sobre a fila soc-autoblock-queue (nao precisa de data view).
"""
import argparse, json, uuid

IDX = "soc-autoblock-queue"
DV = "autoblock-queue-esql-dv"
AGENTE = "Assistente de Bloqueio de IPs · WAF"
ADHOC = {DV: {"allowHidden": False, "allowNoIndex": False, "fieldFormats": {}, "id": DV, "managed": False,
              "name": IDX, "runtimeFieldMap": {}, "sourceFilters": [], "timeFieldName": "@timestamp",
              "title": IDX, "type": "esql"}}


def uid():
    return str(uuid.uuid4())


def lens(title, vtype, q, cols, vis, grid, hide=False):
    layer, pid = uid(), uid()
    v = vis(layer) if callable(vis) else vis
    return {"type": "lens", "panelIndex": pid, "gridData": {**grid, "i": pid}, "embeddableConfig": {
        "attributes": {"title": title, "visualizationType": vtype, "version": 1, "references": [], "state": {
            "adHocDataViews": ADHOC,
            "datasourceStates": {"textBased": {
                "indexPatternRefs": [{"id": DV, "timeField": "@timestamp", "title": IDX}],
                "layers": {layer: {"columns": cols, "index": DV, "query": {"esql": q}, "timeField": "@timestamp"}}}},
            "filters": [], "needsRefresh": False, "query": {"esql": q}, "visualization": v}},
        "enhancements": {"dynamicActions": {"events": []}}, "filters": [], "query": {"esql": q},
        "hidePanelTitles": hide, "title": title, "syncColors": False, "syncCursor": True, "syncTooltips": False}}


def num(cid, label):
    return {"columnId": cid, "customLabel": True, "fieldName": cid, "inMetricDimension": True, "label": label,
            "meta": {"esType": "long", "type": "number"}, "params": {"format": {"id": "number", "params": {"decimals": 0}}}}


def txt(cid, label):
    return {"columnId": cid, "customLabel": True, "fieldName": cid, "label": label, "meta": {"esType": "keyword", "type": "string"}}


def metric(title, where, agg, sub, color, x, w):
    q = f"FROM {IDX}\n| WHERE {where}\n| STATS total = {agg}"
    return lens(title, "lnsMetric", q, [num("total", title)],
                lambda L: {"layerId": L, "layerType": "data", "metricAccessor": "total", "color": color, "subtitle": sub},
                {"x": x, "y": 9, "w": w, "h": 7}, hide=True)


def build(kibana, blacklist="654321_BLACKLISTIP"):
    p = []
    li, mi = uid(), uid()
    link = lambda label, path, o: {"id": uid(), "label": label, "order": o, "type": "externalLink",
                                   "destination": f"{kibana}{path}", "options": {"openInNewTab": False, "encodeUrl": False}}
    p.append({"type": "links", "panelIndex": li, "gridData": {"x": 0, "y": 0, "w": 14, "h": 9, "i": li},
              "embeddableConfig": {"enhancements": {}, "layout": "vertical", "title": "Ações", "links": [
                  link(f"💬  {AGENTE}", "/app/agent_builder/agents/soc-bloqueio-waf", 0),
                  link("📋  Histórico de execuções", "/app/workflows/soc-bloqueio-manual-de-ips-no-waf-akamai?tab=executions", 1),
                  link("⚙️  Workflow automático (alertas)", "/app/workflows", 2)]}})
    md = (f"## 🛡️ Bloqueio de IPs no WAF Akamai\n**Como bloquear ou desbloquear um IP:** clique em **💬 {AGENTE}**, ao lado, e digite **\"oi\"**.\n"
          "O assistente pergunta: **bloquear ou desbloquear → IPs → justificativa → chamado**, mostra o resumo e você confirma em **Allow**.\n"
          "O bloqueio vale **7 dias** em todas as políticas (Staging e Production). IPs internos ou da allowlist são **recusados**.\n\n"
          "🟢 bloqueado · 🔁 renovado (IP já bloqueado voltou a atacar: +7 dias) · 🔵 desbloqueado · ⏱️ expirado · ⚫ removido · "
          "🟡 na fila · ⚪ recusado · 🔴 erro  —  🤖 alerta automático · 👤 pedido do analista")
    p.append({"type": "visualization", "panelIndex": mi, "gridData": {"x": 14, "y": 0, "w": 34, "h": 9, "i": mi},
              "embeddableConfig": {"enhancements": {}, "hidePanelTitles": True, "savedVis": {
                  "id": "", "title": "Como funciona", "description": "", "type": "markdown",
                  "params": {"fontSize": 12, "openLinksInNewTab": False, "markdown": md}, "uiState": {},
                  "data": {"aggs": [], "searchSource": {"query": {"query": "", "language": "kuery"}, "filter": []}}}}})
    p.append(metric("Bloqueados agora", 'status IN ("bloqueado", "renovado") AND (expira_em > NOW() OR permanente == true)', "COUNT_DISTINCT(ip)",
                    "IPs bloqueados no WAF agora", "#54B399", 0, 10))
    p.append(metric("Na fila", 'status IN ("pendente","processando")', "COUNT(*)", "pedidos aguardando (~1 min)", "#D6BF57", 10, 10))
    p.append(metric("Desbloqueados", 'status == "desbloqueado"', "COUNT_DISTINCT(ip)", "IPs retirados da blocklist", "#6092C0", 20, 10))
    p.append(metric("Recusados", 'status == "recusado"', "COUNT(*)", "não aplicados: IP inválido, interno ou fora da lista", "#98A2B3", 30, 9))
    p.append(metric("Erros", 'status == "erro"', "COUNT(*)", "falha na API Akamai: acionar SIEM", "#E7664C", 39, 9))
    qr = (f'FROM {IDX}\n| WHERE status IN ("bloqueado", "renovado")\n'
          '| EVAL Regra = REPLACE(regra, "^\\\\[(CORR|WAF)\\\\] ", "")\n| STATS IPs = COUNT_DISTINCT(ip) BY Regra\n| SORT IPs DESC\n| LIMIT 10')
    p.append(lens("IPs bloqueados por regra", "lnsXY", qr, [num("IPs", "IPs bloqueados"), txt("Regra", "Regra / origem")],
                  lambda L: {"axisTitlesVisibilitySettings": {"x": False, "yLeft": False, "yRight": False}, "fittingFunction": "Linear",
                             "gridlinesVisibilitySettings": {"x": True, "yLeft": True, "yRight": True},
                             "labelsOrientation": {"x": 0, "yLeft": 0, "yRight": 0},
                             "layers": [{"accessors": ["IPs"], "layerId": L, "layerType": "data", "seriesType": "bar_horizontal",
                                         "xAccessor": "Regra", "yConfig": [{"forAccessor": "IPs", "color": "#54B399"}]}],
                             "legend": {"isVisible": False, "position": "right", "showSingleSeries": True},
                             "preferredSeriesType": "bar_horizontal",
                             "tickLabelsVisibilitySettings": {"x": True, "yLeft": True, "yRight": True}, "valueLabels": "show"},
                  {"x": 0, "y": 16, "w": 48, "h": 11}))
    BLACKLIST = blacklist
    qt = f'''FROM {IDX}
| SORT @timestamp DESC
| EVAL Horario = DATE_FORMAT("dd/MM HH:mm", @timestamp),
       Lista = CASE(lista_id == "{BLACKLIST}", "⛓️ Blacklist (permanente)", "🛡️ Autoblock (7 dias)"),
       Acao = CASE(acao == "desbloquear", "↩️ desbloqueio", "⛔ bloqueio"),
       Status = CASE(status IN ("bloqueado", "renovado") AND expira_em <= NOW() AND permanente IS NULL, "⏱️ expirado", status == "bloqueado", "🟢 bloqueado", status == "renovado", "🔁 renovado", status == "desbloqueado", "🔵 desbloqueado", status == "removido", "⚫ removido", status == "pendente", "🟡 na fila", status == "processando", "🟡 processando", status == "recusado", "⚪ recusado", status == "erro", "🔴 erro", status),
       Origem = CASE(COALESCE(origem, "alerta") == "manual", CONCAT("👤 ", COALESCE(MV_FIRST(SPLIT(solicitante, "@")), "analista")), "🤖 alerta"),
       IP = TO_STRING(ip),
       Expira = CASE(status IN ("bloqueado", "renovado") AND permanente == true, "permanente", status IN ("bloqueado", "renovado") AND expira_em > NOW(), DATE_FORMAT("dd/MM HH:mm", expira_em), "—"),
       Coletor = COALESCE(MV_FIRST(SPLIT(processando_por, ".")), "—"),
       Motivo = COALESCE(erro, REPLACE(regra, "^\\\\[(CORR|WAF|MANUAL|DESBLOQUEIO)\\\\] ", "")),
       Chamado = COALESCE(alerta_id, "—")
| KEEP Horario, IP, Lista, Acao, Status, Origem, Expira, Motivo, Chamado, Coletor
| LIMIT 200'''
    cols = [txt("Horario", "Quando"), txt("IP", "IP"), txt("Lista", "Lista"), txt("Acao", "Ação"), txt("Status", "Status"), txt("Origem", "Quem pediu"),
            txt("Expira", "Bloqueado até"), txt("Motivo", "Motivo / regra"), txt("Chamado", "Alerta / chamado"), txt("Coletor", "Coletor")]
    W = {"Horario": 110, "IP": 140, "Lista": 170, "Acao": 130, "Status": 140, "Origem": 170, "Expira": 120, "Chamado": 150, "Coletor": 120}
    p.append(lens("Últimos pedidos (bloqueios e desbloqueios)", "lnsDatatable", qt, cols,
                  lambda L: {"layerId": L, "layerType": "data", "rowHeight": "single",
                             "columns": [{"columnId": c["columnId"], "isMetric": False, "isTransposed": False,
                                          **({"width": W[c["columnId"]]} if c["columnId"] in W else {})} for c in cols]},
                  {"x": 0, "y": 27, "w": 48, "h": 17}))
    return {"type": "dashboard", "id": "soc-autoblock-waf-operacao", "references": [], "attributes": {
        "title": "[SOC] Bloqueio de IPs no WAF Akamai",
        "description": "Bloqueio/desbloqueio de IPs no WAF e acompanhamento da fila soc-autoblock-queue (alertas e pedidos manuais).",
        "panelsJSON": json.dumps(p, ensure_ascii=False),
        "optionsJSON": json.dumps({"hidePanelTitles": False, "syncColors": False, "syncCursor": True, "syncTooltips": False, "useMargins": True}),
        "timeRestore": True, "timeFrom": "now-7d", "timeTo": "now", "refreshInterval": {"pause": False, "value": 30000},
        "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})}}}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--blacklist-id", default="654321_BLACKLISTIP", help="ID da client list permanente (fluxo manual)")
    ap.add_argument("--kibana-url", default="https://<seu-kibana>", help="URL base do Kibana (usada nos links do painel Ações)")
    a = ap.parse_args()
    print(json.dumps(build(a.kibana_url.rstrip("/"), a.blacklist_id), ensure_ascii=False))
