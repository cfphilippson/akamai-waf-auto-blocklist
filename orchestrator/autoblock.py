#!/opt/autoblock/venv/bin/python
"""
akamai-waf-auto-blocklist - orquestrador

Le pedidos pendentes na fila do Elasticsearch, adiciona os IPs em uma client list
do Akamai (API Client Lists, autenticacao EdgeGrid) com expiracao, ativa a lista
nas redes configuradas e atualiza o status de cada pedido.

Acoes: acao=bloquear (padrao) adiciona o IP com expiracao (se o IP ja estiver
na lista, renova a expiracao e marca o pedido como "renovado"); acao=desbloquear
remove o IP da lista e marca os bloqueios anteriores como "removido".

Execucao: systemd timer a cada 1 minuto (ver ../systemd). Suporta ativo-ativo:
cada pedido e reivindicado (pendente -> processando) com if_seq_no antes de
chamar a API, entao so um no processa cada pedido.
Configuracao: variaveis de ambiente ou arquivo /opt/autoblock/autoblock.env
(ver config.example.env).
"""
import datetime
import fcntl
import ipaddress
import json
import logging
import os
import socket
import sys

import requests
from akamai.edgegrid import EdgeGridAuth, EdgeRc


def _load_env_file(path):
    """Carrega KEY=VALUE de um arquivo, sem sobrescrever variaveis ja definidas."""
    if not os.path.exists(path):
        return
    for linha in open(path):
        linha = linha.strip()
        if not linha or linha.startswith("#") or "=" not in linha:
            continue
        k, v = linha.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


BASE_DIR = os.environ.get("AUTOBLOCK_BASE_DIR", "/opt/autoblock")
_load_env_file(os.path.join(BASE_DIR, "autoblock.env"))

# ---------------- Configuracao ----------------
ES_URL = os.environ["AUTOBLOCK_ES_URL"]                      # https://<deployment>.es.<region>.<cloud>.elastic-cloud.com:443
ES_INDEX = os.environ.get("AUTOBLOCK_ES_INDEX", "soc-autoblock-queue")
ES_KEY_FILE = os.environ.get("AUTOBLOCK_ES_KEY_FILE", os.path.join(BASE_DIR, ".es_api_key"))
EDGERC = os.environ.get("AUTOBLOCK_EDGERC", os.path.join(BASE_DIR, ".edgerc"))
EDGERC_SECTION = os.environ.get("AUTOBLOCK_EDGERC_SECTION", "default")
LIST_ID = os.environ["AUTOBLOCK_LIST_ID"]                    # ex.: 123456_AUTOBLOCK
EXPIRA_DIAS = int(os.environ.get("AUTOBLOCK_EXPIRA_DIAS", "7"))
REDES = [r.strip().upper() for r in os.environ.get("AUTOBLOCK_REDES", "STAGING").split(",") if r.strip()]
ALLOWLIST_FILE = os.environ.get("AUTOBLOCK_ALLOWLIST", os.path.join(BASE_DIR, "allowlist.txt"))
LOG_FILE = os.environ.get("AUTOBLOCK_LOG", "/var/log/autoblock.log")
LOCK_FILE = os.environ.get("AUTOBLOCK_LOCK", "/run/autoblock.lock")
LOTE = int(os.environ.get("AUTOBLOCK_LOTE", "50"))
NODE = os.environ.get("AUTOBLOCK_NODE", socket.gethostname())       # identifica o no (ativo-ativo)
CLAIM_TTL_MIN = int(os.environ.get("AUTOBLOCK_CLAIM_TTL_MIN", "10"))  # pedido preso em "processando" volta a "pendente"
MAX_TENTATIVAS = int(os.environ.get("AUTOBLOCK_MAX_TENTATIVAS", "3"))
TAGS = [t.strip() for t in os.environ.get("AUTOBLOCK_TAGS", "autoblock,siem").split(",") if t.strip()]
# ----------------------------------------------

logging.basicConfig(filename=LOG_FILE, level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("autoblock")


def agora():
    return datetime.datetime.now(datetime.timezone.utc)


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def es_session():
    key = open(ES_KEY_FILE).read().strip()
    s = requests.Session()
    s.headers.update({"Authorization": f"ApiKey {key}", "Content-Type": "application/json"})
    return s


def akamai_session():
    rc = EdgeRc(EDGERC)
    s = requests.Session()
    s.auth = EdgeGridAuth.from_edgerc(rc, EDGERC_SECTION)
    return s, "https://" + rc.get(EDGERC_SECTION, "host")


def carregar_allowlist():
    redes = []
    if os.path.exists(ALLOWLIST_FILE):
        for linha in open(ALLOWLIST_FILE):
            linha = linha.split("#")[0].strip()
            if linha:
                redes.append(ipaddress.ip_network(linha, strict=False))
    return redes


def motivo_recusa(ip_txt, allowlist):
    try:
        ip = ipaddress.ip_address(ip_txt)
    except ValueError:
        return "IP invalido"
    if not ip.is_global:
        return "IP nao publico (privado, reservado ou loopback)"
    for rede in allowlist:
        if ip in rede:
            return f"IP na allowlist ({rede})"
    return None


def buscar(es, query):
    q = {"size": LOTE, "seq_no_primary_term": True, "sort": [{"@timestamp": "asc"}], "query": query}
    r = es.post(f"{ES_URL}/{ES_INDEX}/_search", data=json.dumps(q), timeout=30)
    r.raise_for_status()
    return r.json()["hits"]["hits"]


def pendentes(es):
    return buscar(es, {"term": {"status": "pendente"}})


def atualizar(es, hit, campos):
    """Atualizacao otimista (if_seq_no). Devolve o hit com o novo seq_no, ou None se outro no alterou antes."""
    url = (f"{ES_URL}/{ES_INDEX}/_update/{hit['_id']}"
           f"?if_seq_no={hit['_seq_no']}&if_primary_term={hit['_primary_term']}&refresh=true")
    r = es.post(url, data=json.dumps({"doc": campos}), timeout=30)
    if r.status_code == 409:
        log.info("pedido %s alterado por outro no; ignorado", hit["_id"])
        return None
    r.raise_for_status()
    j = r.json()
    novo = dict(hit, _seq_no=j["_seq_no"], _primary_term=j["_primary_term"])
    novo["_source"] = dict(hit.get("_source", {}), **campos)
    return novo


def reivindicar(es, hits):
    """Claim: so o no que conseguir mover o pedido para "processando" chama a API Akamai."""
    meus = []
    for h in hits:
        c = atualizar(es, h, {"status": "processando", "processando_por": NODE, "processando_em": iso(agora())})
        if c:
            meus.append(c)
    return meus


def liberar_presos(es):
    """Pedidos parados em "processando" (no caiu no meio do ciclo) voltam para a fila ou viram erro."""
    limite = iso(agora() - datetime.timedelta(minutes=CLAIM_TTL_MIN))
    presos = buscar(es, {"bool": {"filter": [
        {"term": {"status": "processando"}}, {"range": {"processando_em": {"lt": limite}}}]}})
    for h in presos:
        n = int(h["_source"].get("tentativas", 0)) + 1
        if n >= MAX_TENTATIVAS:
            campos = {"status": "erro", "tentativas": n, "erro": f"preso em processando ({n} tentativas)",
                      "processado_em": iso(agora())}
        else:
            campos = {"status": "pendente", "tentativas": n}
        if atualizar(es, h, campos):
            log.warning("pedido %s preso (no %s); -> %s", h["_id"], h["_source"].get("processando_por"), campos["status"])


def itens_atuais(ak, base):
    r = ak.get(f"{base}/client-list/v1/lists/{LIST_ID}/items", timeout=30)
    r.raise_for_status()
    j = r.json()
    itens = j if isinstance(j, list) else j.get("content", j.get("items", []))
    return {i.get("value"): i for i in itens}


def adicionar(ak, base, ips, expira):
    corpo = {"append": [
        {"value": ip, "description": desc, "expirationDate": iso(expira), "tags": TAGS}
        for ip, desc in ips
    ]}
    r = ak.post(f"{base}/client-list/v1/lists/{LIST_ID}/items", json=corpo, timeout=60)
    if r.status_code >= 300:
        raise RuntimeError(f"append HTTP {r.status_code}: {r.text[:300]}")


def renovar(ak, base, ips, expira):
    """IP ja bloqueado e atacante ainda ativo: estende a expiracao (janela deslizante)."""
    corpo = {"append": [], "delete": [], "update": [
        {"value": ip, "description": desc, "expirationDate": iso(expira), "tags": TAGS}
        for ip, desc in ips
    ]}
    r = ak.post(f"{base}/client-list/v1/lists/{LIST_ID}/items", json=corpo, timeout=60)
    if r.status_code >= 300:
        raise RuntimeError(f"update HTTP {r.status_code}: {r.text[:300]}")


def remover(ak, base, ips):
    corpo = {"append": [], "update": [], "delete": [{"value": ip} for ip in ips]}
    r = ak.post(f"{base}/client-list/v1/lists/{LIST_ID}/items", json=corpo, timeout=60)
    if r.status_code >= 300:
        raise RuntimeError(f"delete HTTP {r.status_code}: {r.text[:300]}")


def marcar_removidos(es, ips, quando, pedido_id):
    """Pedidos 'bloqueado'/'renovado' anteriores desses IPs passam a 'removido' (historico preservado)."""
    q = {"query": {"bool": {"filter": [{"terms": {"status": ["bloqueado", "renovado"]}}, {"terms": {"ip": list(ips)}}]}},
         "script": {"lang": "painless",
                    "source": "ctx._source.status='removido'; ctx._source.removido_em=params.q; ctx._source.removido_por_pedido=params.p",
                    "params": {"q": quando, "p": pedido_id}}}
    r = es.post(f"{ES_URL}/{ES_INDEX}/_update_by_query?conflicts=proceed&refresh=true", data=json.dumps(q), timeout=60)
    if r.status_code >= 300:
        log.warning("falha ao marcar removidos: HTTP %s %s", r.status_code, r.text[:200])


def ativar(ak, base):
    """Ativa a lista nas redes configuradas quando ha versao nova e nenhuma ativacao em andamento."""
    info = ak.get(f"{base}/client-list/v1/lists/{LIST_ID}", timeout=30).json()
    versao = info.get("version")
    ids = []
    for rede in REDES:
        pref = "staging" if rede == "STAGING" else "production"
        ativa = info.get(f"{pref}ActiveVersion")
        status = str(info.get(f"{pref}ActivationStatus", ""))
        if "PENDING" in status:
            log.info("ativacao %s ja em andamento; nova tentativa no proximo ciclo", rede)
            continue
        if ativa == versao and status == "ACTIVE":
            continue
        r = ak.post(f"{base}/client-list/v1/lists/{LIST_ID}/activations", json={
            "action": "ACTIVATE", "network": rede,
            "comments": "Autoblock SIEM", "notificationRecipients": []}, timeout=60)
        if r.status_code >= 300 and (r.status_code == 409 or any(
                w in r.text.lower() for w in ("pending", "in progress", "already"))):
            # outro no ativou ao mesmo tempo: a versao nova sera ativada no proximo ciclo
            log.info("ativacao %s concorrente (HTTP %s); nova tentativa no proximo ciclo", rede, r.status_code)
            continue
        if r.status_code >= 300:
            raise RuntimeError(f"ativacao {rede} HTTP {r.status_code}: {r.text[:300]}")
        ids.append(f"{rede}:{r.json().get('activationId')}")
        log.info("ativacao %s enviada (versao %s)", rede, versao)
    return ",".join(ids)


def main():
    lock = open(LOCK_FILE, "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return 0

    es = es_session()
    ak, base = akamai_session()
    allowlist = carregar_allowlist()

    liberar_presos(es)
    hits = reivindicar(es, pendentes(es))
    if not hits:
        ativar(ak, base)  # garante a ativacao de alteracoes que ficaram pendentes
        return 0

    expira = agora() + datetime.timedelta(days=EXPIRA_DIAS)
    existentes = itens_atuais(ak, base)
    novos, aceitos = {}, []          # bloqueio
    renovar_ips, renovados = {}, []  # IP ja na lista: renova expiracao
    a_remover, remocoes = set(), []  # desbloqueio

    for h in hits:
        src = h["_source"]
        ip = str(src.get("ip", "")).strip()
        acao = str(src.get("acao", "bloquear")).lower()

        if acao == "desbloquear":
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                atualizar(es, h, {"status": "recusado", "erro": "IP invalido", "processado_em": iso(agora())})
                continue
            if ip not in existentes:
                atualizar(es, h, {"status": "recusado", "erro": "IP nao esta na lista de bloqueio",
                                  "processado_em": iso(agora())})
                log.info("desbloqueio %s recusado: %s nao esta na lista", h["_id"], ip)
                continue
            a_remover.add(ip)
            remocoes.append((h, ip))
            continue

        recusa = motivo_recusa(ip, allowlist)
        if recusa:
            atualizar(es, h, {"status": "recusado", "erro": recusa, "processado_em": iso(agora())})
            log.warning("pedido %s recusado: %s (%s)", h["_id"], ip, recusa)
            continue
        desc = f"{src.get('regra', 'SIEM')} | alerta {src.get('alerta_id', '-')}"[:250]
        if ip in existentes:
            renovar_ips[ip] = desc
            renovados.append((h, ip))
            continue
        if ip not in novos:
            novos[ip] = desc
        aceitos.append((h, ip))

    # bloqueio e desbloqueio do mesmo IP no mesmo lote: prevalece o desbloqueio (pedido humano)
    for ip in a_remover:
        novos.pop(ip, None)
        renovar_ips.pop(ip, None)
    renovados = [(h, ip) for h, ip in renovados if ip not in a_remover]

    try:
        if novos:
            adicionar(ak, base, list(novos.items()), expira)
            log.info("IPs adicionados: %s", ", ".join(novos))
        if renovar_ips:
            renovar(ak, base, list(renovar_ips.items()), expira)
            log.info("IPs renovados: %s", ", ".join(renovar_ips))
        if a_remover:
            remover(ak, base, a_remover)
            log.info("IPs removidos: %s", ", ".join(sorted(a_remover)))
        ativacao = ativar(ak, base)
        quando = iso(agora())
        for h, _ip in aceitos:
            atualizar(es, h, {
                "status": "bloqueado", "lista_id": LIST_ID, "expira_em": iso(expira),
                "ativacao_id": ativacao, "processado_em": quando})
        for h, _ip in renovados:
            atualizar(es, h, {
                "status": "renovado", "lista_id": LIST_ID, "expira_em": iso(expira),
                "ativacao_id": ativacao, "processado_em": quando})
        if remocoes:
            marcar_removidos(es, a_remover, quando, remocoes[0][0]["_id"])
            for h, _ip in remocoes:
                atualizar(es, h, {"status": "desbloqueado", "lista_id": LIST_ID,
                                  "ativacao_id": ativacao, "processado_em": quando})
    except Exception as e:  # noqa: BLE001
        log.error("falha no lote: %s", e)
        for h, _ip in aceitos + renovados + remocoes:
            atualizar(es, h, {"status": "erro", "erro": str(e)[:500], "processado_em": iso(agora())})
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        log.exception("erro inesperado: %s", e)
        sys.exit(2)
