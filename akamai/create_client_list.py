#!/usr/bin/env python3
"""Cria a client list de IP usada pelo autoblock (rodar uma unica vez)."""
import argparse
import json
import sys

import requests
from akamai.edgegrid import EdgeGridAuth, EdgeRc

p = argparse.ArgumentParser()
p.add_argument("--edgerc", default="/opt/autoblock/.edgerc")
p.add_argument("--section", default="default")
p.add_argument("--name", default="AUTOBLOCK")
p.add_argument("--ref-list", required=True, help="listId existente para copiar contractId/groupId")
a = p.parse_args()

rc = EdgeRc(a.edgerc)
s = requests.Session()
s.auth = EdgeGridAuth.from_edgerc(rc, a.section)
base = "https://" + rc.get(a.section, "host")

existentes = s.get(base + "/client-list/v1/lists", params={"includeItems": "false"}).json().get("content", [])
if any(lst.get("name") == a.name for lst in existentes):
    sys.exit(f"Ja existe uma client list chamada {a.name}; nada foi criado.")

ref = s.get(f"{base}/client-list/v1/lists/{a.ref_list}").json()
body = {
    "name": a.name,
    "type": "IP",
    "notes": "Autoblock SIEM. Itens com expiracao. Nao editar manualmente.",
    "tags": ["autoblock", "siem"],
    "contractId": ref.get("contractId"),
    "groupId": ref.get("groupId"),
}
r = s.post(base + "/client-list/v1/lists", json=body)
print("HTTP", r.status_code)
j = r.json()
print(j.get("listId"), "|", j.get("name"), "|", j.get("contractId"), "|", j.get("groupId"))
if r.status_code >= 300:
    print(json.dumps(j, indent=1))
