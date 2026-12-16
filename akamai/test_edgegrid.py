#!/usr/bin/env python3
"""Testa a credencial EdgeGrid listando as client lists da conta."""
import argparse

import requests
from akamai.edgegrid import EdgeGridAuth, EdgeRc

p = argparse.ArgumentParser()
p.add_argument("--edgerc", default="/opt/autoblock/.edgerc")
p.add_argument("--section", default="default")
a = p.parse_args()

rc = EdgeRc(a.edgerc)
s = requests.Session()
s.auth = EdgeGridAuth.from_edgerc(rc, a.section)
base = "https://" + rc.get(a.section, "host")

r = s.get(base + "/client-list/v1/lists", params={"includeItems": "false"})
print("HTTP", r.status_code)
for lst in r.json().get("content", []):
    print(lst.get("listId"), "|", lst.get("name"), "|", lst.get("type"), "|", lst.get("itemsCount"))
