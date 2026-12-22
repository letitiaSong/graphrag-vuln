# -*- coding: utf-8 -*-
"""重建语料后核对关键锚点：23 条查询的返回行数与代表性答案。"""
import json
import os
import sys

ROOT = r"E:\工作\graphrag-vuln"
sys.path.insert(0, os.path.join(ROOT, "src"))

from graph.base import get_backend          # noqa: E402
from rag import queries as Q                # noqa: E402

be = get_backend()
out = {}


def run(qid, **params):
    q = Q.BY_ID[qid]
    cy = q["cypher"]
    rows = be.query(cy, params)
    return rows


anchors = {
    "Q01": {},
    "Q03": {},
    "Q04": {"cve": "CVE-2024-0182"},
    "Q06": {"cve": "CVE-2024-0182"},
    "Q11": {"cwe": "CWE-89"},
    "Q12": {"cve": "CVE-2024-0182"},
    "Q13": {"vendor_a": "cisco", "vendor_b": "dell"},
    "Q14": {"vendor_a": "cisco", "vendor_b": "dell"},
    "Q15": {"product": "tonybybell/gtkwave", "version": "3.3.115"},
    "Q17": {},
    "Q18": {},
    "Q20": {},
    "Q21": {"vendor": "cisco"},
    "Q22": {"cwe": "CWE-74"},
    "Q23": {"vendor": "cisco"},
    "Q08": {"vendor": "cisco"},
    "Q09": {"vendor": "cisco", "min_score": 9.0},
    "Q16": {"keyword": "buffer overflow"},
    "Q19": {"cve": "CVE-2024-0182"},
    "Q05": {"cve": "CVE-2024-0182"},
    "Q02": {},
    "Q07": {"cwe": "CWE-89"},
    "Q10": {"cwe": "CWE-89"},
}

for qid, p in anchors.items():
    rows = run(qid, **p)
    out[qid] = dict(params=p, n=len(rows), sample=rows[:6])
    print("%s %-34s n=%3d  %s" % (qid, Q.BY_ID[qid]["title"], len(rows),
                                  json.dumps(rows[:3], ensure_ascii=False)[:190]))

with open(os.path.join(ROOT, "_build", "anchor_probe.json"), "w", encoding="utf-8") as fh:
    json.dump(out, fh, ensure_ascii=False, indent=2)
print("\nstats:", Q.stats())
print("vertices:", be.stats())
