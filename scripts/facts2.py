# -*- coding: utf-8 -*-
"""补充统计：厂商规模、锚点 CVE、代表性查询结果、冲突提示触发次数。"""
import json
import os
import sys
from collections import Counter

ROOT = r"E:\工作\graphrag-vuln"
sys.path.insert(0, os.path.join(ROOT, "src"))

from graph.base import get_backend        # noqa: E402
from rag import queries as Q              # noqa: E402
from rag.pipeline import Pipeline         # noqa: E402

be = get_backend()
out = {}


def q(qid, **p):
    return be.query(Q.BY_ID[qid]["cypher"], p)


out["cisco_cves"] = q("Q21", vendor="cisco")
out["cisco_profile"] = q("Q23", vendor="cisco")
out["cisco_critical"] = q("Q09", vendor="cisco", min_score=9.0)[:10]
out["cisco_products"] = q("Q08", vendor="cisco")[:5]
out["dell_profile"] = q("Q23", vendor="dell")
out["shared_cd"] = q("Q13", vendor_a="cisco", vendor_b="dell")
path = q("Q14", vendor_a="cisco", vendor_b="dell")
out["path_cd"] = path
out["cve0182"] = q("Q04", cve="CVE-2024-0182")
out["cve0182_products"] = q("Q05", cve="CVE-2024-0182")
out["cve0182_refs"] = q("Q19", cve="CVE-2024-0182")
out["cve20253"] = q("Q04", cve="CVE-2024-20253")
out["ref_domains"] = q("Q17")
out["trend"] = q("Q20")
out["top_cwe"] = q("Q03")
out["cwe74_children"] = q("Q22", cwe="CWE-74")

# 冲突提示触发次数（开发集问卷逐题复跑）
p = Pipeline()
dev = json.load(open(os.path.join(ROOT, "tests", "questions.json"), encoding="utf-8"))
n_conf = 0
conf_qs = []
for item in dev["single"]:
    r = p.ask(item["q"])
    for w in r.get("warnings") or []:
        if "冲突" in w.get("text", "") or "不一致" in w.get("text", ""):
            n_conf += 1
            conf_qs.append(item["id"])
            break
out["conflict_hits"] = n_conf
out["conflict_qids"] = conf_qs

with open(os.path.join(ROOT, "_build", "facts2.json"), "w", encoding="utf-8") as fh:
    json.dump(out, fh, ensure_ascii=False, indent=2)

print("cisco months", out["cisco_cves"])
print("cisco top weaknesses", out["cisco_profile"][:3])
print("cisco >=9", [(r["cve"], r["score"]) for r in out["cisco_critical"]][:5])
print("shared cisco/dell", out["shared_cd"])
print("path hops", path[0]["hops"] if path else None)
print("0182", json.dumps(out["cve0182"], ensure_ascii=False)[:300])
print("0182 products", out["cve0182_products"])
print("0182 refs", out["cve0182_refs"])
print("20253", json.dumps(out["cve20253"], ensure_ascii=False)[:300])
print("domains", [(r["domain"], r["n"]) for r in out["ref_domains"]])
print("trend", out["trend"])
print("top cwe", [(r["cwe"], r["n"]) for r in out["top_cwe"]])
print("cwe74 children", [(r["child"], r["n_cve"]) for r in out["cwe74_children"]][:5])
print("conflict hits", n_conf, conf_qs)
print("dell profile", out["dell_profile"][:3])