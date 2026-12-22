# -*- coding: utf-8 -*-
"""找一个在当前语料里能命中漏洞的 (product, version) 组合，供 Q15 示例与测试题使用。"""
import csv
import json
import os
import sys
from collections import defaultdict

ROOT = r"E:\工作\graphrag-vuln"
sys.path.insert(0, os.path.join(ROOT, "src"))

from graph.base import get_backend      # noqa: E402
from rag import queries as Q            # noqa: E402

be = get_backend()
Q15 = Q.BY_ID["Q15"]["cypher"]

vers = defaultdict(list)
with open(os.path.join(ROOT, "data", "processed", "vertices", "Version.csv"), encoding="utf-8") as fh:
    for row in csv.DictReader(fh):
        vers[row["product_id"]].append(row["id"])

# 产品名映射
names = {}
with open(os.path.join(ROOT, "data", "processed", "vertices", "Product.csv"), encoding="utf-8") as fh:
    for row in csv.DictReader(fh):
        names[row["id"]] = row.get("name") or row.get("display_name") or ""

best = []
for pid, vids in vers.items():
    if len(vids) > 200 or len(vids) < 1:
        continue
    for vid in vids[:6]:
        ver = vid.split("@", 1)[1] if "@" in vid else ""
        if not ver or "." not in ver or not ver[0].isdigit():
            continue
        rows = be.query(Q15, {"product": pid, "version": ver})
        if rows:
            best.append((len(rows), pid, ver, names.get(pid, "")))
best.sort(reverse=True)
seen = set()
for n, pid, ver, name in best:
    if pid in seen:
        continue
    seen.add(pid)
    print("%2d  %-38s %-22s %s" % (n, pid, ver, name[:60]))
    if len(seen) >= 12:
        break
