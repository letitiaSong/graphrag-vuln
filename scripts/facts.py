# -*- coding: utf-8 -*-
"""重建语料后一次性统计报告需要的全部数字，写入 _build/facts.json。"""
import csv
import json
import os
import re
from collections import Counter, defaultdict

ROOT = r"E:\工作\graphrag-vuln"
B = os.path.join(ROOT, "data", "processed")
OUT = os.path.join(ROOT, "_build", "facts.json")
csv.field_size_limit(10 ** 9)

kg = json.load(open(os.path.join(ROOT, "_build", "kg_stats.json"), encoding="utf-8"))
ev = json.load(open(os.path.join(ROOT, "_build", "eval_result.json"), encoding="utf-8"))
hd = json.load(open(os.path.join(ROOT, "_build", "eval_holdout.json"), encoding="utf-8"))

vulns = list(csv.DictReader(open(os.path.join(B, "vertices", "Vulnerability.csv"), encoding="utf-8")))
cwes = list(csv.DictReader(open(os.path.join(B, "vertices", "WeaknessType.csv"), encoding="utf-8")))
vendors = list(csv.DictReader(open(os.path.join(B, "vertices", "Vendor.csv"), encoding="utf-8")))
products = list(csv.DictReader(open(os.path.join(B, "vertices", "Product.csv"), encoding="utf-8")))


def edges(fn):
    return list(csv.DictReader(open(os.path.join(B, "edges", fn), encoding="utf-8")))


aff = edges("AFFECTS.csv")
bel = edges("BELONGS_TO.csv")
weak = edges("HAS_WEAKNESS.csv")

prod_vendor = {r["id"]: r["vendor_id"] for r in products}
prod_name = {r["id"]: (r.get("display_name") or r.get("name") or r["id"]) for r in products}
vendor_name = {r["id"]: (r.get("name") or r["id"]) for r in vendors}

# ---------------- 1) 严重度 / 攻击向量 / 状态
sev = Counter(r["severity"] for r in vulns)
av = Counter(r["attack_vector"] for r in vulns)
status = Counter(r["status"] for r in vulns)
cvssv = Counter(r["cvss_version"] for r in vulns)
months = Counter(r["published"][:7] for r in vulns)

# ---------------- 2) 弱点
cwe_n = Counter()
for r in weak:
    cwe_n[r["dst"]] += 1
top_cwe = cwe_n.most_common(10)
cwe_zh = sum(1 for r in cwes if (r.get("name_zh") or "").strip())
cwe_total = len(cwes)

# ---------------- 3) 厂商 / 产品
cve_vendors = defaultdict(set)
cve_products = defaultdict(set)
for r in aff:
    pid = r["dst"]
    vid = prod_vendor.get(pid)
    cve_vendors[r["src"]].add(vid)
    cve_products[r["src"]].add(pid)
vendor_cves = Counter()
for cid, vs in cve_vendors.items():
    for v in vs:
        if v:
            vendor_cves[v] += 1
top_vendors = vendor_cves.most_common(10)

# ---------------- 4) 三个“数据质量”口径
crit_txt = re.compile(r"\bcritical\b", re.I)
conflict = [r for r in vulns if r["severity"] == "HIGH" and crit_txt.search(r.get("description") or "")]
cross_vendor = [c for c, vs in cve_vendors.items() if len([v for v in vs if v]) >= 2]
multi_weak = [c for c in cve_vendors if cwe_n and len({r["dst"] for r in weak if r["src"] == c}) >= 2]
# 上面的写法太慢，改为一次性分组
weak_by_cve = defaultdict(set)
for r in weak:
    weak_by_cve[r["src"]].add(r["dst"])
multi_weak = [c for c, s in weak_by_cve.items() if len(s) >= 2]

prod_vendors_count = Counter()
for pid, vid in prod_vendor.items():
    prod_vendors_count[pid] = 1
name_vendors = defaultdict(set)
for pid, vid in prod_vendor.items():
    name_vendors[pid.split("/", 1)[-1]].add(vid)
shared_names = [n for n, vs in name_vendors.items() if len(vs) >= 2]

merge = json.load(open(os.path.join(ROOT, "_build", "merge_log.json"), encoding="utf-8"))
n_merge = len(merge) if isinstance(merge, (list, dict)) else 0

# ---------------- 5) 评测
rows = ev["rows"]
ms = sorted(rows, key=lambda r: r["ms"], reverse=True)
slow6 = [dict(id=r["id"], q=r["q"], ms=round(r["ms"], 1), intent=r["intent"]) for r in ms[:6]]
lat = sorted(r["ms"] for r in rows)
buckets = [("<10 ms", 0), ("10–50 ms", 0), ("50–200 ms", 0), ("200–500 ms", 0), ("≥ 500 ms", 0)]
for x in lat:
    if x < 10:
        buckets[0] = (buckets[0][0], buckets[0][1] + 1)
    elif x < 50:
        buckets[1] = (buckets[1][0], buckets[1][1] + 1)
    elif x < 200:
        buckets[2] = (buckets[2][0], buckets[2][1] + 1)
    elif x < 500:
        buckets[3] = (buckets[3][0], buckets[3][1] + 1)
    else:
        buckets[4] = (buckets[4][0], buckets[4][1] + 1)

facts = dict(
    kg=kg,
    severity=dict(sev), attack_vector=dict(av), status=dict(status),
    cvss_version=dict(cvssv), months=dict(sorted(months.items())),
    total_cve=len(vulns),
    cwe_total=cwe_total, cwe_zh=cwe_zh, cwe_referenced=len(cwe_n),
    top_cwe=[(c, n, next((x.get("name_zh") for x in cwes if x["id"] == c), "")) for c, n in top_cwe],
    n_vendor=len(vendors), n_product=len(products),
    vendor_merge_groups=n_merge,
    top_vendors=[(vendor_name.get(v, v), n) for v, n in top_vendors],
    conflict=len(conflict), conflict_pct=round(100.0 * len(conflict) / len(vulns), 1),
    cross_vendor=len(cross_vendor), multi_weak=len(multi_weak),
    shared_product_names=len(shared_names),
    eval=ev["stats"], holdout=hd["stats"],
    slow6=slow6, latency_buckets=buckets,
    latency_n=len(lat),
    sample_log=json.load(open(os.path.join(ROOT, "_build", "sample_log.json"), encoding="utf-8")),
)
with open(OUT, "w", encoding="utf-8") as fh:
    json.dump(facts, fh, ensure_ascii=False, indent=2)

print(json.dumps({k: v for k, v in facts.items() if k not in ("kg", "sample_log")},
                 ensure_ascii=False, indent=1)[:4000])
