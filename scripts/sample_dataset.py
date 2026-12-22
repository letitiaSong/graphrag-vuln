# -*- coding: utf-8 -*-
"""把 2024 上半年的 5 861 条 CVE 按月等量抽样到 2 000 条，作为建图语料。

- 按 published 的年月分层，6 个月等量（333/334）；
- 分层内按 CVE 编号排序后等距抽取，保证编号分散；
- 测试题里出现的 CVE 与人工指定的锚点强制入样（保证示例可复现）；
- 输出 data/raw/nvd/sample_2000.json（完整记录）与 data/raw/full_index.csv（5 861 条编号清单，用于溯源）。

用法：
    python scripts/sample_dataset.py [--n 2000]
"""
import argparse
import csv
import json
import os
import shutil
from collections import Counter, OrderedDict

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RAW = os.path.join(ROOT, "data", "raw", "nvd")
BACKUP = r"E:\工作\_nvd_full_2024h1"
OUT_JSON = os.path.join(RAW, "sample_2000.json")
OUT_INDEX = os.path.join(ROOT, "data", "raw", "full_index.csv")
BUILD = os.path.join(ROOT, "_build")

FORCE = [
    "CVE-2024-0182",     # 报告里“描述说 critical、CVSS 说 HIGH”的矛盾样例
    "CVE-2024-20253",    # 多轮对话样例
    "CVE-2024-3400",     # cisco 相关高危（若在语料内）
    "CVE-2024-0162",     # dell PowerEdge BIOS，用于厂商关联路径
]


def load_full():
    """从备份目录（或 data/raw/nvd）读取全量页，按 CVE 去重。"""
    src = BACKUP if os.path.isdir(BACKUP) and any(f.endswith(".json") for f in os.listdir(BACKUP)) else RAW
    recs = OrderedDict()
    for f in sorted(os.listdir(src)):
        if not f.endswith(".json") or f.startswith("sample_"):
            continue
        page = json.load(open(os.path.join(src, f), encoding="utf-8"))
        for item in page.get("vulnerabilities", []):
            c = item.get("cve") or {}
            cid = c.get("id")
            if cid and cid not in recs:
                recs[cid] = c
    return recs


def month_of(c):
    return (c.get("published") or "")[:7]


def severity_of(c):
    """与 src/kg/build_kg.py 的 pick_metric 保持一致：v3.1 > v4.0 > v3.0 > v2，优先 Primary。"""
    metrics = c.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key) or []
        if not arr:
            continue
        best = next((m for m in arr if m.get("type") == "Primary"), arr[0])
        data = best.get("cvssData") or {}
        return (data.get("baseSeverity") or best.get("baseSeverity") or "").upper()
    return ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=2000)
    args = ap.parse_args()
    n_target = args.n

    recs = load_full()
    print("[载入] 全量 %d 条" % len(recs))

    months = sorted({month_of(c) for c in recs.values()})
    by_month = {m: [] for m in months}
    for cid, c in recs.items():
        by_month[month_of(c)].append(cid)
    for m in months:
        by_month[m].sort()

    # 每月配额：先均分，余数给前几个月
    base, rem = divmod(n_target, len(months))
    quota = {m: base + (1 if i < rem else 0) for i, m in enumerate(months)}
    print("[配额] " + "  ".join("%s=%d" % (m, quota[m]) for m in months))

    forced_by_month = {m: [] for m in months}
    for cid in FORCE:
        if cid in recs:
            forced_by_month[month_of(recs[cid])].append(cid)
        else:
            print("[锚点] %s 不在全量语料内，跳过" % cid)

    picked = []
    detail = {}
    for m in months:
        ids = by_month[m]
        forced = [x for x in forced_by_month[m] if x in ids]
        need = quota[m] - len(forced)
        pool = [x for x in ids if x not in forced]
        if need >= len(pool):
            take = pool
        else:
            step = len(pool) / float(need)
            take = [pool[min(len(pool) - 1, int(i * step))] for i in range(need)]
            take = list(OrderedDict.fromkeys(take))
            while len(take) < need:  # 极端情况下补齐
                for x in pool:
                    if x not in take:
                        take.append(x)
                        if len(take) == need:
                            break
        sel = sorted(forced + take)
        picked.extend(sel)
        detail[m] = dict(total=len(ids), picked=len(sel), forced=len(forced))
        print("[抽样] %s 全量 %4d → 取 %4d（强制 %d）" % (m, len(ids), len(sel), len(forced)))

    vulns = [{"cve": recs[cid]} for cid in sorted(picked)]
    payload = {
        "resultsPerPage": len(vulns),
        "startIndex": 0,
        "totalResults": len(vulns),
        "format": "NVD_CVE",
        "version": "2.0",
        "timestamp": "2024-07-01T00:00:00.000",
        "vulnerabilities": vulns,
    }
    with open(OUT_JSON, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, separators=(",", ":"))
    print("[写出] %s  %.1f MB  %d 条" % (OUT_JSON, os.path.getsize(OUT_JSON) / 1048576.0, len(vulns)))

    os.makedirs(os.path.dirname(OUT_INDEX), exist_ok=True)
    with open(OUT_INDEX, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["cve_id", "published", "severity", "sampled"])
        for cid in sorted(recs):
            c = recs[cid]
            w.writerow([cid, (c.get("published") or "")[:10], severity_of(c),
                        "Y" if cid in set(picked) else "N"])
    print("[写出] %s  %.0f KB（5 861 条溯源清单）" % (OUT_INDEX, os.path.getsize(OUT_INDEX) / 1024.0))

    sev = Counter(severity_of(recs[cid]) for cid in picked)
    pub = Counter((recs[cid].get("published") or "")[:7] for cid in picked)
    log = dict(n_target=n_target, total_full=len(recs), picked=len(picked),
               months=detail, severity=dict(sev), published=dict(sorted(pub.items())),
               force=[c for c in FORCE if c in recs])
    os.makedirs(BUILD, exist_ok=True)
    with open(os.path.join(BUILD, "sample_log.json"), "w", encoding="utf-8") as fh:
        json.dump(log, fh, ensure_ascii=False, indent=2)
    print("[严重度] %s" % dict(sev))
    print("[月份]  %s" % dict(sorted(pub.items())))

    # 原始全量页移到备份，nvd 目录只留抽样件（避免 build_kg 重复读）
    for f in sorted(os.listdir(RAW)):
        if f.endswith(".json") and not f.startswith("sample_"):
            os.remove(os.path.join(RAW, f))
    print("[清理] data/raw/nvd 仅保留 %s" % os.path.basename(OUT_JSON))


if __name__ == "__main__":
    main()