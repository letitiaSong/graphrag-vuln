# -*- coding: utf-8 -*-
"""生成 TuGraph 部署物料：schema JSON、lgraph_import 配置、建图 Cypher DDL、查询语句文件。

输出：
  deploy/tugraph_schema.json      —— 顶点/边 label 与属性类型（报告与建图共用）
  deploy/import_tugraph.json      —— lgraph_import 的导入配置（CSV 列顺序与表头一致）
  deploy/import_tugraph.sh        —— 一键建库 + 导入脚本
  deploy/schema_cypher.cypher     —— 等价的 CALL db.createVertexLabel 语句
  deploy/queries/Qnn_*.cypher     —— 23 条查询的独立 .cypher 文件（可粘贴到 TuGraph Browser）
  deploy/queries/_index.md        —— 查询清单
"""
import io
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from rag import queries as Q       # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEPLOY = os.path.join(ROOT, "deploy")
PROC = os.path.join(ROOT, "data", "processed")

S, I, D = "STRING", "INT64", "DOUBLE"

# label -> (主键, [(属性, 类型)])；属性顺序与 CSV 表头一致
VERTICES = {
    "Vulnerability": ("id", [
        ("id", S), ("name", S), ("title", S), ("description", S), ("published", S),
        ("last_modified", S), ("year", I), ("status", S), ("source", S), ("severity", S),
        ("cvss_score", D), ("cvss_vector", S), ("cvss_version", S), ("attack_vector", S),
        ("attack_complexity", S), ("privileges_required", S), ("user_interaction", S),
        ("scope", S), ("confidentiality", S), ("integrity", S), ("availability", S),
        ("n_references", I), ("n_products", I), ("n_weaknesses", I),
        ("has_attack_pattern", I), ("cwe_primary", S),
    ]),
    "Vendor": ("id", [("id", S), ("name", S), ("n_product", I)]),
    "Product": ("id", [("id", S), ("name", S), ("display_name", S),
                       ("vendor_id", S), ("platform", S)]),
    "Version": ("id", [("id", S), ("product_id", S), ("value", S), ("sort_key", S)]),
    "WeaknessType": ("id", [("id", S), ("name", S), ("name_zh", S), ("abstraction", S),
                            ("status", S), ("description", S), ("n_cve", I), ("depth", I)]),
    "AttackPattern": ("id", [("id", S), ("name", S), ("name_zh", S), ("severity", S),
                             ("likelihood", S), ("abstraction", S), ("description", S)]),
    "Reference": ("id", [("id", S), ("url", S), ("domain", S), ("tags", S)]),
    "Severity": ("id", [("id", S), ("name", S), ("name_zh", S),
                        ("min_score", D), ("max_score", D)]),
}

EDGES = [
    ("AFFECTS", "Vulnerability", "Product", []),
    ("AFFECTS_VERSION", "Vulnerability", "Version", []),
    ("BELONGS_TO", "Product", "Vendor", []),
    ("HAS_VERSION", "Product", "Version", []),
    ("HAS_SEVERITY", "Vulnerability", "Severity", []),
    ("HAS_WEAKNESS", "Vulnerability", "WeaknessType", []),
    ("REFERENCES", "Vulnerability", "Reference", []),
    ("IMPLEMENTS", "AttackPattern", "WeaknessType", []),
    ("CHILD_OF", "WeaknessType", "WeaknessType", []),
    ("CAN_PRECEDE", "WeaknessType", "WeaknessType", []),
    ("PEER_OF", "WeaknessType", "WeaknessType", []),
    ("CAN_ALSO_BE", "WeaknessType", "WeaknessType", []),
    ("REQUIRES", "WeaknessType", "WeaknessType", []),
]


def csv_header(path):
    with io.open(path, encoding="utf-8") as f:
        first = f.readline().strip().strip('"')
    return [c for c in first.split(",") if c]


def write(path, text):
    d = os.path.dirname(path)
    if d and not os.path.isdir(d):
        os.makedirs(d)
    with io.open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print("  ->", os.path.relpath(path, ROOT))


def main():
    schema = {
        "graph": "vuln_kg",
        "description": "网络安全漏洞知识图谱：CVE / 厂商 / 产品 / 版本 / 弱点 / 攻击模式 / 严重度 / 情报源",
        "vertices": [
            {"label": k, "primary": p,
             "properties": [{"name": n, "type": t} for n, t in props]}
            for k, (p, props) in VERTICES.items()
        ],
        "edges": [
            {"label": lbl, "src": s, "dst": d,
             "properties": [{"name": n, "type": t} for n, t in props]}
            for lbl, s, d, props in EDGES
        ],
    }
    write(os.path.join(DEPLOY, "tugraph_schema.json"),
          json.dumps(schema, ensure_ascii=False, indent=2))

    # ---------------- lgraph_import 配置 ----------------
    files = []
    order = []
    for k, (p, props) in VERTICES.items():
        fn = os.path.join(PROC, "vertices", k + ".csv")
        hdr = csv_header(fn)
        want = [n for n, _ in props]
        assert hdr == want, "%s 表头与 schema 不一致: %s" % (k, hdr)
        files.append({"label": k, "type": "VERTEX", "path": "vertices/%s.csv" % k,
                      "header": hdr, "format": "CSV", "primary": p})
        order.append(k)
        n = sum(1 for _ in io.open(fn, encoding="utf-8")) - 1
        schema["vertices"][order.index(k)]["count"] = n
    for lbl, s, d, props in EDGES:
        fn = os.path.join(PROC, "edges", lbl + ".csv")
        hdr = csv_header(fn)
        files.append({"label": lbl, "type": "EDGE", "path": "edges/%s.csv" % lbl,
                      "header": hdr, "format": "CSV"})

    imp = {"schema": schema, "files": files,
           "note": "路径相对 data/processed；先执行 import_tugraph.sh 中的建库语句，再运行 lgraph_import。"}
    write(os.path.join(DEPLOY, "import_tugraph.json"),
          json.dumps(imp, ensure_ascii=False, indent=2))

    # ---------------- 建图 DDL（Cypher 版） ----------------
    lines = ["// TuGraph 建图 DDL：CALL db.createVertexLabel / createEdgeLabel",
             "// 用法：CALL db.import.csv 之外，直接粘贴到 TuGraph Browser 执行即可建 schema",
             ""]
    for k, (p, props) in VERTICES.items():
        parts = []
        for n, t in props:
            parts.append("'%s',%s,false" % (n, t))
        lines.append("CALL db.createVertexLabel('%s','%s',%s);" % (k, p, ",".join(parts)))
    lines.append("")
    for lbl, s, d, props in EDGES:
        if props:
            parts = ",".join("'%s',%s,false" % (n, t) for n, t in props)
            lines.append("CALL db.createEdgeLabel('%s',[['%s','%s']],%s);" % (lbl, s, d, parts))
        else:
            lines.append("CALL db.createEdgeLabel('%s',[['%s','%s']]);" % (lbl, s, d))
    write(os.path.join(DEPLOY, "schema_cypher.cypher"), "\n".join(lines) + "\n")

    # ---------------- 查询文件 ----------------
    idx = ["# 查询语句清单（%d 条）" % len(Q.QUERIES), "",
           "| 编号 | 名称 | 意图 | 跳数 | 场景 | 槽位 |", "|---|---|---|---|---|---|"]
    for q in Q.QUERIES:
        write(os.path.join(DEPLOY, "queries", "%s_%s.cypher" % (q["id"], q["name"])),
              "// %s %s\n// %s\n// 场景 %s，%d 跳，槽位 %s\n\n%s\n" % (
                  q["id"], q["title"], q["desc"], q["scenario"], q["hops"],
                  ",".join(q["slots"]) or "无", q["cypher"].strip()))
        idx.append("| %s | %s | %s | %d | %s | %s |" % (
            q["id"], q["name"], q["intent"], q["hops"], q["scenario"],
            ",".join(q["slots"]) or "-"))
    write(os.path.join(DEPLOY, "queries", "_index.md"), "\n".join(idx) + "\n")

    st = Q.stats()
    print("\n查询 %d 条，多跳 %d 条，最大 %d 跳，场景分布 %s" % (
        st["total"], st["multi_hop"], st["max_hops"], st["by_scenario"]))


if __name__ == "__main__":
    main()