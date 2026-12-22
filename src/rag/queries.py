# -*- coding: utf-8 -*-
"""查询注册表：Cypher 资产 / Text2Cypher 模板 / 测试用例的唯一来源。

每条查询同时登记：
  id        编号（Q01…），导出为 queries/Q01_xxx.cypher
  intent    意图标签，意图分类器输出该标签后即命中此模板
  slots     需要从问题中抽取的槽位；空表示无参数
  cypher    OpenCypher 语句，本地引擎与 TuGraph 共用
  hops      最大遍历深度（1 表示单跳，>=2 计入多跳查询）
  scenario  业务场景：E=高可信问答 / C=对话式工作台 / F=复杂关联分析
  expect    返回列名，用于答案生成与测试断言
说明：所有语句只使用 TuGraph 同样支持的语法子集（MATCH / WHERE / RETURN /
ORDER BY / LIMIT / 变长关系 / shortestPath / 聚合），不使用 WITH、CASE、UNION。
"""

QUERIES = [
    # ---------------------------------------------------------------- 概览
    dict(id="Q01", name="severity_distribution", title="漏洞严重度分布",
         intent="severity_distribution", slots=[], hops=1, scenario="E",
         cypher="""MATCH (v:Vulnerability)-[:HAS_SEVERITY]->(s:Severity)
RETURN s.id AS level, s.name_zh AS level_zh, count(v) AS n
ORDER BY n DESC""",
         expect=["level", "level_zh", "n"],
         desc="按 CVSS 严重度等级统计漏洞数量，用于整体风险画像。"),

    dict(id="Q02", name="attack_vector_distribution", title="攻击向量与利用条件分布",
         intent="attack_vector_distribution", slots=[], hops=1, scenario="E",
         cypher="""MATCH (v:Vulnerability)
WHERE v.attack_vector IS NOT NULL
RETURN v.attack_vector AS av, count(v) AS n, avg(v.cvss_score) AS avg_score
ORDER BY n DESC""",
         expect=["av", "n", "avg_score"],
         desc="统计网络/邻接/本地/物理四种攻击向量下的漏洞数与平均分。"),

    dict(id="Q03", name="top_weakness", title="高频弱点类型排行",
         intent="top_weakness", slots=[], hops=2, scenario="E",
         cypher="""MATCH (v:Vulnerability)-[:HAS_WEAKNESS]->(w:WeaknessType)
RETURN w.id AS cwe, w.name_zh AS name_zh, w.name AS name, count(v) AS n
ORDER BY n DESC
LIMIT 10""",
         expect=["cwe", "name_zh", "name", "n"],
         desc="统计每个弱点类型关联的漏洞数，识别最普遍的缺陷族。"),

    dict(id="Q04", name="cve_profile", title="单个漏洞全景画像",
         intent="cve_profile", slots=["cve"], hops=2, scenario="E",
         cypher="""MATCH (v:Vulnerability {id:$cve})-[:HAS_SEVERITY]->(s:Severity)
RETURN v.id AS cve, v.title AS title, v.cvss_score AS score, s.id AS level,
       v.attack_vector AS av, v.published AS published, v.n_products AS n_products,
       v.n_references AS n_references""",
         expect=["cve", "title", "score", "level", "av", "published"],
         desc="给定 CVE 编号返回标题、评分、等级、攻击向量与规模指标。"),

    dict(id="Q05", name="cve_products", title="漏洞受影响产品清单",
         intent="cve_products", slots=["cve"], hops=2, scenario="E",
         cypher="""MATCH (v:Vulnerability {id:$cve})-[:AFFECTS]->(p:Product)-[:BELONGS_TO]->(ve:Vendor)
RETURN ve.id AS vendor, p.id AS product, p.display_name AS product_name
ORDER BY vendor, product""",
         expect=["vendor", "product"],
         desc="两跳取出漏洞→产品→厂商，回答「影响哪些产品」。"),

    dict(id="Q06", name="cve_weakness_chain", title="漏洞弱点的分类学祖先链",
         intent="cve_weakness_chain", slots=["cve"], hops=4, scenario="E",
         cypher="""MATCH (v:Vulnerability {id:$cve})-[:HAS_WEAKNESS]->(w:WeaknessType)
RETURN w.id AS cwe, w.name AS name, w.name_zh AS name_zh, w.abstraction AS abstraction,
       w.depth AS depth
ORDER BY depth DESC""",
         expect=["cwe", "name", "abstraction"],
         desc="列出漏洞直接关联的弱点及其在 CWE 层次中的深度。"),

    dict(id="Q07", name="weakness_ancestors", title="弱点向上追溯到父类",
         intent="weakness_ancestors", slots=["cwe"], hops=5, scenario="F",
         cypher="""MATCH p=(w:WeaknessType {id:$cwe})-[:CHILD_OF*1..5]->(root:WeaknessType)
RETURN root.id AS ancestor, root.name_zh AS name_zh, root.name AS name,
       root.abstraction AS abstraction, length(p) AS hops
ORDER BY hops
LIMIT 20""",
         expect=["ancestor", "name_zh", "hops"],
         desc="沿 CHILD_OF 变长遍历，得到弱点的上位分类（多跳）。"),

    dict(id="Q08", name="vendor_products", title="厂商产品线及其漏洞规模",
         intent="vendor_products", slots=["vendor"], hops=3, scenario="E",
         cypher="""MATCH (ve:Vendor {id:$vendor})<-[:BELONGS_TO]-(p:Product)<-[:AFFECTS]-(v:Vulnerability)
RETURN p.id AS product, p.display_name AS product_name, count(v) AS n
ORDER BY n DESC
LIMIT 10""",
         expect=["product", "n"],
         desc="三跳聚合：厂商→产品→漏洞，得到产品风险排行。"),

    dict(id="Q09", name="vendor_critical_cves", title="厂商的高危漏洞清单",
         intent="vendor_critical_cves", slots=["vendor", "min_score"], hops=2, scenario="E",
         cypher="""MATCH (ve:Vendor {id:$vendor})<-[:BELONGS_TO]-(p:Product)<-[:AFFECTS]-(v:Vulnerability)
WHERE v.cvss_score >= $min_score
RETURN v.id AS cve, v.cvss_score AS score, count(DISTINCT p) AS n_products
ORDER BY score DESC
LIMIT 15""",
         expect=["cve", "score", "n_products"],
         desc="给定厂商与分数阈值，返回高危漏洞清单。"),

    dict(id="Q10", name="weakness_cves", title="某类弱点的漏洞样本",
         intent="weakness_cves", slots=["cwe"], hops=2, scenario="E",
         cypher="""MATCH (v:Vulnerability)-[:HAS_WEAKNESS]->(w:WeaknessType {id:$cwe})
RETURN v.id AS cve, v.cvss_score AS score, v.title AS title
ORDER BY score DESC
LIMIT 10""",
         expect=["cve", "score"],
         desc="按弱点类型反查漏洞，按评分降序。"),

    dict(id="Q11", name="weakness_attack_patterns", title="弱点可被哪些攻击模式利用",
         intent="weakness_attack_patterns", slots=["cwe"], hops=2, scenario="F",
         cypher="""MATCH (a:AttackPattern)-[:IMPLEMENTS]->(w:WeaknessType {id:$cwe})
RETURN a.id AS capec, a.name AS name, a.severity AS severity, a.likelihood AS likelihood
ORDER BY capec
LIMIT 12""",
         expect=["capec", "name"],
         desc="CAPEC→CWE 的 IMPLEMENTS 关系，回答「这类缺陷会被怎么打」。"),

    dict(id="Q12", name="cve_attack_patterns", title="漏洞的可利用攻击模式（三跳）",
         intent="cve_attack_patterns", slots=["cve"], hops=3, scenario="F",
         cypher="""MATCH (v:Vulnerability {id:$cve})-[:HAS_WEAKNESS]->(w:WeaknessType)<-[:IMPLEMENTS]-(a:AttackPattern)
RETURN DISTINCT w.id AS cwe, a.id AS capec, a.name AS name
ORDER BY cwe, capec
LIMIT 20""",
         expect=["cwe", "capec"],
         desc="漏洞→弱点←攻击模式，三跳得到可利用的攻击手法。"),

    dict(id="Q13", name="vendor_shared_weakness", title="两个厂商共有的弱点（关联分析）",
         intent="vendor_shared_weakness", slots=["vendor_a", "vendor_b"], hops=4, scenario="F",
         cypher="""MATCH (va:Vendor {id:$vendor_a})<-[:BELONGS_TO]-(pa:Product)<-[:AFFECTS]-(v:Vulnerability)
      -[:HAS_WEAKNESS]->(w:WeaknessType)<-[:HAS_WEAKNESS]-(v2:Vulnerability)
      -[:AFFECTS]->(pb:Product)-[:BELONGS_TO]->(vb:Vendor {id:$vendor_b})
RETURN w.id AS cwe, w.name_zh AS name_zh,
       count(DISTINCT v) AS n_a, count(DISTINCT v2) AS n_b
ORDER BY n_a + n_b DESC
LIMIT 10""",
         expect=["cwe", "n_a", "n_b"],
         desc="四跳对称匹配，找出两个厂商共同暴露的弱点家族。"),

    dict(id="Q14", name="vendor_shortest_path", title="两个厂商之间的最短关联路径",
         intent="vendor_shortest_path", slots=["vendor_a", "vendor_b"], hops=6, scenario="F",
         cypher="""MATCH p=shortestPath((a:Vendor {id:$vendor_a})-
      [:BELONGS_TO|:AFFECTS|:HAS_WEAKNESS|:IMPLEMENTS|:CHILD_OF|:CAN_PRECEDE|:PEER_OF|:REQUIRES|:CAN_ALSO_BE*..6]-
      (b:Vendor {id:$vendor_b}))
RETURN length(p) AS hops, nodes(p) AS chain
LIMIT 1""",
         expect=["hops", "chain"],
         desc="只沿业务关系走的六跳最短路径（排除版本与严重度这类泛化枢纽），衡量厂商间的真实关联链。"),

    dict(id="Q15", name="product_version_cves", title="指定产品与版本命中的漏洞",
         intent="product_version_cves", slots=["product", "version"], hops=3, scenario="E",
         cypher="""MATCH (p:Product {id:$product})-[:HAS_VERSION]->(ver:Version {value:$version})
MATCH (v:Vulnerability)-[:AFFECTS_VERSION]->(ver)
RETURN v.id AS cve, v.cvss_score AS score, p.display_name AS product
ORDER BY score DESC
LIMIT 10""",
         expect=["cve", "score"],
         desc="版本节点作为桥梁，回答「我这个版本中了哪些洞」。"),

    dict(id="Q16", name="keyword_search", title="漏洞描述关键词检索",
         intent="keyword_search", slots=["keyword"], hops=1, scenario="E",
         cypher="""MATCH (v:Vulnerability)
WHERE v.description CONTAINS $keyword
RETURN v.id AS cve, v.cvss_score AS score, v.title AS title
ORDER BY score DESC
LIMIT 10""",
         expect=["cve", "score"],
         desc="描述文本包含检索，作为图谱检索的补充通道。"),

    dict(id="Q17", name="reference_domains", title="情报来源域名分布",
         intent="reference_domains", slots=[], hops=2, scenario="E",
         cypher="""MATCH (v:Vulnerability)-[:REFERENCES]->(r:Reference)
RETURN r.domain AS domain, count(DISTINCT v) AS n
ORDER BY n DESC
LIMIT 10""",
         expect=["domain", "n"],
         desc="统计引用来源域名，用于评估证据可信度分层。"),

    dict(id="Q18", name="vendor_degree", title="厂商关联度排行（度中心性）",
         intent="vendor_degree", slots=[], hops=2, scenario="F",
         cypher="""MATCH (ve:Vendor)<-[:BELONGS_TO]-(p:Product)<-[:AFFECTS]-(v:Vulnerability)
RETURN ve.id AS vendor, count(DISTINCT p) AS products, count(DISTINCT v) AS cves
ORDER BY cves DESC
LIMIT 10""",
         expect=["vendor", "products", "cves"],
         desc="厂商的出度规模排行，识别高风险供应方。"),

    dict(id="Q19", name="cve_evidence_chain", title="漏洞证据链一次性取全",
         intent="cve_evidence_chain", slots=["cve"], hops=3, scenario="E",
         cypher="""MATCH (v:Vulnerability {id:$cve})-[:REFERENCES]->(r:Reference)
RETURN r.domain AS domain, r.url AS url, r.tags AS tags
ORDER BY domain
LIMIT 12""",
         expect=["domain", "url"],
         desc="取漏洞的原始引用链接，作为可溯源证据。"),

    dict(id="Q20", name="published_trend", title="漏洞披露时间趋势",
         intent="published_trend", slots=[], hops=1, scenario="E,C",
         cypher="""MATCH (v:Vulnerability)
RETURN substring(v.published, 0, 7) AS month, count(v) AS n
ORDER BY month""",
         expect=["month", "n"],
         desc="按月统计披露量，观察风险节律。"),

    # ------------------------- 场景 C：对话式智能工作台专用 -------------------------
    dict(id="Q21", name="vendor_recent_cves", title="厂商近期漏洞时间线（工作台上下文卡片）",
         intent="vendor_recent_cves", slots=["vendor"], hops=3, scenario="C",
         cypher="""MATCH (ve:Vendor {id:$vendor})<-[:BELONGS_TO]-(p:Product)<-[:AFFECTS]-(v:Vulnerability)
RETURN substring(v.published, 0, 7) AS month, count(DISTINCT v) AS n
ORDER BY month""",
         expect=["month", "n"],
         desc="多轮对话中的上下文卡片：厂商按月披露节奏，用于「这个厂商最近怎么样」这类追问。"),

    dict(id="Q22", name="weakness_children", title="弱点子类下钻（工作台交互）",
         intent="weakness_children", slots=["cwe"], hops=1, scenario="C",
         cypher="""MATCH (c:WeaknessType)-[:CHILD_OF]->(w:WeaknessType {id:$cwe})
RETURN c.id AS child, c.name_zh AS name_zh, c.name AS name, c.n_cve AS n_cve
ORDER BY n_cve DESC
LIMIT 10""",
         expect=["child", "name_zh", "n_cve"],
         desc="沿 CHILD_OF 反向取子类，支撑「这一类下面还有哪些细分」的下钻式追问。"),

    dict(id="Q23", name="vendor_weakness_profile", title="厂商弱点画像（关联视图）",
         intent="vendor_weakness_profile", slots=["vendor"], hops=4, scenario="C,F",
         cypher="""MATCH (ve:Vendor {id:$vendor})<-[:BELONGS_TO]-(p:Product)<-[:AFFECTS]-(v:Vulnerability)-[:HAS_WEAKNESS]->(w:WeaknessType)
RETURN w.id AS cwe, w.name_zh AS name_zh, w.name AS name, count(DISTINCT v) AS n
ORDER BY n DESC
LIMIT 10""",
         expect=["cwe", "name_zh", "n"],
         desc="厂商 -> 产品 -> 漏洞 -> 弱点四跳聚合，工作台关联视图的核心卡片。"),
]

BY_INTENT = {q["intent"]: q for q in QUERIES}
BY_ID = {q["id"]: q for q in QUERIES}


def stats():
    """返回查询集规模指标，用于报告与测试。"""
    def in_scn(q, s):
        return s in [x.strip() for x in q["scenario"].split(",")]

    return {
        "total": len(QUERIES),
        "multi_hop": sum(1 for q in QUERIES if q["hops"] >= 2),
        "max_hops": max(q["hops"] for q in QUERIES),
        "by_scenario": {s: sum(1 for q in QUERIES if in_scn(q, s)) for s in ("E", "C", "F")},
        "slots": sorted({s for q in QUERIES for s in q["slots"]}),
    }