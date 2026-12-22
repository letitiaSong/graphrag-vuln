// Q04 单个漏洞全景画像
// 给定 CVE 编号返回标题、评分、等级、攻击向量与规模指标。
// 场景 E，2 跳，槽位 cve

MATCH (v:Vulnerability {id:$cve})-[:HAS_SEVERITY]->(s:Severity)
RETURN v.id AS cve, v.title AS title, v.cvss_score AS score, s.id AS level,
       v.attack_vector AS av, v.published AS published, v.n_products AS n_products,
       v.n_references AS n_references
