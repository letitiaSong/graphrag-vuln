// Q10 某类弱点的漏洞样本
// 按弱点类型反查漏洞，按评分降序。
// 场景 E，2 跳，槽位 cwe

MATCH (v:Vulnerability)-[:HAS_WEAKNESS]->(w:WeaknessType {id:$cwe})
RETURN v.id AS cve, v.cvss_score AS score, v.title AS title
ORDER BY score DESC
LIMIT 10
