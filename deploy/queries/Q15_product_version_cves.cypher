// Q15 指定产品与版本命中的漏洞
// 版本节点作为桥梁，回答「我这个版本中了哪些洞」。
// 场景 E，3 跳，槽位 product,version

MATCH (p:Product {id:$product})-[:HAS_VERSION]->(ver:Version {value:$version})
MATCH (v:Vulnerability)-[:AFFECTS_VERSION]->(ver)
RETURN v.id AS cve, v.cvss_score AS score, p.display_name AS product
ORDER BY score DESC
LIMIT 10
