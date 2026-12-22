// Q09 厂商的高危漏洞清单
// 给定厂商与分数阈值，返回高危漏洞清单。
// 场景 E，2 跳，槽位 vendor,min_score

MATCH (ve:Vendor {id:$vendor})<-[:BELONGS_TO]-(p:Product)<-[:AFFECTS]-(v:Vulnerability)
WHERE v.cvss_score >= $min_score
RETURN v.id AS cve, v.cvss_score AS score, count(DISTINCT p) AS n_products
ORDER BY score DESC
LIMIT 15
