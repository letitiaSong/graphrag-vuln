// Q17 情报来源域名分布
// 统计引用来源域名，用于评估证据可信度分层。
// 场景 E，2 跳，槽位 无

MATCH (v:Vulnerability)-[:REFERENCES]->(r:Reference)
RETURN r.domain AS domain, count(DISTINCT v) AS n
ORDER BY n DESC
LIMIT 10
