// Q19 漏洞证据链一次性取全
// 取漏洞的原始引用链接，作为可溯源证据。
// 场景 E，3 跳，槽位 cve

MATCH (v:Vulnerability {id:$cve})-[:REFERENCES]->(r:Reference)
RETURN r.domain AS domain, r.url AS url, r.tags AS tags
ORDER BY domain
LIMIT 12
