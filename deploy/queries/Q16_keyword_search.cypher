// Q16 漏洞描述关键词检索
// 描述文本包含检索，作为图谱检索的补充通道。
// 场景 E，1 跳，槽位 keyword

MATCH (v:Vulnerability)
WHERE v.description CONTAINS $keyword
RETURN v.id AS cve, v.cvss_score AS score, v.title AS title
ORDER BY score DESC
LIMIT 10
