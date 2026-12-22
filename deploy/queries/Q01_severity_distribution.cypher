// Q01 漏洞严重度分布
// 按 CVSS 严重度等级统计漏洞数量，用于整体风险画像。
// 场景 E，1 跳，槽位 无

MATCH (v:Vulnerability)-[:HAS_SEVERITY]->(s:Severity)
RETURN s.id AS level, s.name_zh AS level_zh, count(v) AS n
ORDER BY n DESC
