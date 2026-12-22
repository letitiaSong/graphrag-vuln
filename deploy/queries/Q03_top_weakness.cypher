// Q03 高频弱点类型排行
// 统计每个弱点类型关联的漏洞数，识别最普遍的缺陷族。
// 场景 E，2 跳，槽位 无

MATCH (v:Vulnerability)-[:HAS_WEAKNESS]->(w:WeaknessType)
RETURN w.id AS cwe, w.name_zh AS name_zh, w.name AS name, count(v) AS n
ORDER BY n DESC
LIMIT 10
