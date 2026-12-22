// Q12 漏洞的可利用攻击模式（三跳）
// 漏洞→弱点←攻击模式，三跳得到可利用的攻击手法。
// 场景 F，3 跳，槽位 cve

MATCH (v:Vulnerability {id:$cve})-[:HAS_WEAKNESS]->(w:WeaknessType)<-[:IMPLEMENTS]-(a:AttackPattern)
RETURN DISTINCT w.id AS cwe, a.id AS capec, a.name AS name
ORDER BY cwe, capec
LIMIT 20
