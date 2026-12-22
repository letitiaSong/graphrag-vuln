// Q11 弱点可被哪些攻击模式利用
// CAPEC→CWE 的 IMPLEMENTS 关系，回答「这类缺陷会被怎么打」。
// 场景 F，2 跳，槽位 cwe

MATCH (a:AttackPattern)-[:IMPLEMENTS]->(w:WeaknessType {id:$cwe})
RETURN a.id AS capec, a.name AS name, a.severity AS severity, a.likelihood AS likelihood
ORDER BY capec
LIMIT 12
