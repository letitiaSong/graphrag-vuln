// Q22 弱点子类下钻（工作台交互）
// 沿 CHILD_OF 反向取子类，支撑「这一类下面还有哪些细分」的下钻式追问。
// 场景 C，1 跳，槽位 cwe

MATCH (c:WeaknessType)-[:CHILD_OF]->(w:WeaknessType {id:$cwe})
RETURN c.id AS child, c.name_zh AS name_zh, c.name AS name, c.n_cve AS n_cve
ORDER BY n_cve DESC
LIMIT 10
