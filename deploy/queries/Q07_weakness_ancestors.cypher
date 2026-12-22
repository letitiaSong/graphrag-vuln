// Q07 弱点向上追溯到父类
// 沿 CHILD_OF 变长遍历，得到弱点的上位分类（多跳）。
// 场景 F，5 跳，槽位 cwe

MATCH p=(w:WeaknessType {id:$cwe})-[:CHILD_OF*1..5]->(root:WeaknessType)
RETURN root.id AS ancestor, root.name_zh AS name_zh, root.name AS name,
       root.abstraction AS abstraction, length(p) AS hops
ORDER BY hops
LIMIT 20
