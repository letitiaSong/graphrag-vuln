// Q06 漏洞弱点的分类学祖先链
// 列出漏洞直接关联的弱点及其在 CWE 层次中的深度。
// 场景 E，4 跳，槽位 cve

MATCH (v:Vulnerability {id:$cve})-[:HAS_WEAKNESS]->(w:WeaknessType)
RETURN w.id AS cwe, w.name AS name, w.name_zh AS name_zh, w.abstraction AS abstraction,
       w.depth AS depth
ORDER BY depth DESC
