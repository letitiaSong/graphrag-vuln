// Q23 厂商弱点画像（关联视图）
// 厂商 -> 产品 -> 漏洞 -> 弱点四跳聚合，工作台关联视图的核心卡片。
// 场景 C,F，4 跳，槽位 vendor

MATCH (ve:Vendor {id:$vendor})<-[:BELONGS_TO]-(p:Product)<-[:AFFECTS]-(v:Vulnerability)-[:HAS_WEAKNESS]->(w:WeaknessType)
RETURN w.id AS cwe, w.name_zh AS name_zh, w.name AS name, count(DISTINCT v) AS n
ORDER BY n DESC
LIMIT 10
