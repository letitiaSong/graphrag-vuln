// Q18 厂商关联度排行（度中心性）
// 厂商的出度规模排行，识别高风险供应方。
// 场景 F，2 跳，槽位 无

MATCH (ve:Vendor)<-[:BELONGS_TO]-(p:Product)<-[:AFFECTS]-(v:Vulnerability)
RETURN ve.id AS vendor, count(DISTINCT p) AS products, count(DISTINCT v) AS cves
ORDER BY cves DESC
LIMIT 10
