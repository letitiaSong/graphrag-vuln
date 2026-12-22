// Q08 厂商产品线及其漏洞规模
// 三跳聚合：厂商→产品→漏洞，得到产品风险排行。
// 场景 E，3 跳，槽位 vendor

MATCH (ve:Vendor {id:$vendor})<-[:BELONGS_TO]-(p:Product)<-[:AFFECTS]-(v:Vulnerability)
RETURN p.id AS product, p.display_name AS product_name, count(v) AS n
ORDER BY n DESC
LIMIT 10
