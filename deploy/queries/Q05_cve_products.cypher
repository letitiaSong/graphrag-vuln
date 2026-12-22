// Q05 漏洞受影响产品清单
// 两跳取出漏洞→产品→厂商，回答「影响哪些产品」。
// 场景 E，2 跳，槽位 cve

MATCH (v:Vulnerability {id:$cve})-[:AFFECTS]->(p:Product)-[:BELONGS_TO]->(ve:Vendor)
RETURN ve.id AS vendor, p.id AS product, p.display_name AS product_name
ORDER BY vendor, product
