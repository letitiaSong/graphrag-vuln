// Q13 两个厂商共有的弱点（关联分析）
// 四跳对称匹配，找出两个厂商共同暴露的弱点家族。
// 场景 F，4 跳，槽位 vendor_a,vendor_b

MATCH (va:Vendor {id:$vendor_a})<-[:BELONGS_TO]-(pa:Product)<-[:AFFECTS]-(v:Vulnerability)
      -[:HAS_WEAKNESS]->(w:WeaknessType)<-[:HAS_WEAKNESS]-(v2:Vulnerability)
      -[:AFFECTS]->(pb:Product)-[:BELONGS_TO]->(vb:Vendor {id:$vendor_b})
RETURN w.id AS cwe, w.name_zh AS name_zh,
       count(DISTINCT v) AS n_a, count(DISTINCT v2) AS n_b
ORDER BY n_a + n_b DESC
LIMIT 10
