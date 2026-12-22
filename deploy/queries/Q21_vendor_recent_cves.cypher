// Q21 厂商近期漏洞时间线（工作台上下文卡片）
// 多轮对话中的上下文卡片：厂商按月披露节奏，用于「这个厂商最近怎么样」这类追问。
// 场景 C，3 跳，槽位 vendor

MATCH (ve:Vendor {id:$vendor})<-[:BELONGS_TO]-(p:Product)<-[:AFFECTS]-(v:Vulnerability)
RETURN substring(v.published, 0, 7) AS month, count(DISTINCT v) AS n
ORDER BY month
