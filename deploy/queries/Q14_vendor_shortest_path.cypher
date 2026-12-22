// Q14 两个厂商之间的最短关联路径
// 只沿业务关系走的六跳最短路径（排除版本与严重度这类泛化枢纽），衡量厂商间的真实关联链。
// 场景 F，6 跳，槽位 vendor_a,vendor_b

MATCH p=shortestPath((a:Vendor {id:$vendor_a})-
      [:BELONGS_TO|:AFFECTS|:HAS_WEAKNESS|:IMPLEMENTS|:CHILD_OF|:CAN_PRECEDE|:PEER_OF|:REQUIRES|:CAN_ALSO_BE*..6]-
      (b:Vendor {id:$vendor_b}))
RETURN length(p) AS hops, nodes(p) AS chain
LIMIT 1
