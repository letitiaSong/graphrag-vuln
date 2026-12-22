// Q20 漏洞披露时间趋势
// 按月统计披露量，观察风险节律。
// 场景 E,C，1 跳，槽位 无

MATCH (v:Vulnerability)
RETURN substring(v.published, 0, 7) AS month, count(v) AS n
ORDER BY month
