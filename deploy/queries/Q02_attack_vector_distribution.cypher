// Q02 攻击向量与利用条件分布
// 统计网络/邻接/本地/物理四种攻击向量下的漏洞数与平均分。
// 场景 E，1 跳，槽位 无

MATCH (v:Vulnerability)
WHERE v.attack_vector IS NOT NULL
RETURN v.attack_vector AS av, count(v) AS n, avg(v.cvss_score) AS avg_score
ORDER BY n DESC
