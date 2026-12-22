# 查询语句清单（23 条）

| 编号 | 名称 | 意图 | 跳数 | 场景 | 槽位 |
|---|---|---|---|---|---|
| Q01 | severity_distribution | severity_distribution | 1 | E | - |
| Q02 | attack_vector_distribution | attack_vector_distribution | 1 | E | - |
| Q03 | top_weakness | top_weakness | 2 | E | - |
| Q04 | cve_profile | cve_profile | 2 | E | cve |
| Q05 | cve_products | cve_products | 2 | E | cve |
| Q06 | cve_weakness_chain | cve_weakness_chain | 4 | E | cve |
| Q07 | weakness_ancestors | weakness_ancestors | 5 | F | cwe |
| Q08 | vendor_products | vendor_products | 3 | E | vendor |
| Q09 | vendor_critical_cves | vendor_critical_cves | 2 | E | vendor,min_score |
| Q10 | weakness_cves | weakness_cves | 2 | E | cwe |
| Q11 | weakness_attack_patterns | weakness_attack_patterns | 2 | F | cwe |
| Q12 | cve_attack_patterns | cve_attack_patterns | 3 | F | cve |
| Q13 | vendor_shared_weakness | vendor_shared_weakness | 4 | F | vendor_a,vendor_b |
| Q14 | vendor_shortest_path | vendor_shortest_path | 6 | F | vendor_a,vendor_b |
| Q15 | product_version_cves | product_version_cves | 3 | E | product,version |
| Q16 | keyword_search | keyword_search | 1 | E | keyword |
| Q17 | reference_domains | reference_domains | 2 | E | - |
| Q18 | vendor_degree | vendor_degree | 2 | F | - |
| Q19 | cve_evidence_chain | cve_evidence_chain | 3 | E | cve |
| Q20 | published_trend | published_trend | 1 | E,C | - |
| Q21 | vendor_recent_cves | vendor_recent_cves | 3 | C | vendor |
| Q22 | weakness_children | weakness_children | 1 | C | cwe |
| Q23 | vendor_weakness_profile | vendor_weakness_profile | 4 | C,F | vendor |
