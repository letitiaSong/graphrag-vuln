#!/usr/bin/env bash
# =============================================================================
# 漏洞知识图谱 —— TuGraph 建库与导入脚本
#
# 前置条件：
#   1) 已安装 TuGraph（推荐 Docker 方式，镜像 tugraph/tugraph-runtime-centos7）
#   2) 本脚本与 deploy/、data/processed/ 位于同一项目根目录下
#   3) TuGraph 服务已启动，默认 http://127.0.0.1:7070（账号 admin / 密码 73@TuGraph）
#
# 用法：
#   bash deploy/import_tugraph.sh              # 建库 + 导入 + 校验
#   bash deploy/import_tugraph.sh --verify     # 只做校验，不导入
# =============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DATA="$ROOT/data/processed"
DEPLOY="$ROOT/deploy"
GRAPH="vuln_kg"

TUGRAPH_URL="${TUGRAPH_URL:-http://127.0.0.1:7070}"
TUGRAPH_USER="${TUGRAPH_USER:-admin}"
TUGRAPH_PASSWORD="${TUGRAPH_PASSWORD:-73@TuGraph}"

# lgraph_import 一般位于 TuGraph 安装目录的 bin 下；容器内为 /usr/local/bin/lgraph_import
LG_IMPORT="${LG_IMPORT:-lgraph_import}"

echo "== 1. 检查数据 =="
for f in "$DATA"/vertices/*.csv "$DATA"/edges/*.csv; do
  [ -f "$f" ] || { echo "缺少数据文件：$f"; exit 1; }
done
echo "   顶点文件 $(ls "$DATA"/vertices/*.csv | wc -l) 个，边文件 $(ls "$DATA"/edges/*.csv | wc -l) 个"

echo "== 2. 创建图（schema 来自 deploy/tugraph_schema.json） =="
# 说明：lgraph_import 的 -c 配置里已经内嵌完整 schema，
#       若目标图已存在会报错，属正常现象（--overwrite 0 表示不覆盖）。
if [ "${1:-}" != "--verify" ]; then
  "$LG_IMPORT" \
    --dir "$DATA" \
    -c "$DEPLOY/import_tugraph.json" \
    -g "$GRAPH" \
    --overwrite 0 \
    --verbose 1
  echo "   导入完成"
fi

echo "== 3. 校验节点 / 边规模 =="
cypher() {
  curl -s -u "$TUGRAPH_USER:$TUGRAPH_PASSWORD" \
    -H "Content-Type: application/json" \
    -d "{\"query\":\"$1\",\"graph\":\"$GRAPH\"}" \
    "$TUGRAPH_URL/cypher"
}

echo "-- 各顶点 label 计数 --"
for lbl in Vulnerability Vendor Product Version WeaknessType AttackPattern Reference Severity; do
  printf '   %-14s ' "$lbl"
  cypher "MATCH (n:$lbl) RETURN count(n) AS n"
  echo
done

echo "-- 各边 label 计数 --"
for e in AFFECTS AFFECTS_VERSION BELONGS_TO HAS_VERSION HAS_SEVERITY HAS_WEAKNESS REFERENCES IMPLEMENTS CHILD_OF CAN_PRECEDE PEER_OF CAN_ALSO_BE REQUIRES STARTS_WITH; do
  printf '   %-16s ' "$e"
  cypher "MATCH ()-[r:$e]->() RETURN count(r) AS n"
  echo
done

echo "== 4. 抽查一条查询 =="
cypher "MATCH (v:Vulnerability {id:'CVE-2024-0182'})-[:HAS_WEAKNESS]->(w:WeaknessType) RETURN w.id AS cwe, w.name_zh AS name"

echo
echo "完成。在浏览器打开 http://127.0.0.1:7070 可查看图谱（TuGraph Browser）。"
echo "查询语句见 deploy/queries/*.cypher，共 $(ls "$DEPLOY"/queries/*.cypher | wc -l) 条。"