# 初始化 git 仓库并提交（本机需已安装 git；推送需 GitHub 凭据）
#
# 用法：
#   powershell -ExecutionPolicy Bypass -File scripts\init_repo.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\init_repo.ps1 -Remote https://github.com/<账号>/graphrag-vuln.git
#
# 说明：-Remote 为空时只做本地 commit，不推送；给出地址时自动 remote add + push。

param(
    [string]$Remote = "",
    [string]$UserName = "vuln-kg",
    [string]$UserEmail = "vuln-kg@users.noreply.github.com"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    throw "未找到 git，请先安装 Git for Windows（https://git-scm.com/download/win）"
}

if (Test-Path ".git") {
    "[跳过] 已存在 .git"
} else {
    git init
    git branch -M main
    "[完成] git init，默认分支 main"
}

git config user.name  $UserName
git config user.email $UserEmail

git add -A
$staged = (git diff --cached --name-only | Measure-Object).Count
"[信息] 暂存文件 $staged 个"

# 已提交过则跳过 commit，避免空提交报错
$hasCommit = $false
try { git rev-parse --verify HEAD *> $null; $hasCommit = $true } catch { $hasCommit = $false }
if ($hasCommit) {
    git commit -m "chore: 更新交付物（17 269 节点 / 37 152 边，13 类关系）"
} else {
    git commit -m "feat: 基于漏洞知识图谱的 GraphRAG 智能问答系统（8 实体/13 关系，17 269 节点/37 152 边）"
}
"[完成] 提交"

if ($Remote -ne "") {
    $exists = $false
    try { git remote get-url origin *> $null; $exists = $true } catch { $exists = $false }
    if ($exists) { git remote set-url origin $Remote } else { git remote add origin $Remote }
    git push -u origin main
    "[完成] 已推送到 $Remote"
} else {
    "[提示] 未指定 -Remote。在 GitHub 新建空仓库 graphrag-vuln 后执行："
    "       git remote add origin https://github.com/<账号>/graphrag-vuln.git"
    "       git push -u origin main"
}

"---- 仓库概况 ----"
git log --oneline -1
"文件数：$((git ls-files | Measure-Object).Count)"
$bytes = (git ls-files | ForEach-Object { (Get-Item $_).Length } | Measure-Object -Sum).Sum
"工作区大小：{0:N1} MB" -f ($bytes / 1MB)