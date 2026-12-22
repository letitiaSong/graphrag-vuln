# 漏洞知识图谱 GraphRAG 问答系统 —— 一键启动（Windows / PowerShell）
#
#   .\run_server.ps1              默认 127.0.0.1:8010
#   .\run_server.ps1 -Port 9000   指定端口
#
# 若提示"禁止运行脚本"，用：
#   powershell -ExecutionPolicy Bypass -File .\run_server.ps1
param(
    [string]$HostAddr = "127.0.0.1",
    [int]$Port = 8010,
    [string]$Python = ""
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Src = Join-Path $Root "src"

if (-not $Python) {
    $Python = (Get-Command python -ErrorAction SilentlyContinue).Source
}
if (-not $Python) {
    throw "未找到 python，请先安装 Python 3.10+ 或显式传入 -Python <路径>"
}

# 依赖自检
& $Python -c "import fastapi, uvicorn" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "[提示] 缺少依赖，正在安装 requirements.txt ..." -ForegroundColor Yellow
    & $Python -m pip install -r (Join-Path $Root "requirements.txt")
    if ($LASTEXITCODE -ne 0) { throw "依赖安装失败" }
}

# 图谱数据自检（processed CSV 是最小运行集）
$vp = Join-Path $Root "data\processed\vertices"
if (-not (Test-Path $vp)) {
    Write-Host "[提示] 未找到 data\processed，正在从 data\raw 重建图谱 ..." -ForegroundColor Yellow
    & $Python (Join-Path $Src "kg\build_kg.py")
    if ($LASTEXITCODE -ne 0) { throw "图谱构建失败" }
}

$env:PYTHONIOENCODING = "utf-8"
Write-Host "启动服务：http://${HostAddr}:${Port}/" -ForegroundColor Green
Set-Location $Src
& $Python -m uvicorn api.app:app --host $HostAddr --port $Port