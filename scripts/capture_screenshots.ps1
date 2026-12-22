# 批量重抓 8 张系统截图（每张独立 profile，避免 Edge 单例管道冲突）
$edge = "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
$out = "E:\工作\graphrag-vuln\screenshots"
$pages = @(
  @{ n = "01_系统首页";           u = "http://127.0.0.1:8010/"; b = 12000 },
  @{ n = "02_严重程度分布问答";   u = "http://127.0.0.1:8010/?q=%E4%B8%A5%E9%87%8D%E7%A8%8B%E5%BA%A6%E5%88%86%E5%B8%83%E6%98%AF%E4%BB%80%E4%B9%88%E6%A0%B7%E7%9A%84"; b = 14000 },
  @{ n = "03_漏洞子图关联视图";   u = "http://127.0.0.1:8010/?q=CVE-2024-0182%20%E5%8F%AF%E4%BB%A5%E9%80%9A%E8%BF%87%E5%93%AA%E4%BA%9B%E6%94%BB%E5%87%BB%E6%A8%A1%E5%BC%8F%E5%88%A9%E7%94%A8&cve=CVE-2024-0182&tab=graph"; b = 18000 },
  @{ n = "04_证据溯源面板";       u = "http://127.0.0.1:8010/?q=CVE-2024-0182%20%E7%9A%84%E8%AF%81%E6%8D%AE&cve=CVE-2024-0182&tab=evidence"; b = 16000 },
  @{ n = "05_检索轨迹与Cypher";   u = "http://127.0.0.1:8010/?q=cisco%20%E6%9C%89%E5%93%AA%E4%BA%9B%E9%AB%98%E5%8D%B1%E6%BC%8F%E6%B4%9E&tab=trace"; b = 16000 },
  @{ n = "06_多轮对话工作台";     u = "http://127.0.0.1:8010/?demo=multi"; b = 30000 },
  @{ n = "07_拒答与边界提示";     u = "http://127.0.0.1:8010/?q=%E4%BB%8A%E5%A4%A9%E5%A4%A9%E6%B0%94%E6%80%8E%E4%B9%88%E6%A0%B7"; b = 12000 },
  @{ n = "08_最短路径关联分析";   u = "http://127.0.0.1:8010/?q=cisco%20%E5%92%8C%20dell%20%E4%B9%8B%E9%97%B4%E7%9A%84%E6%9C%80%E7%9F%AD%E8%B7%AF%E5%BE%84&tab=trace"; b = 18000 }
)

$i = 40
foreach ($p in $pages) {
  $i++
  Get-Process msedge -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
  Start-Sleep -Seconds 1
  $f = Join-Path $out ($p.n + ".png")
  if (Test-Path $f) { Remove-Item $f -Force }
  & $edge --headless=new --disable-gpu --no-sandbox --hide-scrollbars --disable-crash-reporter `
    --no-first-run --disable-extensions --window-size=1600,1000 `
    --user-data-dir="E:\工作\_edgeprof3\p$i" --virtual-time-budget=$($p.b) `
    --screenshot="$f" $p.u 2>$null | Out-Null
  if (Test-Path $f) { "OK   {0}  {1:N0} KB" -f $p.n, ((Get-Item $f).Length / 1kb) }
  else { "FAIL " + $p.n }
}
Get-Process msedge -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
"---- 目录清单 ----"
Get-ChildItem $out -Filter *.png | Sort-Object Name | ForEach-Object { "{0}  {1:N0} KB" -f $_.Name, ($_.Length / 1kb) }