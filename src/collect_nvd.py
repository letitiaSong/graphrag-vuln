# -*- coding: utf-8 -*-
"""从 NVD CVE API 2.0 采集 2024 上半年 HIGH / CRITICAL 漏洞记录。

NVD 限制：单次查询 pubStartDate~pubEndDate 跨度不超过 120 天，故按 100 天切片。
支持断点续传：已存在且非空的页文件会直接复用。
"""
import json
import os
import time
import urllib.parse
import urllib.request

ROOT = r"E:\工作\graphrag-vuln"
RAW = os.path.join(ROOT, "data", "raw", "nvd")
os.makedirs(RAW, exist_ok=True)
BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PER = 2000
# 100 天一片，覆盖 2024-01-01 ~ 2024-06-30
WINDOWS = [
    ("w1", "2024-01-01T00:00:00.000", "2024-04-09T23:59:59.999"),
    ("w2", "2024-04-10T00:00:00.000", "2024-06-30T23:59:59.999"),
]
SEVS = ("CRITICAL", "HIGH")
LOG = []


def log(m):
    print(m, flush=True)
    LOG.append(m)


def fetch(params, tries=8):
    url = BASE + "?" + urllib.parse.urlencode(params)
    last = None
    for i in range(tries):
        try:
            req = urllib.request.Request(url, headers={
                "User-Agent": "Mozilla/5.0 (academic-coursework)",
                "Accept": "application/json",
            })
            with urllib.request.urlopen(req, timeout=240) as r:
                return json.loads(r.read().decode("utf-8"))
        except Exception as e:
            last = e
            wait = 7 * (i + 1)
            log("  retry %d/%d in %ss: %r" % (i + 1, tries, wait, e))
            time.sleep(wait)
    raise RuntimeError("fetch failed: %r" % (last,))


def collect(sev, tag, start_date, end_date):
    page, start, total, got = 1, 0, None, 0  # NVD 2.0 的 startIndex 为 0 基
    while True:
        path = os.path.join(RAW, "%s_%s_p%02d.json" % (sev.lower(), tag, page))
        if os.path.exists(path) and os.path.getsize(path) > 200:
            data = json.load(open(path, encoding="utf-8"))
            log("[%s/%s] p%d cached (%d)" % (sev, tag, page, len(data.get("vulnerabilities", []))))
        else:
            log("[%s/%s] GET p%d startIndex=%d" % (sev, tag, page, start))
            data = fetch({"pubStartDate": start_date, "pubEndDate": end_date,
                          "cvssV3Severity": sev, "resultsPerPage": PER, "startIndex": start})
            json.dump(data, open(path, "w", encoding="utf-8"), ensure_ascii=False)
            time.sleep(6.5)
        if total is None:
            total = data.get("totalResults", 0)
            log("[%s/%s] totalResults=%s" % (sev, tag, total))
        n = len(data.get("vulnerabilities", []))
        got += n
        if n == 0 or got >= total:
            break
        page += 1
        start = got
    log("[%s/%s] done %d / %s" % (sev, tag, got, total))
    return got, total


if __name__ == "__main__":
    summary = {}
    for sev in SEVS:
        for tag, s, e in WINDOWS:
            g, t = collect(sev, tag, s, e)
            summary["%s_%s" % (sev, tag)] = {"collected": g, "totalResults": t}
    json.dump(summary, open(os.path.join(ROOT, "_build", "collect_summary.json"), "w", encoding="utf-8"),
              ensure_ascii=False, indent=2)
    open(os.path.join(ROOT, "_build", "collect_log.txt"), "w", encoding="utf-8").write("\n".join(LOG))
    print("ALL DONE", json.dumps(summary, ensure_ascii=False))