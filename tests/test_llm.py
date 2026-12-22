# -*- coding: utf-8 -*-
"""大模型润色层的约束校验（不需要外网，用本地桩服务模拟 OpenAI 兼容接口）。

覆盖 5 种情形：
  1. 未开启        → 原样返回
  2. 正常润色      → 采用，引用与数字完整
  3. 丢失引用      → 回退（cite_mismatch）
  4. 新增数字      → 回退（number_lost）
  5. 服务不可达    → 回退（error:*）

运行：python tests/test_llm.py
"""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "src"))

from rag import llm as L                                    # noqa: E402

ANSWER = ("图谱中 2024 年上半年 HIGH/CRITICAL 漏洞共 2000 条。\n\n"
          "· HIGH 1459 条，占 73.0% 〔E1〕\n"
          "· CRITICAL 541 条，占 27.1% 〔E2〕")
EVID = [{"idx": 1, "claim": "HIGH 1459 条", "row": {"level": "HIGH", "n": 1459}},
        {"idx": 2, "claim": "CRITICAL 541 条", "row": {"level": "CRITICAL", "n": 541}}]


class Stub(BaseHTTPRequestHandler):
    reply = ""
    status = 200

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        body = json.dumps({"choices": [{"message": {"content": Stub.reply}}]}).encode("utf-8")
        self.send_response(Stub.status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def serve(port=0):
    srv = ThreadingHTTPServer(("127.0.0.1", port), Stub)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def case(name, reply, expect_used, expect_reason, status=200, base=None, env_off=False):
    Stub.reply, Stub.status = reply, status
    if env_off:
        os.environ["LLM_POLISH"] = "0"
    else:
        os.environ["LLM_POLISH"] = "1"
    if base is not None:
        os.environ["LLM_API_BASE"] = base
    text, diag = L.polish("严重程度分布", ANSWER, EVID, "严重程度分布")
    ok = (diag["used"] == expect_used)
    if expect_reason != "*":
        ok = ok and (diag["reason"] == expect_reason or diag["reason"].startswith(expect_reason))
    print("%-6s %-14s used=%-5s reason=%-18s %s"
          % ("PASS" if ok else "FAIL", name, diag["used"], diag["reason"],
             "" if ok else ("期望 used=%s reason=%s" % (expect_used, expect_reason))))
    return ok


def main():
    srv, port = serve()
    base = "http://127.0.0.1:%d/v1" % port
    good = ("截至 2024 年上半年，CVSS 定级为 HIGH/CRITICAL 的漏洞共 2000 条。\n\n"
            "· HIGH 1459 条，占比 73.0% 〔E1〕\n"
            "· CRITICAL 541 条，占比 27.1% 〔E2〕")
    results = [
        case("关闭", good, False, "disabled", base=base, env_off=True),
        case("正常润色", good, True, "ok", base=base),
        case("丢引用", "共 2000 条，HIGH 1459 条，CRITICAL 541 条。", False,
             "cite_mismatch", base=base),
        case("改数字", good.replace("1459", "4300"), False, "number_lost", base=base),
        case("服务500", good, False, "http_500", status=500, base=base),
        case("不可达", good, False, "error:", base="http://127.0.0.1:9/v1"),
        case("无base", good, False, "no_api_base", base=""),
    ]
    os.environ.pop("LLM_POLISH", None)
    os.environ.pop("LLM_API_BASE", None)
    srv.shutdown()
    print("\n%d/%d 通过" % (sum(results), len(results)))
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())