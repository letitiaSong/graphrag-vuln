# -*- coding: utf-8 -*-
"""可选的大模型润色层（证据约束生成）。

设计前提
--------
GraphRAG 的"生成"在本系统里有两条路径：

1. **证据模板生成**（默认，始终可用）：`answer.py` 用检索到的行逐条组织中文答案，
   每个结论都绑定到具体行与 `〔E1〕` 编号，不引入图谱之外的事实。
2. **大模型润色**（本文件，默认关闭）：把"问题 + 模板答案 + 证据清单"交给
   兼容 OpenAI 接口的模型，只允许它改写措辞，不允许新增事实、数字或引用编号。

为什么要做第 2 条却默认关闭
--------------------------
- 高可信问答场景（场景 E）首要是**可复现、可审计**：同一问题同一数据必须给出同一答案。
  模板生成满足这一点；大模型每次措辞不同，只能作为"表达层"增强。
- 交付环境没有外网与 API Key，若默认开启会让系统在他人机器上直接不可用。

因此：默认关闭，配置后开启；**任何异常、超时、引用不一致都会静默回退到模板答案**，
保证"开不开大模型，答案的事实部分完全一致"。
"""
import json
import os
import re
import urllib.error
import urllib.request

CITE_RE = re.compile(r"〔E(\d+)〕")
NUM_RE = re.compile(r"\d+(?:\.\d+)?")


def enabled():
    v = (os.environ.get("LLM_POLISH") or "").strip().lower()
    return v not in ("", "0", "false", "no", "off")


def config():
    return {
        "base": (os.environ.get("LLM_API_BASE") or "").strip().rstrip("/"),
        "key": (os.environ.get("LLM_API_KEY") or "").strip(),
        "model": (os.environ.get("LLM_MODEL") or "gpt-4o-mini").strip(),
        "timeout": float(os.environ.get("LLM_TIMEOUT") or "12"),
    }


SYSTEM = (
    "你是网络安全漏洞分析助手，任务是把已经由知识图谱检索得到的中文答案改写得更通顺、更专业。\n"
    "硬性约束：\n"
    "1. 只能使用我给出的答案与证据中的事实，绝对不得补充任何新的事实、数字、编号、厂商或产品名；\n"
    "2. 必须保留原有的〔E1〕〔E2〕等引用编号，不得删除、增加或改变其位置对应关系；\n"
    "3. 必须保留所有数字与单位（漏洞条数、CVSS 分值、版本号、跳数等），不得四舍五入或改写；\n"
    "4. 不得输出 Markdown 标题、表格或代码块，保持与原文相同的纯文本分段；\n"
    "5. 若原文包含「无法回答」「检索不到」等结论，必须原样保留该结论。\n"
    "只输出改写后的正文，不要解释你做了什么。"
)


def _cites(text):
    return sorted(set(CITE_RE.findall(text or "")))


def _numbers(text):
    return set(NUM_RE.findall(text or ""))


def _evidence_text(evidence, limit=12):
    out = []
    for e in (evidence or [])[:limit]:
        claim = (e.get("claim") or "").strip()
        row = e.get("row")
        extra = ""
        if isinstance(row, dict):
            parts = []
            for k in ("cve", "cwe", "capec", "name", "n", "level", "vendor", "product"):
                if row.get(k) not in (None, ""):
                    parts.append("%s=%s" % (k, row[k]))
            if parts:
                extra = "（对应行：" + "，".join(parts[:6]) + "）"
        out.append("- %s%s" % (claim, extra))
    return "\n".join(out)


def polish(question, answer, evidence, headline=""):
    """返回 (最终答案, 诊断信息)。任何异常都回退到原答案。"""
    diag = {"used": False, "reason": "disabled", "model": None}
    if not enabled():
        return answer, diag

    cfg = config()
    diag["model"] = cfg["model"]
    if not cfg["base"]:
        diag["reason"] = "no_api_base"
        return answer, diag

    user = ("用户问题：%s\n\n结论句：%s\n\n待改写的答案：\n%s\n\n可用证据：\n%s"
            % (question, headline or "", answer, _evidence_text(evidence)))

    payload = {
        "model": cfg["model"],
        "temperature": 0.2,
        "messages": [{"role": "system", "content": SYSTEM},
                     {"role": "user", "content": user}],
    }
    headers = {"Content-Type": "application/json"}
    if cfg["key"]:
        headers["Authorization"] = "Bearer " + cfg["key"]

    url = cfg["base"] + ("/chat/completions" if cfg["base"].endswith("/v1")
                         else "/v1/chat/completions")
    try:
        req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"),
                                     headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=cfg["timeout"]) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        text = (data["choices"][0]["message"]["content"] or "").strip()
    except urllib.error.HTTPError as e:
        diag["reason"] = "http_%s" % e.code
        return answer, diag
    except Exception as e:                          # 网络/解析/结构异常一律回退
        diag["reason"] = "error:%s" % type(e).__name__
        return answer, diag

    if len(text) < 10:
        diag["reason"] = "too_short"
        return answer, diag
    if _cites(text) != _cites(answer):
        diag["reason"] = "cite_mismatch"
        return answer, diag
    if not _numbers(answer) <= _numbers(text):
        diag["reason"] = "number_lost"
        return answer, diag
    ratio = len(text) / float(max(1, len(answer)))
    if ratio < 0.5 or ratio > 2.0:
        diag["reason"] = "length_ratio_%.2f" % ratio
        return answer, diag

    diag["used"] = True
    diag["reason"] = "ok"
    return text, diag