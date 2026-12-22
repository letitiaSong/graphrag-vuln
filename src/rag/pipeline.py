# -*- coding: utf-8 -*-
"""GraphRAG 主流程：问题理解 → 图谱检索 → 证据组织 → 回答（含拒答与多轮上下文）。

每次调用都会返回检索轨迹（意图、Cypher、参数、命中行、耗时），
前端据此展示"可溯源"的证据链，而不是只给一段不可核验的文字。
"""
import re
import time

from graph.base import get_backend
from . import answer as A
from . import llm as L
from . import queries as Q
from . import understanding as U
from .link import link

SUGGESTIONS = [
    "严重程度分布是什么样的",
    "CVE-2024-0182 影响哪些产品",
    "CVE-2024-0182 对应哪些攻击模式",
    "CWE-89 关联的漏洞有哪些",
    "CWE-89 可以上溯到哪些父类弱点",
    "cisco 和 dell 有什么共同的弱点",
    "cisco 和 dell 之间的最短路径",
    "cisco 有哪些高危及严重漏洞",
    "2024 年上半年漏洞披露趋势",
]

# 哪些意图的"零行"属于正常结论（聚合类 / 结构性关系可能确实为空），不需要拒答
AGG_INTENTS = {"severity_distribution", "attack_vector_distribution", "top_weakness",
               "reference_domains", "vendor_degree", "published_trend"}
NO_EMPTY_REFUSE = AGG_INTENTS | {"weakness_children", "weakness_ancestors",
                                 "vendor_shared_weakness", "cve_attack_patterns",
                                 "weakness_attack_patterns"}


class Pipeline(object):
    def __init__(self, backend=None, backend_kind=None):
        self.backend = backend or get_backend(backend_kind)
        self.sessions = {}

    # ------------------------------------------------------------ 会话
    def _session(self, sid):
        if sid not in self.sessions:
            self.sessions[sid] = {"slots": {}, "turns": 0, "last_intent": None,
                                  "history": []}
        return self.sessions[sid]

    def reset(self, sid):
        self.sessions.pop(sid, None)

    # ------------------------------------------------------------ 主入口
    def ask(self, question, sid="default", debug=False):
        t0 = time.time()
        question = (question or "").strip()
        sess = self._session(sid)
        sess["turns"] += 1

        if not question:
            return self._finish(question, A.refuse("问题为空", "请输入一个关于漏洞/弱点/厂商的问题。",
                                                   SUGGESTIONS), sess, t0)

        ent = link(question)
        ent["keyword"] = U.extract_keyword(question)
        follow = _is_followup(question) and bool(sess["slots"])
        if follow:
            # 追问省略主语：把上一轮的实体补进本轮实体视图，仅用于意图判定
            _carry(ent, sess["slots"])
        intent, conf, missing, ranked = U.classify(question, ent)

        if intent == "unknown":
            detail = ("图谱能回答的是漏洞（CVE）、弱点（CWE）、攻击模式（CAPEC）、"
                      "厂商/产品四个维度的统计与关联问题。")
            return self._finish(question, A.refuse("未能识别出可执行的查询意图", detail, SUGGESTIONS),
                                sess, t0, ent=ent)

        qdef = Q.BY_INTENT[intent]
        prev = sess["slots"] if follow else {}
        params, inferred = U.fill_params(intent, ent, prev)

        # 槽位不全 → 追问（场景 C 的多轮澄清）
        lack = [s for s in qdef["slots"] if s not in params]
        if lack:
            hints = {"cve": "请给出 CVE 编号，例如 CVE-2024-0182",
                     "cwe": "请给出弱点编号，例如 CWE-89",
                     "vendor": "请说明厂商名，例如 cisco、dell",
                     "vendor_a": "请说明第一个厂商名",
                     "vendor_b": "请说明第二个厂商名",
                     "product": "请说明产品名，例如 cisco ios xe",
                     "version": "请说明版本号，例如 2.0.0.beta.12",
                     "keyword": "请给出要检索的描述关键词，例如 remote code execution"}
            detail = "还需要补充：" + "；".join(hints.get(s, s) for s in lack)
            out = A.refuse("缺少必要参数", detail, SUGGESTIONS)
            out["finish"] = True
            out["need_slots"] = lack
            out["intent"] = intent
            out["intent_title"] = qdef["title"]
            return self._finish(question, out, sess, t0, ent=ent, intent=intent, qdef=qdef,
                                params=params, conf=conf)

        # -------------------------------------------------- 图谱检索
        t1 = time.time()
        try:
            rows = self.backend.query(qdef["cypher"], params)
        except Exception as e:                      # 后端不可用或语法不被支持
            detail = "检索后端返回错误：%s\n\n本地引擎支持的是 OpenCypher 子集，若切换到 TuGraph 请确认数据已导入。" % e
            return self._finish(question, A.refuse("图谱检索失败", detail, SUGGESTIONS),
                                sess, t0, ent=ent, intent=intent, qdef=qdef, params=params,
                                conf=conf, latency_extra=time.time() - t1)
        ms = (time.time() - t1) * 1000

        meta = {"query_id": qdef["id"], "query_title": qdef["title"], "backend": self.backend.name,
                "ent": ent, "path": _path_text(intent, params)}

        if not rows and intent not in NO_EMPTY_REFUSE:
            detail = ("检索不到匹配记录。可能原因：编号不在本数据集（NVD 2024-01-01~06-30，CVSS≥7.0）中，"
                      "或厂商/产品名与图谱写法不一致。")
            return self._finish(question, A.refuse("图谱中无匹配结果", detail, SUGGESTIONS),
                                sess, t0, ent=ent, intent=intent, qdef=qdef, params=params,
                                conf=conf, latency_extra=ms / 1000.0)

        body = A.compose(intent, params, rows, meta)
        # 可选的大模型润色：只改措辞，不改事实；任何异常都回退到模板答案
        text, llm_diag = L.polish(question, body["answer"], body["evidence"], body["headline"])
        out = {
            "answer": text,
            "headline": body["headline"],
            "evidence": body["evidence"],
            "warnings": body["warnings"],
            "refused": False,
            "llm": llm_diag,
        }
        # 上下文：本轮槽位整体替换上一轮，避免"那 CWE-89 呢"之后仍继承更早的 CVE
        sess["slots"] = {k: params[k] for k in qdef["slots"] if k in params}
        sess["last_intent"] = intent
        sess["history"].append({"q": question, "intent": intent, "params": params,
                                "rows": len(rows)})
        return self._finish(question, out, sess, t0, ent=ent, intent=intent, qdef=qdef,
                            params=params, conf=conf, rows=rows, qms=ms, ranked=ranked)

    # ------------------------------------------------------------ 组装返回值
    def _finish(self, question, out, sess, t0, ent=None, intent=None, qdef=None,
                params=None, conf=None, rows=None, qms=None, ranked=None,
                latency_extra=0.0):
        return {
            "question": question,
            "answer": out["answer"],
            "headline": out.get("headline"),
            "evidence": out.get("evidence", []),
            "warnings": out.get("warnings", []),
            "refused": out.get("refused", False),
            "refuse_reason": out.get("refuse_reason"),
            "need_slots": out.get("need_slots", []),
            "suggestions": SUGGESTIONS,
            "intent": intent,
            "intent_title": (qdef or {}).get("title"),
            "confidence": conf,
            "params": params or {},
            "cypher": (qdef or {}).get("cypher"),
            "query_id": (qdef or {}).get("id"),
            "scenario": (qdef or {}).get("scenario"),
            "hops": (qdef or {}).get("hops"),
            "row_count": len(rows or []),
            "rows": _preview(rows),
            "entities": {k: (ent or {}).get(k) for k in ("cve", "cwe", "capec", "vendors",
                                                         "products", "version")},
            "backend": self.backend.name,
            "latency_ms": round((time.time() - t0) * 1000, 1),
            "query_ms": round(qms, 1) if qms is not None else None,
            "turn": sess["turns"],
            "ranked": ranked or [],
            "llm": out.get("llm") or {"used": False, "reason": "disabled", "model": None},
        }


def _carry(ent, slots):
    """追问时把上一轮槽位补进实体视图（不改写用户当前输入）。

    若用户本轮已经点明了另一类实体，就视为换了话题对象，不再继承旧实体。
    """
    fresh_other = bool(ent.get("cwe") or ent.get("capec") or ent.get("cve"))
    if not ent.get("cve") and slots.get("cve") and not (ent.get("cwe") or ent.get("capec")):
        ent["cve"] = slots["cve"]
    if not ent.get("cwe") and slots.get("cwe") and not ent.get("cve"):
        ent["cwe"] = slots["cwe"]
    if not ent.get("version") and slots.get("version") and not fresh_other:
        ent["version"] = slots["version"]
    if not ent["products"] and slots.get("product") and not fresh_other:
        ent["products"] = [slots["product"]]
    if not ent["vendors"] and not fresh_other:
        vs = [slots[k] for k in ("vendor", "vendor_a", "vendor_b") if slots.get(k)]
        if vs:
            ent["vendors"] = vs
    return ent


def _is_followup(q):
    """判断是否省略主语的追问（只有追问才允许继承上一轮槽位，避免串题）。"""
    q = q or ""
    if re.match(r"^\s*(那|那么|还有|再|另外|同样|它|他|她|这个|那个|该|此|上述|上面|刚才|其)",
                q):
        return True
    if len(q) <= 14 and ("呢" in q or "吗" in q or "？" in q or "?" in q):
        return True
    return False


def _preview(rows, limit=20):
    out = []
    for r in (rows or [])[:limit]:
        row = {}
        for k, v in r.items():
            if isinstance(v, float):
                row[k] = round(v, 2)
            else:
                row[k] = v
        out.append(row)
    return out


def _path_text(intent, params):
    """给证据表用的图谱路径描述（与查询里的 MATCH 模式一致）。"""
    M = {
        "severity_distribution": "(Vulnerability)-[:HAS_SEVERITY]->(Severity)",
        "attack_vector_distribution": "(Vulnerability) 按 attack_vector 分组",
        "top_weakness": "(Vulnerability)-[:HAS_WEAKNESS]->(WeaknessType) 聚合计数",
        "cve_profile": "(Vulnerability {id})",
        "cve_products": "(Vulnerability)-[:AFFECTS]->(Product)-[:BELONGS_TO]->(Vendor)",
        "cve_weakness_chain": "(Vulnerability)-[:HAS_WEAKNESS]->(WeaknessType)",
        "weakness_ancestors": "(WeaknessType)-[:CHILD_OF*1..5]->(WeaknessType)",
        "vendor_products": "(Vendor)<-[:BELONGS_TO]-(Product)<-[:AFFECTS]-(Vulnerability)",
        "vendor_critical_cves": "(Vendor)<-[:BELONGS_TO]-(Product)<-[:AFFECTS]-(Vulnerability)",
        "weakness_cves": "(WeaknessType)<-[:HAS_WEAKNESS]-(Vulnerability)",
        "weakness_attack_patterns": "(WeaknessType)<-[:IMPLEMENTS]-(AttackPattern)",
        "cve_attack_patterns": "(Vulnerability)-[:HAS_WEAKNESS]->(WeaknessType)<-[:IMPLEMENTS]-(AttackPattern)",
        "vendor_shared_weakness": "(Vendor a)<-[:BELONGS_TO]-(Product)<-[:AFFECTS]-(Vulnerability)"
                                  "-[:HAS_WEAKNESS]->(WeaknessType)<-[:HAS_WEAKNESS]-(Vulnerability)"
                                  "-[:AFFECTS]->(Product)-[:BELONGS_TO]->(Vendor b)",
        "vendor_shortest_path": "shortestPath((Vendor a)-[*..6]-(Vendor b))",
        "product_version_cves": "(Product)-[:HAS_VERSION]->(Version)<-[:AFFECTS_VERSION]-(Vulnerability)",
        "keyword_search": "(Vulnerability) 描述全文匹配",
        "reference_domains": "(Reference) 域名聚合",
        "vendor_degree": "(Vendor)<-[:BELONGS_TO]-(Product)<-[:AFFECTS]-(Vulnerability)",
        "published_trend": "(Vulnerability) 按 published 月份分组",
        "cve_evidence_chain": "(Vulnerability)-[:REFERENCES]->(Reference)",
    }
    return M.get(intent)