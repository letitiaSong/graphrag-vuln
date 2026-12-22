# -*- coding: utf-8 -*-
"""答案生成：把图谱检索结果组织成带证据编号的中文回答。

生成方式是可核验的模板化自然语言（每个数字都能指回某一行检索结果），
不依赖大模型；若配置了 LLM，则用它改写措辞，但证据表与结论数字仍来自图谱。
"""
import re

from . import queries as Q

CITE = "〔E%d〕"
TRUST_HIGH = ("nvd.nist.gov", "cve.mitre.org", "cwe.mitre.org", "github.com",
              "git.kernel.org", "support.apple.com", "kb.cert.org", "huntr.com",
              "security.netapp.com", "advisories", "mozilla.org", "oracle.com")
TRUST_MID = ("vuldb.com", "cvedetails.com", "tenable.com", "exploit-db.com")


def trust_of(domain):
    d = (domain or "").lower()
    if any(d.endswith(t) or t in d for t in TRUST_HIGH):
        return "一手"
    if any(t in d for t in TRUST_MID):
        return "聚合"
    return "其他"


def _score(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _cite_items(rows, fmt, limit=8, query=None):
    """按行生成 "文本 + 证据编号 + 溯源路径"。"""
    items = []
    for i, r in enumerate(rows[:limit], 1):
        items.append({
            "idx": i,
            "text": fmt(r),
            "query": query,
            "row": r,
        })
    return items


# ---------------------------------------------------------------- 各意图渲染
def _r_severity(params, rows, ctx):
    total = sum(int(r["n"]) for r in rows) or 1
    head = "图谱中共有 %d 个漏洞带有严重度标注，其中数量最多的是 %s。" % (
        total, rows[0]["level_zh"] if rows else "未知")
    items = []
    for i, r in enumerate(rows, 1):
        pct = 100.0 * int(r["n"]) / total
        items.append({"idx": i, "text": "%s（%s）：%d 个，占 %.1f%%" % (
            r["level_zh"] or r["level"], r["level"], int(r["n"]), pct)})
    return head, items


def _r_attack_vector(params, rows, ctx):
    name = {"N": "网络", "A": "邻接网络", "L": "本地", "P": "物理"}
    total = sum(int(r["n"]) for r in rows) or 1
    top = rows[0] if rows else None
    head = ("按攻击向量统计，%s可达的漏洞占绝大多数（%d 个，%.1f%%），"
            "说明远程利用是主要风险面。" % (name.get(top["av"], top["av"]), int(top["n"]),
                                          100.0 * int(top["n"]) / total)) if top else "无数据。"
    items = [{"idx": i, "text": "%s（%s）：%d 个，平均 CVSS %.2f" % (
        name.get(r["av"], r["av"]), r["av"], int(r["n"]), float(r["avg_score"] or 0))}
        for i, r in enumerate(rows, 1)]
    return head, items


def _r_top_weakness(params, rows, ctx):
    head = "出现最多的弱点类型是 %s（%s），关联 %d 个漏洞。" % (
        rows[0]["cwe"], rows[0]["name_zh"] or rows[0]["name"], int(rows[0]["n"])) if rows else "无数据。"
    items = [{"idx": i, "text": "%s %s：%d 个漏洞" % (
        r["cwe"], r["name_zh"] or r["name"], int(r["n"]))} for i, r in enumerate(rows, 1)]
    return head, items


def _r_cve_profile(params, rows, ctx):
    if not rows:
        return "图谱中没有找到 %s。" % params.get("cve"), []
    r = rows[0]
    head = "%s 的 CVSS 评分为 %.1f，等级 %s，攻击向量 %s，发布于 %s。" % (
        r["cve"], float(r["score"] or 0), LEVEL_ZH.get(r["level"], r["level"]),
        {"N": "网络", "A": "邻接网络", "L": "本地", "P": "物理"}.get(r["av"], r["av"]),
        r["published"])
    items = [
        {"idx": 1, "text": "标题：%s" % (r["title"] or "")[:120]},
        {"idx": 2, "text": "规模：受影响产品 %s 个，外部引用 %s 条" % (r["n_products"], r["n_references"])},
    ]
    return head, items


def _r_cve_products(params, rows, ctx):
    if not rows:
        return "图谱中没有记录 %s 的受影响产品。" % params.get("cve"), []
    vendors = []
    for r in rows:
        if r["vendor"] not in vendors:
            vendors.append(r["vendor"])
    head = "%s 影响 %d 个产品，涉及 %d 个厂商：%s。" % (
        params.get("cve"), len(rows), len(vendors), "、".join(vendors[:5]))
    items = [{"idx": i, "text": "%s 的产品 %s" % (r["vendor"], r["product_name"] or r["product"])}
             for i, r in enumerate(rows, 1)]
    return head, items


def _r_cve_weakness(params, rows, ctx):
    if not rows:
        return "图谱中没有记录 %s 的弱点类型。" % params.get("cve"), []
    head = "%s 被归类为 %s。" % (params.get("cve"), "、".join(
        "%s（%s）" % (r["cwe"], r["name_zh"] or r["name"]) for r in rows[:3]))
    items = [{"idx": i, "text": "%s：%s，抽象层级 %s，在 CWE 层次树中的深度为 %s" % (
        r["cwe"], r["name_zh"] or r["name"], r["abstraction"], r["depth"])}
        for i, r in enumerate(rows, 1)]
    return head, items


def _r_weakness_ancestors(params, rows, ctx):
    if not rows:
        return "%s 没有可追溯的上位弱点（可能已是根节点）。" % params.get("cwe"), []
    # 变长遍历会为同一祖先返回多条路径，这里按祖先去重，只保留最近的一跳
    seen, uniq = set(), []
    for r in rows:
        key = r["ancestor"]
        if key in seen:
            continue
        seen.add(key)
        uniq.append(r)
    first = uniq[0]
    head = "%s 沿 CHILD_OF 关系可以上溯到 %d 个上位分类，最近的父类是 %s。" % (
        params.get("cwe"), len(uniq), first.get("name_zh") or first.get("name") or first["ancestor"])
    items = [{"idx": i, "text": "%s（%s，%s）" % (
        r["ancestor"], r.get("name_zh") or r.get("name") or "-", r["abstraction"])}
        for i, r in enumerate(uniq, 1)]
    return head, items


def _r_vendor_products(params, rows, ctx):
    v = params.get("vendor")
    if not rows:
        return "图谱中没有 %s 的产品记录。" % v, []
    total = sum(int(r["n"]) for r in rows)
    head = "%s 在图谱中有 %d 个产品进入风险排行，合计关联 %d 条漏洞-产品关系。" % (v, len(rows), total)
    items = [{"idx": i, "text": "%s：%d 个漏洞" % (r["product_name"] or r["product"], int(r["n"]))}
             for i, r in enumerate(rows, 1)]
    return head, items


def _r_vendor_cves(params, rows, ctx):
    v = params.get("vendor")
    if not rows:
        return "在 %s 的产品线中没有找到评分不低于 %s 的漏洞。" % (v, params.get("min_score", 0)), []
    head = "%s 关联的高危漏洞有 %d 条列入结果，最高评分 %.1f。" % (
        v, len(rows), float(rows[0]["score"] or 0))
    items = [{"idx": i, "text": "%s（评分 %.1f，涉及 %s 个产品）" % (
        r["cve"], float(r["score"] or 0), r.get("n_products", "-"))} for i, r in enumerate(rows, 1)]
    return head, items


def _r_weakness_cves(params, rows, ctx):
    if not rows:
        return "图谱中没有 %s 关联的漏洞。" % params.get("cwe"), []
    head = "%s 关联的漏洞中评分最高的三条是：%s。" % (
        params.get("cwe"), "、".join(r["cve"] for r in rows[:3]))
    items = [{"idx": i, "text": "%s（评分 %.1f）：%s" % (
        r["cve"], float(r["score"] or 0), (r.get("title") or "")[:80])}
        for i, r in enumerate(rows, 1)]
    return head, items


def _r_weakness_attack(params, rows, ctx):
    if not rows:
        return "%s 没有登记可实施的攻击模式。" % params.get("cwe"), []
    head = "%s 可被 %d 种 CAPEC 攻击模式利用，例如 %s。" % (
        params.get("cwe"), len(rows), rows[0]["name"])
    items = [{"idx": i, "text": "%s %s（严重度 %s，可能性 %s）" % (
        r["capec"], r["name"], r["severity"] or "-", r["likelihood"] or "-")}
        for i, r in enumerate(rows, 1)]
    return head, items


def _r_cve_attack(params, rows, ctx):
    if not rows:
        return "%s 通过弱点关联到的攻击模式为空。" % params.get("cve"), []
    head = "%s 的弱点共对应 %d 种攻击模式，攻击者可按 %s 等路径实施利用。" % (
        params.get("cve"), len(rows), "、".join(r["capec"] for r in rows[:3]))
    items = [{"idx": i, "text": "%s → %s（%s）" % (r["cwe"], r["capec"], r["name"])}
             for i, r in enumerate(rows, 1)]
    return head, items


def _r_shared(params, rows, ctx):
    a, b = params.get("vendor_a"), params.get("vendor_b")
    if not rows:
        return "%s 与 %s 在图谱中没有共享的弱点类型。" % (a, b), []
    head = "%s 与 %s 共有 %d 个弱点家族，重合度最高的是 %s。" % (
        a, b, len(rows), rows[0]["name_zh"] or rows[0]["cwe"])
    items = [{"idx": i, "text": "%s（%s）：%s 侧 %d 个漏洞，%s 侧 %d 个漏洞" % (
        r["cwe"], r["name_zh"] or "", a, int(r["n_a"]), b, int(r["n_b"]))}
        for i, r in enumerate(rows, 1)]
    return head, items


LABEL_ZH = {"Vulnerability": "漏洞", "Vendor": "厂商", "Product": "产品",
            "WeaknessType": "弱点", "AttackPattern": "攻击模式", "Reference": "引用",
            "Version": "版本", "Severity": "严重度"}
LEVEL_ZH = {"CRITICAL": "严重", "HIGH": "高危", "MEDIUM": "中危", "LOW": "低危",
            "NONE": "无"}


def node_view(x):
    """把本地后端的属性字典 / TuGraph 的节点对象统一成 (类型, 名称, id)。"""
    if not isinstance(x, dict):
        return "节点", str(x), None
    props = x.get("properties") if isinstance(x.get("properties"), dict) else x
    lbl = (props.get("__label__") or x.get("label") or props.get("label") or "")
    nid = props.get("id") or x.get("id") or props.get("identity")
    name = (props.get("name_zh") or props.get("display_name") or props.get("name")
            or props.get("value") or nid)
    return LABEL_ZH.get(lbl, lbl or "节点"), str(name), str(nid) if nid else None


def _r_shortest(params, rows, ctx):
    a, b = params.get("vendor_a"), params.get("vendor_b")
    if not rows:
        return "%s 与 %s 在 6 跳以内没有连通路径。" % (a, b), []
    r = rows[0]
    h = int(r.get("hops") or 0)
    chain = r.get("chain") or []
    head = "%s 与 %s 之间的最短关联路径为 %d 跳。" % (a, b, h)
    items, path = [], []
    for i, x in enumerate(chain):
        lbl, name, nid = node_view(x)
        path.append("%s %s" % (lbl, name))
        items.append({"idx": i + 1, "text": "第 %d 跳节点：%s %s" % (i + 1, lbl, name)})
    if path:
        head += "链路为：" + " → ".join(path) + "。"
    return head, items


def _r_product_version(params, rows, ctx):
    p, v = params.get("product"), params.get("version")
    if not rows:
        return "图谱中没有 %s 版本 %s 的漏洞命中记录。" % (p, v), []
    head = "%s 的 %s 版本共命中 %d 个漏洞，最高评分 %.1f。" % (
        p, v, len(rows), float(rows[0]["score"] or 0))
    items = [{"idx": i, "text": "%s（评分 %.1f）" % (r["cve"], float(r["score"] or 0))}
             for i, r in enumerate(rows, 1)]
    return head, items


def _r_keyword(params, rows, ctx):
    kw = params.get("keyword")
    if not rows:
        return "描述中不含「%s」的漏洞没有检索到。" % kw, []
    head = "描述中包含「%s」的漏洞有 %d 条进入结果，最高评分 %.1f。" % (
        kw, len(rows), float(rows[0]["score"] or 0))
    items = [{"idx": i, "text": "%s（评分 %.1f）" % (r["cve"], float(r["score"] or 0))}
             for i, r in enumerate(rows, 1)]
    return head, items


def _r_refdomains(params, rows, ctx):
    if not rows:
        return "没有引用记录。", []
    top = rows[0]
    head = "情报来源最集中的域名是 %s（%d 个漏洞引用），一手来源与聚合来源并存。" % (
        top["domain"], int(top["n"]))
    items = [{"idx": i, "text": "%s：%d 个漏洞，来源层级 %s" % (
        r["domain"], int(r["n"]), trust_of(r["domain"]))} for i, r in enumerate(rows, 1)]
    return head, items


def _r_degree(params, rows, ctx):
    if not rows:
        return "没有厂商记录。", []
    head = "关联规模最大的厂商是 %s，覆盖 %d 个产品、%d 个漏洞。" % (
        rows[0]["vendor"], int(rows[0]["products"]), int(rows[0]["cves"]))
    items = [{"idx": i, "text": "%s：%d 个产品，%d 个漏洞" % (
        r["vendor"], int(r["products"]), int(r["cves"]))} for i, r in enumerate(rows, 1)]
    return head, items


def _r_trend(params, rows, ctx):
    if not rows:
        return "没有时间数据。", []
    peak = max(rows, key=lambda r: int(r["n"]))
    head = "披露高峰出现在 %s，当月 %d 个漏洞；共覆盖 %d 个月份。" % (
        peak["month"], int(peak["n"]), len(rows))
    items = [{"idx": i, "text": "%s：%d 个" % (r["month"], int(r["n"]))}
             for i, r in enumerate(rows, 1)]
    return head, items


def _r_evidence(params, rows, ctx):
    if not rows:
        return "没有可引用的外部证据。", []
    doms = sorted({r["domain"] for r in rows})
    head = "%s 有 %d 条外部引用，覆盖 %s 等来源。" % (params.get("cve"), len(rows), "、".join(doms[:3]))
    items = [{"idx": i, "text": "%s（%s，标签：%s）" % (r["url"], trust_of(r["domain"]), r["tags"] or "-")}
             for i, r in enumerate(rows, 1)]
    return head, items


def _r_vendor_recent(params, rows, ctx):
    v = params.get("vendor")
    if not rows:
        return "图谱中没有 %s 的按月披露记录。" % v, []
    peak = max(rows, key=lambda r: int(r["n"]))
    head = "%s 的漏洞披露覆盖 %d 个月份，峰值在 %s（%d 个）。" % (
        v, len(rows), peak["month"], int(peak["n"]))
    items = [{"idx": i, "text": "%s：%d 个漏洞" % (r["month"], int(r["n"]))}
             for i, r in enumerate(rows, 1)]
    return head, items


def _r_weakness_children(params, rows, ctx):
    w = params.get("cwe")
    if not rows:
        return "%s 在 CWE 层次树中没有子类（已是叶子节点）。" % w, []
    total = sum(int(r["n_cve"] or 0) for r in rows)
    head = "%s 下共有 %d 个直接子类，合计关联 %d 条漏洞记录。" % (w, len(rows), total)
    items = [{"idx": i, "text": "%s（%s）：%s 条漏洞" % (
        r["child"], r.get("name_zh") or r.get("name") or "-", r["n_cve"] or 0)}
        for i, r in enumerate(rows, 1)]
    return head, items


def _r_vendor_weakness_profile(params, rows, ctx):
    v = params.get("vendor")
    if not rows:
        return "图谱中没有 %s 的弱点分布记录。" % v, []
    total = sum(int(r["n"]) for r in rows)
    head = "%s 的弱点画像以前 %d 类为主，合计 %d 个漏洞样本，最集中的是 %s（%s）。" % (
        v, len(rows), total, rows[0]["cwe"], rows[0].get("name_zh") or rows[0].get("name") or "-")
    items = [{"idx": i, "text": "%s（%s）：%d 个漏洞" % (
        r["cwe"], r.get("name_zh") or r.get("name") or "-", int(r["n"]))}
        for i, r in enumerate(rows, 1)]
    return head, items


RENDER = {
    "severity_distribution": _r_severity,
    "attack_vector_distribution": _r_attack_vector,
    "top_weakness": _r_top_weakness,
    "cve_profile": _r_cve_profile,
    "cve_products": _r_cve_products,
    "cve_weakness_chain": _r_cve_weakness,
    "weakness_ancestors": _r_weakness_ancestors,
    "vendor_products": _r_vendor_products,
    "vendor_critical_cves": _r_vendor_cves,
    "weakness_cves": _r_weakness_cves,
    "weakness_attack_patterns": _r_weakness_attack,
    "cve_attack_patterns": _r_cve_attack,
    "vendor_shared_weakness": _r_shared,
    "vendor_shortest_path": _r_shortest,
    "product_version_cves": _r_product_version,
    "keyword_search": _r_keyword,
    "reference_domains": _r_refdomains,
    "vendor_degree": _r_degree,
    "published_trend": _r_trend,
    "vendor_recent_cves": _r_vendor_recent,
    "weakness_children": _r_weakness_children,
    "vendor_weakness_profile": _r_vendor_weakness_profile,
    "cve_evidence_chain": _r_evidence,
}


def render(intent, params, rows, ctx=None):
    fn = RENDER.get(intent)
    if not fn:
        return "该问题没有对应的证据模板。", []
    return fn(params, rows, ctx or {})


def compose(intent, params, rows, meta):
    """组合最终回答：结论段 + 证据表 + 检索轨迹 + 提示。"""
    head, items = render(intent, params, rows, meta)
    lines = [head]
    if items:
        lines.append("")
        for it in items:
            lines.append("· %s %s" % (it["text"], CITE % it["idx"]))
    warns = warnings(intent, params, rows, meta)
    if warns:
        lines.append("")
        for w in warns:
            lines.append("⚠ %s" % w["text"])
    evidence = []
    for it in items:
        evidence.append({
            "idx": it["idx"],
            "claim": it["text"],
            "query": meta.get("query_id"),
            "backend": meta.get("backend"),
            "params": params,
            "row": it.get("row"),
            "path": meta.get("path"),
        })
    return {
        "answer": "\n".join(lines),
        "headline": head,
        "evidence": evidence,
        "warnings": warns,
    }


def warnings(intent, params, rows, meta):
    out = []
    ent = (meta or {}).get("ent") or {}

    # 1) 实体歧义：同名产品跨厂商
    for amb in ent.get("ambiguous") or []:
        out.append({"level": "warn", "text": "「%s」在多个厂商下都有同名产品（%s），本次按首个候选检索，结论可能不完整。" % (
            amb["name"], "、".join(amb["candidates"][:4]))})

    # 2) 跨厂商影响
    if intent == "cve_products" and rows:
        vs = {r["vendor"] for r in rows}
        if len(vs) > 1:
            out.append({"level": "info", "text": "该漏洞同时影响 %d 个厂商（%s），修复评估需按厂商分别处理。" % (
                len(vs), "、".join(sorted(vs)[:5]))})

    # 3) 描述用词与 CVSS 定级不一致
    if intent == "cve_profile" and rows:
        r = rows[0]
        text = (r.get("title") or "")
        sev = r.get("level")
        said_crit = re.search(r"\bcritical\b", text, re.I) is not None
        if said_crit and sev != "CRITICAL":
            out.append({"level": "warn", "text": "冲突提示：CNA 描述使用 critical 措辞，但 CVSS 定级为 %s（%.1f）。本回答以 CVSS 为准，建议人工复核。" % (
                sev, float(r.get("score") or 0))})

    # 4) 多弱点并列
    if intent == "cve_weakness_chain" and len(rows) > 1:
        out.append({"level": "info", "text": "该漏洞同时归入 %d 个弱点类型，主弱点需结合 CWE 层次与描述判断。" % len(rows)})

    # 5) 证据强度
    if intent in ("cve_evidence_chain", "reference_domains") and rows:
        mid = [r for r in rows if trust_of(r.get("domain")) == "聚合"]
        if len(mid) == len(rows):
            out.append({"level": "info", "text": "本次引用全部来自聚合型情报站（如 vuldb），一手厂商公告缺失，证据强度中等。" % ()})

    # 6) 数据时效
    if intent == "cve_profile" and rows:
        pub = rows[0].get("published") or ""
        if pub and pub < "2024-01-01":
            out.append({"level": "info", "text": "该漏洞发布于 %s，早于本数据集采集窗口，记录的最后修改时间可能已滞后。" % pub})

    return out


def refuse(reason, detail="", suggestions=None):
    txt = "无法回答：%s" % reason
    if detail:
        txt += "\n\n%s" % detail
    if suggestions:
        txt += "\n\n可以试试这样问：\n" + "\n".join("· " + s for s in suggestions)
    return {"answer": txt, "headline": "无法回答", "evidence": [],
            "warnings": [{"level": "error", "text": reason}], "refused": True,
            "refuse_reason": reason}