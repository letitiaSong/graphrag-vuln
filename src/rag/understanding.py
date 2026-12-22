# -*- coding: utf-8 -*-
"""意图理解：把问题分到查询注册表中的某个意图，并抽取槽位参数。

规则优先、可解释：每条意图给出必填槽位与关键词线索，命中分最高者胜出；
分数不足则返回 unknown，由上层走拒答或追问，避免"答非所问"。
"""
import re

from . import queries as Q

# 中文业务说法 → 英文描述用语（图谱中的 description 为英文）
TERM_MAP = [
    ("remote code execution", ("远程代码执行", "远程命令执行", "rce")),
    ("sql injection", ("sql注入", "sql 注入")),
    ("cross-site scripting", ("跨站脚本", "xss")),
    ("denial of service", ("拒绝服务", "dos攻击")),
    ("privilege escalation", ("权限提升", "提权")),
    ("information disclosure", ("信息泄露", "信息泄漏")),
    ("path traversal", ("路径遍历", "目录遍历")),
    ("buffer overflow", ("缓冲区溢出", "缓冲溢出")),
    ("out-of-bounds write", ("越界写入", "越界写")),
    ("deserialization", ("反序列化",)),
    ("command injection", ("命令注入",)),
    ("authentication bypass", ("认证绕过", "身份验证绕过")),
    ("cross-site request forgery", ("跨站请求伪造", "csrf")),
]

# 意图规则：kw 为线索词，req 为必填槽位（all 表示全部需要）
RULES = [
    dict(intent="vendor_shortest_path", req=["vendor_a", "vendor_b"],
         kw=["最短路径", "关联路径", "关系路径", "怎么关联", "有什么联系", "之间的路径", "距离"]),
    dict(intent="vendor_shared_weakness", req=["vendor_a", "vendor_b"],
         kw=["共同", "共有", "相同的弱点", "共享", "都有的弱点", "相同漏洞类型"]),
    dict(intent="weakness_ancestors", req=["cwe"],
         kw=["父类", "上位", "属于哪一类", "上级分类", "祖先", "归类", "分类学"]),
    dict(intent="weakness_attack_patterns", req=["cwe"],
         kw=["攻击模式", "攻击手法", "capec", "怎么攻击", "如何利用", "利用方式", "攻击方式"]),
    dict(intent="cve_attack_patterns", req=["cve"],
         kw=["攻击模式", "攻击手法", "capec", "怎么攻击", "如何利用", "利用方式", "攻击方式"]),
    dict(intent="cve_products", req=["cve"],
         kw=["影响", "哪些产品", "受影响", "涉及产品", "影响范围", "哪些厂商"]),
    dict(intent="cve_weakness_chain", req=["cve"],
         kw=["弱点", "缺陷", "cwe", "漏洞类型", "弱点类型", "什么类型", "属于哪类", "归类为"]),
    dict(intent="cve_evidence_chain", req=["cve"],
         kw=["证据", "来源", "引用", "参考链接", "情报来源", "出处", "可溯源"]),
    dict(intent="cve_profile", req=["cve"],
         kw=["介绍", "详情", "详细", "是什么", "评分", "严重程度", "看看吧", "分析", "画像"]),
    dict(intent="product_version_cves", req=["product", "version"],
         kw=["版本", "中了", "中招", "受影响", "哪些漏洞", "命中", "这个版本",
             "有没有中", "受影响吗", "是否受影响", "打了补丁"]),
    dict(intent="vendor_products", req=["vendor"],
         kw=["产品", "产品线", "哪些产品", "产品排行"]),
    dict(intent="vendor_critical_cves", req=["vendor"],
         kw=["高危", "严重", "漏洞清单", "哪些漏洞", "最危险", "评分最高", "评分", "分数",
             "分以上", "cvss", "9.0", "8.0"]),
    dict(intent="weakness_cves", req=["cwe"],
         kw=["漏洞", "案例", "样本", "有哪些", "受影响"]),
    dict(intent="attack_vector_distribution", req=[],
         kw=["攻击向量", "attack vector", "利用方式分布", "网络利用", "本地利用", "攻击途径",
             "远程利用", "远程攻击", "本地攻击", "物理接触", "网络可达", "利用条件"]),
    dict(intent="severity_distribution", req=[],
         kw=["严重程度", "严重度", "等级分布", "高危多少", "多少个高危", "分布", "风险等级",
             "各占", "占比", "比例", "多少个严重", "几个高危"]),
    dict(intent="top_weakness", req=[],
         kw=["最多", "最常见", "排行", "排名", "top", "高频", "普遍", "弱点类型"]),
    dict(intent="reference_domains", req=[],
         kw=["情报源", "来源域名", "引用来源", "外部链接", "域名分布", "参考来源",
             "情报来源", "来源都有", "引用域名", "证据来源", "哪些域名", "来源渠道"]),
    dict(intent="vendor_degree", req=[],
         kw=["关联度", "中心性", "度中心", "厂商排行", "供应商排行", "影响面",
             "厂商关联", "关联最多", "覆盖厂商", "厂商规模", "产品最多", "厂商的产品",
             "哪些厂商", "覆盖产品", "影响面排行", "厂商影响面"]),
    dict(intent="published_trend", req=[],
         kw=["趋势", "时间分布", "每月", "月度", "什么时候披露", "披露节奏",
             "按月", "披露数量", "每月的", "各月", "随时间", "时间变化", "数量变化",
             "按时间", "怎么变化"]),
    dict(intent="keyword_search", req=["keyword"],
         kw=["包含", "关于", "搜索", "查找", "涉及", "提到", "描述里有", "关键词",
             "含有", "里有", "带有", "中包含"]),
    dict(intent="vendor_recent_cves", req=["vendor"],
         kw=["时间线", "最近", "近期", "按月", "披露节奏", "什么时候发的", "活跃度",
             "每个月", "每月", "披露多少", "最近披露", "近期披露"]),
    dict(intent="weakness_children", req=["cwe"],
         kw=["子类", "细分", "下级", "下钻", "有哪些子", "子类型", "继承自"]),
    dict(intent="vendor_weakness_profile", req=["vendor"],
         kw=["弱点画像", "弱点分布", "弱点构成", "常犯", "弱点集中", "薄弱环节"]),
]


def _score(rule, text, ent):
    low = text.lower()
    s = 0
    for kw in rule["kw"]:
        if kw.lower() in low:
            s += 2 if len(kw) >= 4 else 1
    return s


# 明确超出本系统业务范围的词：即使句子里出现了厂商名（如"cisco 的股价"），
# 也不能靠实体兜底硬答成图谱问题，应当拒答并说明能力边界。
OOD = ("股价", "股票", "市值", "汇率", "天气", "气温", "降雨", "下雨", "下雪", "翻译",
       "写一首", "作一首", "首诗", "食谱", "菜谱", "星座", "彩票", "体重", "身高",
       "电影", "音乐", "旅游", "菜怎么做")


def missing(rule, ent):
    """返回该意图缺失的必填槽位。"""
    out = []
    for slot in rule["req"]:
        if slot in ("vendor_a", "vendor_b"):
            idx = 0 if slot == "vendor_a" else 1
            if len(ent["vendors"]) <= idx:
                out.append(slot)
        elif slot == "vendor":
            if not ent["vendors"] and not ent["products"]:
                out.append(slot)
        elif slot == "product":
            if not ent["products"]:
                out.append(slot)
        elif slot == "version":
            if not ent["version"]:
                out.append(slot)
        elif slot == "keyword":
            if not ent.get("keyword"):
                out.append(slot)
        elif not ent.get(slot):
            out.append(slot)
    return out


def classify(text, ent):
    """返回 (intent, confidence, missing_slots, ranked)。"""
    best, ranked = None, []
    for rule in RULES:
        s = _score(rule, text, ent)
        miss = missing(rule, ent)
        if s == 0:
            continue
        if rule["req"] and not miss:
            s += 3                # 实体槽位齐备，说明问的就是这个维度
        s -= 3 * len(miss)          # 缺槽位扣分，但保留候选用于追问
        if s <= 0:
            continue
        ranked.append({"intent": rule["intent"], "score": s, "missing": miss})
    ranked.sort(key=lambda r: -r["score"])
    if any(w in (text or "").lower() for w in OOD):
        # 领域外问题：除非有足够强的图谱线索词，否则一律拒答
        if not ranked or ranked[0]["score"] < 4:
            return "unknown", 0.0, [], ranked
    if ranked:
        best = ranked[0]
    if not best:
        # 只有实体、没有动词线索时，按实体类型给默认意图
        if ent["cve"]:
            return "cve_profile", 0.45, [], ranked
        if ent["cwe"]:
            return "weakness_cves", 0.45, [], ranked
        if len(ent["vendors"]) >= 2:
            return "vendor_shortest_path", 0.4, [], ranked
        if ent["products"] and ent["version"]:
            return "product_version_cves", 0.55, [], ranked
        if ent["vendors"] or ent["products"]:
            return "vendor_products", 0.4, [], ranked
        return "unknown", 0.0, [], ranked
    total = sum(r["score"] for r in ranked) or 1
    conf = min(0.95, 0.5 + best["score"] / (2.0 * total))
    return best["intent"], round(conf, 2), best["missing"], ranked


def extract_keyword(text):
    """从问题中剥离实体与疑问词，得到描述检索关键词（英文优先）。"""
    low = (text or "").lower()
    for en, cns in TERM_MAP:
        if any(c in low for c in cns):
            return en
    cleaned = re.sub(r"CVE-\d{4}-\d{4,7}|CWE-\d+|CAPEC-\d+", " ", text or "", flags=re.I)
    cleaned = re.sub(r"[\u4e00-\u9fff]+", " ", cleaned)
    words = re.findall(r"[A-Za-z][A-Za-z0-9\-]{1,}", cleaned)
    return " ".join(words[:4]) if words else None


def fill_params(intent, ent, prev=None):
    """按查询槽位填充参数；缺的槽位可从上一轮上下文继承。"""
    q = Q.BY_INTENT.get(intent)
    if not q:
        return {}, []
    prev = prev or {}
    params, inferred = {}, []
    for slot in q["slots"]:
        val = None
        if slot == "cve":
            val = ent["cve"] or prev.get("cve")
        elif slot == "cwe":
            val = ent["cwe"] or prev.get("cwe")
        elif slot == "vendor":
            val = (ent["vendors"][0] if ent["vendors"] else None) or prev.get("vendor")
            if not val and ent["products"]:
                val = ent["products"][0].split("/")[0]
        elif slot == "vendor_a":
            val = (ent["vendors"][0] if len(ent["vendors"]) > 0 else None) or prev.get("vendor_a")
        elif slot == "vendor_b":
            val = (ent["vendors"][1] if len(ent["vendors"]) > 1 else None) or prev.get("vendor_b")
        elif slot == "product":
            val = (ent["products"][0] if ent["products"] else None) or prev.get("product")
        elif slot == "version":
            val = ent["version"] or prev.get("version")
        elif slot == "min_score":
            base = ent["min_score"] if ent["min_score"] is not None else prev.get("min_score")
            if base is None:
                base = {"CRITICAL": 9.0, "HIGH": 7.0, "MEDIUM": 4.0, "LOW": 0.0}.get(
                    ent.get("severity_level") or "", 0.0)
            val = base
        elif slot == "keyword":
            val = ent.get("keyword") or prev.get("keyword")
        if val is not None and val != "":
            params[slot] = val
        else:
            inferred.append(slot)
    return params, inferred