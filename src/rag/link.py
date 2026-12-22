# -*- coding: utf-8 -*-
"""实体识别与链接：把自然语言问题落到图谱中的具体节点。

不依赖外部模型：以图谱自身的名字空间（厂商/产品/弱点/攻击模式/CVE）建立
别名词典，配合编号正则与中英文别名匹配完成链接；匹配不到的实体返回空，
由上层决定追问还是拒答。这样在离线环境也能复现、可评测。
"""
import csv
import os
import re
import unicodedata

csv.field_size_limit(10 ** 9)
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PROC = os.path.join(ROOT, "data", "processed")

RE_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
RE_CWE = re.compile(r"\bCWE-\d{1,5}\b", re.I)
RE_CAPEC = re.compile(r"\bCAPEC-\d{1,4}\b", re.I)
RE_VERSION = re.compile(r"\b\d+(?:\.\d+){1,3}(?:[-.][A-Za-z0-9]+)*\b")
RE_SCORE = re.compile(r"(?:评分|分数|得分|CVSS|score)\D{0,6}(\d{1,2}(?:\.\d)?)", re.I)

# 中文严重度说法
SEVERITY_WORDS = [
    ("CRITICAL", ("严重", "极危", "超危", "critical", "致命")),
    ("HIGH", ("高危", "高风险", "high")),
    ("MEDIUM", ("中危", "中等", "medium")),
    ("LOW", ("低危", "低风险", "low")),
]

STOP = set("的了吗呢吧啊是在有和与及或请问帮我查一下哪些什么怎么如何多少几个这那个其"
           "漏洞厂商产品版本类型列表统计一下请给出显示看看都有")

# 常见厂商的中文写法 → 图谱中的厂商 id（图谱里统一用英文小写 slug）
VENDOR_ZH = {
    "huawei": ("华为", "华为技术"),
    "cisco": ("思科",),
    "dell": ("戴尔",),
    "microsoft": ("微软",),
    "apple": ("苹果",),
    "google": ("谷歌",),
    "oracle": ("甲骨文",),
    "samsung": ("三星",),
    "adobe": ("奥多比",),
    "ibm": ("万国商用机器",),
    "juniper": ("瞻博", "瞻博网络"),
    "fortinet": ("飞塔",),
    "sonicwall": ("索尼克墙",),
    "netgear": ("网件",),
    "dlink": ("友讯",),
    "totolink": ("拓达",),
    "tenda": ("腾达",),
    "hikvision": ("海康威视",),
    "moxa": ("摩莎",),
    "linux": ("Linux 内核",),
    "apache": ("阿帕奇",),
    "wordpress": ("WordPress",),
    "sap": ("思爱普",),
    "zyxel": ("合勤",),
    "trendnet": ("趋势网络",),
    "intel": ("英特尔",),
    "lenovo": ("联想",),
    "asus": ("华硕",),
    "tplink": ("普联",),
}


def _rows(name):
    with open(os.path.join(PROC, "vertices", name), encoding="utf-8") as f:
        return list(csv.DictReader(f))


def norm(s):
    """归一化：全角转半角、小写、压缩空白、去掉中文标点。"""
    s = unicodedata.normalize("NFKC", s or "").lower()
    s = re.sub(r"[，。、；：！？（）【】《》\"'“”‘’,.;:!?()\[\]<>]", " ", s)
    return re.sub(r"\s+", " ", s).strip()


def compact(s):
    """去空白与连字符的紧凑形式，用于中文别名与粘连写法匹配。"""
    return re.sub(r"[\s\-_/]+", "", norm(s))


class Lexicon(object):
    def __init__(self):
        self.alias = {}        # 英文/带空格别名 -> (type, id, 原显示名)
        self.cjk = {}          # 紧凑别名 -> (type, id, 原显示名)
        self.names = {}        # (type, id) -> 显示名
        self.vendor_products = {}   # vendor_id -> set(product_id)
        self.product_vendor = {}    # product_id -> vendor_id
        self.load()

    def _add(self, typ, ident, alias, disp):
        a = norm(alias)
        if not a or len(a) < 2:
            return
        self.alias.setdefault(a, (typ, ident, disp))
        if re.search(r"[\u4e00-\u9fff]", alias):
            self.cjk.setdefault(compact(alias), (typ, ident, disp))
        self.names.setdefault((typ, ident), disp)

    def load(self):
        for r in _rows("Vendor.csv"):
            vid = r["id"]
            self._add("vendor", vid, vid, r["name"] or vid)
            self._add("vendor", vid, (r["name"] or vid).replace("_", " "), r["name"] or vid)
            for zh in VENDOR_ZH.get(vid, ()):
                self._add("vendor", vid, zh, r["name"] or vid)
            self.vendor_products.setdefault(vid, set())
        for r in _rows("Product.csv"):
            pid = r["id"]
            self._add("product", pid, r["display_name"], r["display_name"] or pid)
            self._add("product", pid, r["name"], r["display_name"] or pid)
            self._add("product", pid, pid, r["display_name"] or pid)
            self.vendor_products.setdefault(r["vendor_id"], set()).add(pid)
            self.product_vendor[pid] = r["vendor_id"]
            # 厂商+产品 的合写别名（"cisco ios xe"）
            vend = self.names.get(("vendor", r["vendor_id"]), r["vendor_id"])
            self._add("product", pid, "%s %s" % (vend, r["display_name"]), r["display_name"] or pid)
        for r in _rows("WeaknessType.csv"):
            self._add("weakness", r["id"], r["name_zh"], r["name_zh"] or r["name"])
            self._add("weakness", r["id"], r["name"], r["name"])
        for r in _rows("AttackPattern.csv"):
            self._add("attack", r["id"], r["name"], r["name"])
        for r in _rows("Vulnerability.csv"):
            self.names.setdefault(("cve", r["id"]), r["id"])

    # ------------------------------------------------------------------
    def scan(self, text):
        """在文本中做最长匹配扫描，返回 [(type, id, disp, span_len, matched_text)]。"""
        hits = []
        toks = norm(text).split(" ")
        used = [False] * len(toks)
        for i in range(len(toks)):
            for n in range(min(6, len(toks) - i), 0, -1):
                if any(used[i:i + n]):
                    continue
                key = " ".join(toks[i:i + n])
                got = self.alias.get(key)
                if got:
                    hits.append((got[0], got[1], got[2], n, key))
                    for j in range(i, i + n):
                        used[j] = True
                    break
        # 中文别名：在紧凑文本上做子串匹配（按长度降序，避免短词抢走长词）
        ctext = compact(text)
        taken = []
        for alias in sorted(self.cjk, key=len, reverse=True):
            if len(alias) < 2 or alias not in ctext:
                continue
            pos = ctext.find(alias)
            if any(a <= pos < b for a, b in taken):
                continue
            typ, ident, disp = self.cjk[alias]
            hits.append((typ, ident, disp, 0, alias))
            taken.append((pos, pos + len(alias)))
        return hits


_LEX = None


def lexicon():
    global _LEX
    if _LEX is None:
        _LEX = Lexicon()
    return _LEX


class LinkResult(dict):
    """链接结果容器：字段直接点号访问，便于模板填充与调试输出。"""

    def __getattr__(self, k):
        try:
            return self[k]
        except KeyError:
            raise AttributeError(k)

    @property
    def empty(self):
        return not any(self.get(k) for k in ("cve", "cwe", "capec", "vendors", "products"))


def link(text):
    lex = lexicon()
    res = LinkResult(cve=None, cwe=None, capec=None, vendors=[], products=[],
                     version=None, severity_level=None, min_score=None,
                     keyword=None, hits=[], ambiguous=[])

    m = RE_CVE.search(text or "")
    if m:
        cid = m.group(0).upper()
        if ("cve", cid) in lex.names:
            res["cve"] = cid
        else:
            # 编号格式合法但不在本图谱内：仍然传下去，由检索结果给「未收录」的明确答复
            res["cve"] = cid
    else:
        m = re.search(r"\bCVE-\d{1,3}\b", text or "", re.I)
        if m and not RE_CWE.search(text or ""):
            # 常见笔误：把 CWE-89 写成 CVE-89
            cid = m.group(0).upper()
            res["cwe"] = "CWE-" + cid.split("-")[1]
            res["hits"].append({"type": "weakness", "id": res["cwe"], "name": res["cwe"],
                                "matched": cid + "（按 CWE 解释）"})
    m = RE_CWE.search(text or "")
    if m:
        res["cwe"] = m.group(0).upper()
    else:
        m = re.search(r"\bCWE[ -]?(\d{1,5})\b", text or "", re.I)
        if m:
            res["cwe"] = "CWE-" + m.group(1)
    m = RE_CAPEC.search(text or "")
    if m:
        res["capec"] = m.group(0).upper()

    for typ, ident, disp, n, key in lex.scan(text or ""):
        res["hits"].append({"type": typ, "id": ident, "name": disp, "matched": key})
        if typ == "vendor" and ident not in res["vendors"]:
            res["vendors"].append(ident)
        elif typ == "product" and ident not in res["products"]:
            res["products"].append(ident)
        elif typ == "weakness" and not res["cwe"]:
            res["cwe"] = ident
        elif typ == "attack" and not res["capec"]:
            res["capec"] = ident

    # 产品 → 厂商：产品节点自带 BELONGS_TO 边，顺带补全厂商槽位
    for pid in res["products"]:
        vid = lex.product_vendor.get(pid)
        if vid and vid not in res["vendors"]:
            res["vendors"].append(vid)

    # 产品名跨厂商重名 → 记录歧义，供上层追问
    if res["products"]:
        by_name = {}
        for pid in res["products"]:
            by_name.setdefault(pid.split("/")[-1], []).append(pid)
        for name, ids in by_name.items():
            if len(ids) > 1:
                res["ambiguous"].append({"kind": "product", "name": name, "candidates": ids})

    for level, words in SEVERITY_WORDS:
        if any(w in (text or "").lower() for w in words):
            res["severity_level"] = level
            break

    m = RE_SCORE.search(text or "")
    if m:
        try:
            res["min_score"] = float(m.group(1))
        except ValueError:
            pass

    # 版本号只在同时出现产品时采纳，避免把评分/年份误当版本
    if res["products"]:
        m = RE_VERSION.search(text or "")
        if m and not RE_CVE.search(m.group(0)):
            res["version"] = m.group(0)
            res["products"] = [res["products"][0]]

    if not res["products"] and res["vendors"] and len(res["vendors"]) == 1:
        # 只提到厂商时，若该厂商只有一个产品，可直接落到产品
        ps = lex.vendor_products.get(res["vendors"][0]) or set()
        if len(ps) == 1:
            res["products"] = list(ps)

    return res