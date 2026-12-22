# -*- coding: utf-8 -*-
"""实体规范化：厂商 / 产品 / 版本 / 引用来源的清洗与对齐规则。

这里集中了知识融合阶段最关键的启发式规则，报告"数据处理与知识图谱构建"一章
直接引用本文件的规则表。
"""
import hashlib
import re

# ---------------------------------------------------------------- 通用清洗
_WS = re.compile(r"\s+")
_NON_ALNUM = re.compile(r"[^0-9a-z\u4e00-\u9fff]+")

MISSING = {"", "n/a", "na", "none", "unknown", "unspecified", "-", "*", "not applicable", "no info"}

# 企业法律后缀：只在词尾出现时剥离，剥离后仍保留主体词
LEGAL_SUFFIX = [
    "incorporated", "inc", "corporation", "corp", "company", "co",
    "limited", "ltd", "llc", "llp", "lp", "plc", "pty", "gmbh", "ag",
    "kg", "se", "sa", "sas", "sarl", "sl", "srl", "spa", "bv", "nv",
    "ab", "as", "oy", "aps", "kk", "pte", "sdn", "bhd",
]

# 人工别名表：清洗后仍不同名、但确定是同一实体的
VENDOR_ALIAS = {
    "cisco systems": "cisco",
    "international business machines": "ibm",
    "hewlett packard enterprise development": "hpe",
    "hewlett packard enterprise": "hpe",
    "hewlett packard": "hp",
    "hp development company": "hp",
    "linux kernel": "linux",
    "the apache software foundation": "apache",
    "apache software foundation": "apache",
    "microsoft windows": "microsoft",
    "red hat": "redhat",
    "redhat": "redhat",
    "vmware": "vmware",
    "sap se": "sap",
    "fortinet": "fortinet",
    "d-link": "dlink",
    "dlink": "dlink",
    "totolink": "totolink",
    "tenda": "tenda",
    "zyxel": "zyxel",
    "netgear": "netgear",
    "tp-link": "tplink",
    "tplink": "tplink",
    "hikvision": "hikvision",
    "dahua": "dahua",
    "samsung mobile": "samsung",
    "samsung electronics": "samsung",
    "qualcomm, inc.": "qualcomm",
    "google llc": "google",
    "google chrome": "google",
    "apple inc.": "apple",
    "oracle corporation": "oracle",
    "ibm corporation": "ibm",
    "cisco": "cisco",
    "adobe": "adobe",
}

# 产品别名：把 affected 里常见的"产品+版本/版本族"写法对齐到 CPE 产品
PRODUCT_ALIAS = {
    "sql server": "sql_server",
    "windows server": "windows_server",
    "internet explorer": "internet_explorer",
    "edge chromium": "edge_chromium",
    "chrome": "chrome",
    "android": "android",
}

PLATFORM = {"a": "application", "o": "operating_system", "h": "hardware"}


def clean(s):
    """基础清洗：去首尾空白、压缩空格。"""
    if s is None:
        return ""
    return _WS.sub(" ", str(s)).strip()


def is_missing(s):
    return clean(s).lower().strip(" .") in MISSING


def strip_legal_suffix(name):
    toks = name.split(" ")
    while toks and toks[-1].strip(".,") in LEGAL_SUFFIX:
        toks = toks[:-1]
    return " ".join(toks).strip(" ,.")


def slug(s):
    """生成稳定 id 片段：小写、非字母数字折叠为下划线。"""
    s = clean(s).lower()
    s = s.replace("_", " ")
    s = _NON_ALNUM.sub("_", s)
    s = re.sub(r"_+", "_", s).strip("_")
    return s


def canon_vendor(raw):
    """返回 (vendor_id, display_hint)；无法判定返回 (None, None)。"""
    if is_missing(raw):
        return None, None
    disp = clean(raw).strip(" ,.;")
    key = strip_legal_suffix(clean(raw).lower().replace("_", " ")).strip(" ,.;")
    key = _WS.sub(" ", key)
    key = VENDOR_ALIAS.get(key, key)
    vid = slug(key)
    if not vid:
        return None, None
    return vid, disp


def canon_product(raw, platform="a"):
    """产品名规范化，返回 (slug, display_hint, platform)。"""
    if is_missing(raw):
        return None, None, platform
    disp = clean(raw).strip(" ,.;")
    s = slug(raw)
    if not s:
        return None, None, platform
    s = PRODUCT_ALIAS.get(s.replace("_", " "), s)
    return s, disp, PLATFORM.get(platform, "application")


def version_key(v):
    """版本号可比排序键（用于"最新版本"等问题）。"""
    parts = re.findall(r"\d+", str(v))
    return tuple(int(p) for p in parts[:6]) or (0,)


_VER_OP = re.compile(r"^\s*(<=|>=|<|>|=|~=|\^|~)\s*")


def norm_version(v):
    """版本号规范化：去掉内部空白，并把 CNA 写在值里的比较符规整为前缀。

    原始 NVD 数据存在 `"< 2.0.0.beta.12"`、`" 3.9.2"`、`"= 1.2"` 这类脏值，
    统一为 `<2.0.0.beta.12` / `3.9.2` / `1.2`，否则同一版本会分裂成多个节点。
    """
    s = clean(v)
    if not s:
        return ""
    m = _VER_OP.match(s)
    if m:
        op = m.group(1)
        op = {"~=": ">=", "^": ">=", "~": ">="}.get(op, op)
        rest = _strip_v(clean(s[m.end():]))
        return op + rest if rest else ""
    # CNA 常把版本写成 v2.0.0，与 2.0.0 指同一版本，去掉前导 v 以免节点分裂
    return _strip_v(s)


def _strip_v(s):
    return re.sub(r"^[vV](?=\d)", "", s)


def version_ok(v):
    if is_missing(v):
        return False
    v = clean(v)
    return bool(re.search(r"\d", v))


def ref_id(url):
    return "ref_" + hashlib.sha1(clean(url).encode("utf-8")).hexdigest()[:16]


def ref_domain(url):
    m = re.match(r"https?://([^/]+)", clean(url))
    host = m.group(1).lower() if m else ""
    return re.sub(r"^www\.", "", host)


def severity_of(score):
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "NONE"
    if s >= 9.0:
        return "CRITICAL"
    if s >= 7.0:
        return "HIGH"
    if s >= 4.0:
        return "MEDIUM"
    if s > 0:
        return "LOW"
    return "NONE"


def parse_vector(vector):
    """从 CVSS v3 向量串解析出 6 个基础维度。"""
    out = {}
    keymap = {"AV": "attack_vector", "AC": "attack_complexity", "PR": "privileges_required",
              "UI": "user_interaction", "S": "scope", "C": "confidentiality",
              "I": "integrity", "A": "availability"}
    for part in clean(vector).split("/"):
        if ":" not in part:
            continue
        k, v = part.split(":", 1)
        if k in keymap:
            out[keymap[k]] = v
    return out


VECTOR_CN = {
    "AV": {"N": "网络", "A": "相邻网络", "L": "本地", "P": "物理"},
    "AC": {"L": "低", "H": "高"},
    "PR": {"N": "无需", "L": "低", "H": "高"},
    "UI": {"N": "无需", "R": "需要"},
    "S": {"U": "不变", "C": "改变"},
    "C": {"H": "高", "L": "低", "N": "无"},
    "I": {"H": "高", "L": "低", "N": "无"},
    "A": {"H": "高", "L": "低", "N": "无"},
}