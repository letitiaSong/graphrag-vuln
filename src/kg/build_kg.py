# -*- coding: utf-8 -*-
"""知识图谱构建主流程：抽取 → 规范化 → 融合 → 校验 → 导出（供 TuGraph 导入）。

输入：data/raw/nvd/*.json（NVD CVE 2.0）、data/raw_ref/cwec_v5.1.xml、capec_latest.xml
输出：data/processed/vertices/*.csv、data/processed/edges/*.csv、_build/kg_stats.json
"""
import json
import os
import re
import sys
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from kg import cwe_catalog, capec_catalog, normalize as N  # noqa: E402
from kg.cwe_zh import CWE_ZH  # noqa: E402

ROOT = r"E:\工作\graphrag-vuln"
RAW = os.path.join(ROOT, "data", "raw", "nvd")
OUT_V = os.path.join(ROOT, "data", "processed", "vertices")
OUT_E = os.path.join(ROOT, "data", "processed", "edges")
BUILD = os.path.join(ROOT, "_build")
for d in (OUT_V, OUT_E, BUILD):
    os.makedirs(d, exist_ok=True)

REPORT = []


def log(m):
    print(m, flush=True)
    REPORT.append(str(m))


# ------------------------------------------------------------------ 容器
class KG:
    def __init__(self):
        self.v = defaultdict(dict)          # label -> {id: props}
        self.e = defaultdict(list)          # rel -> [(src, dst, props)]
        self.edge_seen = set()

    def node(self, label, nid, **props):
        cur = self.v[label].get(nid)
        if cur is None:
            cur = {"id": nid}
            self.v[label][nid] = cur
        cur.update({k: val for k, val in props.items() if val is not None})
        return cur

    def edge(self, rel, src, dst, **props):
        if src is None or dst is None or src == dst:
            return
        key = (rel, src, dst)
        if key in self.edge_seen:
            # 合并属性（例如同一漏洞对同一产品既来自 CPE 又来自 affected）
            for s, d, p in self.e[rel]:
                if s == src and d == dst:
                    p.update({k: val for k, val in props.items() if val})
                    return
            return
        self.edge_seen.add(key)
        self.e[rel].append((src, dst, props))

    def counts(self):
        return ({k: len(v) for k, v in self.v.items()},
                {k: len(v) for k, v in self.e.items()})


# ------------------------------------------------------------------ NVD 解析
def pick_metric(metrics):
    """CVSS 版本优先级 v3.1 > v3.0 > v4.0 > v2，返回 (version, score, severity, vector)。"""
    if not metrics:
        return None
    for key, ver in (("cvssMetricV31", "3.1"), ("cvssMetricV40", "4.0"),
                     ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        arr = metrics.get(key) or []
        if not arr:
            continue
        # 优先 Primary（NVD 官方评分），否则第一个
        best = next((m for m in arr if m.get("type") == "Primary"), arr[0])
        data = best.get("cvssData") or {}
        score = data.get("baseScore")
        sev = data.get("baseSeverity") or best.get("baseSeverity")
        if not sev and score is not None:
            sev = N.severity_of(score)
        return ver, score, (sev or "").upper() or None, data.get("vectorString")
    return None


def iter_pages():
    files = sorted(f for f in os.listdir(RAW) if f.endswith(".json"))
    for f in files:
        yield f, json.load(open(os.path.join(RAW, f), encoding="utf-8"))


def collect_vulns():
    """解析全部原始页，返回 vuln dict 列表（按 CVE 去重）。"""
    recs = {}
    stat = Counter()
    for fname, page in iter_pages():
        for item in page.get("vulnerabilities", []):
            c = item.get("cve") or {}
            cid = c.get("id")
            if not cid or cid in recs:
                continue
            stat["in"] += 1
            descs = c.get("descriptions") or []
            en = next((d.get("value") for d in descs if d.get("lang") == "en"), "") or ""
            ver, score, sev, vector = pick_metric(c.get("metrics")) or (None, None, None, None)
            if score is None:
                stat["no_cvss"] += 1
                continue
            cwes = []
            for w in c.get("weaknesses") or []:
                for d in w.get("description") or []:
                    val = (d.get("value") or "").strip()
                    if val.startswith("CWE-"):
                        cwes.append(val)
            cwes = sorted(set(cwes))
            recs[cid] = {
                "id": cid,
                "published": (c.get("published") or "")[:10],
                "modified": (c.get("lastModified") or "")[:10],
                "status": c.get("vulnStatus") or "",
                "source": c.get("sourceIdentifier") or "",
                "desc": " ".join(en.split()),
                "cwe": cwes,
                "cvss_version": ver,
                "score": score,
                "severity": sev or N.severity_of(score),
                "vector": vector or "",
                "affected": c.get("affected") or [],
                "configurations": c.get("configurations") or [],
                "references": c.get("references") or [],
            }
            stat["kept"] += 1
    log("[解析] 原始漏洞条目 %d，保留（有 CVSS 评分）%d，丢弃无评分 %d"
        % (stat["in"], stat["kept"], stat["no_cvss"]))
    return list(recs.values()), stat


# ------------------------------------------------------------------ CPE / affected 抽取
def _cpe_split(criteria):
    """拆 CPE 2.3 字符串，容忍 \\: 转义。"""
    s = criteria.strip()
    if not s.startswith("cpe:2.3:"):
        return None
    parts, buf, esc = [], [], False
    for ch in s[8:]:
        if esc:
            buf.append(ch)
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == ":":
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    parts.append("".join(buf))
    if len(parts) < 4:
        return None
    return parts  # [part, vendor, product, version, ...]


def extract_cpes(rec):
    out = []
    for cfg in rec["configurations"]:
        for node in cfg.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                if not m.get("vulnerable"):
                    continue
                p = _cpe_split(m.get("criteria") or "")
                if not p:
                    continue
                part, cvendor, cproduct, cversion = p[0], p[1], N._WS.sub(" ", p[2].replace("\\", "")), p[3]
                vid, _ = N.canon_vendor(cvendor)
                if not vid:
                    continue
                pslug, _, plat = N.canon_product(cproduct, part)
                if not pslug:
                    continue
                rng = []
                for k, label in (("versionStartIncluding", "≥"), ("versionStartExcluding", ">"),
                                 ("versionEndIncluding", "≤"), ("versionEndExcluding", "<")):
                    if m.get(k):
                        rng.append("%s%s" % (label, m[k]))
                out.append({
                    "vid": vid, "pslug": pslug, "platform": plat,
                    "version": None if cversion in ("*", "-") else N.norm_version(cversion),
                    "range": " ".join(rng),
                })
    return out


def extract_affected(rec):
    out = []
    for blk in rec["affected"]:
        for ad in blk.get("affectedData") or []:
            vid, vdisp = N.canon_vendor(ad.get("vendor"))
            pslug, pdisp, plat = N.canon_product(ad.get("product"))
            versions = []
            for v in ad.get("versions") or []:
                val = N.norm_version(v.get("version"))
                if N.version_ok(val):
                    versions.append(val)
                elif v.get("lessThan") and N.version_ok(N.norm_version(v["lessThan"])):
                    versions.append("<" + N.norm_version(v["lessThan"]))
                elif val in ("*", "-") and v.get("lessThan"):
                    versions.append("<" + N.norm_version(v["lessThan"]))
            out.append({"vid": vid, "vdisp": vdisp, "pslug": pslug,
                        "pdisp": pdisp, "platform": plat, "versions": versions})
    return out


# ------------------------------------------------------------------ 主流程
def uniq_ref_count(rec):
    """n_references 必须等于 REFERENCES 边的条数：按 ref_id 去重后再计数。"""
    ids = set()
    for r in rec.get("references") or []:
        url = N.clean(r.get("url"))
        if url:
            ids.add(N.ref_id(url))
    return len(ids)


def build():
    kg = KG()
    cwe_nodes, cwe_edges = cwe_catalog.load_catalog()
    capec_nodes, capec_edges = capec_catalog.load_catalog()
    log("[目录] CWE %d 个弱点 / %d 条关系；CAPEC %d 个攻击模式 / %d 条关系"
        % (len(cwe_nodes), len(cwe_edges), len(capec_nodes), len(capec_edges)))

    recs, stat = collect_vulns()

    # 1) 实体：漏洞
    n_inferred_vendor = 0
    prod_meta = defaultdict(lambda: {"disp": "", "platform": "application", "cv": Counter()})
    vendor_meta = defaultdict(lambda: {"disp": Counter(), "n": 0})
    used_cwe = Counter()
    ref_seen = {}
    version_edges = 0

    for rec in recs:
        attrs = N.parse_vector(rec["vector"])
        title = rec["desc"].split(". ")[0][:160] if rec["desc"] else rec["id"]
        kg.node(
            "Vulnerability", rec["id"],
            name=rec["id"], title=title, description=rec["desc"],
            published=rec["published"], last_modified=rec["modified"],
            year=rec["published"][:4], status=rec["status"], source=rec["source"],
            severity=rec["severity"], cvss_score=float(rec["score"]) if rec["score"] is not None else None,
            cvss_vector=rec["vector"], cvss_version=rec["cvss_version"],
            attack_vector=attrs.get("attack_vector"), attack_complexity=attrs.get("attack_complexity"),
            privileges_required=attrs.get("privileges_required"), user_interaction=attrs.get("user_interaction"),
            scope=attrs.get("scope"), confidentiality=attrs.get("confidentiality"),
            integrity=attrs.get("integrity"), availability=attrs.get("availability"),
            n_references=uniq_ref_count(rec), cwe_primary=(rec["cwe"][0] if rec["cwe"] else None),
        )
        kg.edge("HAS_SEVERITY", rec["id"], rec["severity"], score=rec["score"])

        # 2) 弱点
        for cwe in rec["cwe"]:
            if cwe in cwe_nodes:
                kg.edge("HAS_WEAKNESS", rec["id"], cwe)
                used_cwe[cwe] += 1

        # 3) 受影响产品：CPE 与 affected 双源融合
        cpes = extract_cpes(rec)
        affs = extract_affected(rec)
        cpe_vendors = {c["vid"] for c in cpes}
        # 融合规则 A：affected 厂商缺失而 CPE 只有单一厂商 → 继承
        for a in affs:
            if a["vid"] is None and len(cpe_vendors) == 1:
                a["vid"] = next(iter(cpe_vendors))
                a["inferred"] = True
                n_inferred_vendor += 1
        # 融合规则 B：同厂商下产品名互相包含 → 视为同一实体，统一到产品名更长者
        cpe_by_vendor = defaultdict(list)
        for c in cpes:
            cpe_by_vendor[c["vid"]].append(c)

        touched_products = {}
        for a in affs:
            if not a["vid"] or not a["pslug"]:
                continue
            target = None
            for c in cpe_by_vendor.get(a["vid"], []):
                s1, s2 = a["pslug"], c["pslug"]
                if s1 == s2 or (len(s1) >= 4 and s1 in s2) or (len(s2) >= 4 and s2 in s1):
                    target = c
                    break
            if target:
                pid = "%s/%s" % (target["vid"], target["pslug"])
                kg.edge("AFFECTS", rec["id"], pid, match="both", version_range=target["range"] or None)
                touched_products[pid] = target
            else:
                pid = "%s/%s" % (a["vid"], a["pslug"])
                kg.edge("AFFECTS", rec["id"], pid, match="affected")
                touched_products[pid] = {"vid": a["vid"], "pslug": a["pslug"],
                                         "platform": a["platform"], "range": "", "aff": a}
            prod_meta[pid]["disp"] = prod_meta[pid]["disp"] or (a["pdisp"] or a["pslug"])
            prod_meta[pid]["platform"] = prod_meta[pid]["platform"] or a["platform"]
            for v in a["versions"][:8]:
                status = "affected"
                ver = v.lstrip("<")
                kg.node("Version", "%s@%s" % (pid, N.slug(ver)), product_id=pid, value=ver,
                        sort_key=N.version_key(ver))
                kg.edge("AFFECTS_VERSION", rec["id"], "%s@%s" % (pid, N.slug(ver)),
                        status=status, range=("<" + ver) if v.startswith("<") else None)
                version_edges += 1

        for c in cpes:
            pid = "%s/%s" % (c["vid"], c["pslug"])
            if pid not in touched_products:
                kg.edge("AFFECTS", rec["id"], pid, match="cpe", version_range=c["range"] or None)
                touched_products[pid] = c
            prod_meta[pid]["disp"] = prod_meta[pid]["disp"] or c["pslug"].replace("_", " ")
            prod_meta[pid]["platform"] = c["platform"]
            if c["version"] and N.version_ok(c["version"]):
                kg.node("Version", "%s@%s" % (pid, N.slug(c["version"])), product_id=pid,
                        value=c["version"], sort_key=N.version_key(c["version"]))
                kg.edge("AFFECTS_VERSION", rec["id"], "%s@%s" % (pid, N.slug(c["version"])), status="affected")
                version_edges += 1

        for pid, meta in touched_products.items():
            prod_meta[pid]["cv"][rec["id"]] = 1
            kg.node("Product", pid, name=meta["pslug"].replace("_", " "),
                    display_name=prod_meta[pid]["disp"], vendor_id=meta["vid"],
                    platform=prod_meta[pid]["platform"])
            kg.node("Vendor", meta["vid"])
            kg.edge("BELONGS_TO", pid, meta["vid"])
            vendor_meta[meta["vid"]]["n"] += 1

        # 4) 引用
        for r in rec["references"]:
            url = N.clean(r.get("url"))
            if not url:
                continue
            rid = N.ref_id(url)
            if rid not in ref_seen:
                ref_seen[rid] = {"url": url, "domain": N.ref_domain(url),
                                 "tags": ",".join(r.get("tags") or [])}
                kg.node("Reference", rid, **ref_seen[rid])
            kg.edge("REFERENCES", rec["id"], rid, tag=",".join(r.get("tags") or []) or None)

    log("[漏洞] %d 条；受影响产品 %d 个；版本节点 %d 个；affected 厂商继承 %d 次"
        % (len(kg.v["Vulnerability"]), len(kg.v["Product"]), len(kg.v["Version"]), n_inferred_vendor))

    # 5) 补全厂商显示名
    for vid, node in kg.v["Vendor"].items():
        n_prod = len({p for p, d, _ in kg.e["BELONGS_TO"] if d == vid})
        node["name"] = node.get("name") or vid
        node["n_product"] = n_prod

    # 6) 弱点子图：被引用的 CWE + 其全部祖先
    parent = defaultdict(list)
    for s, rel, d in cwe_edges:
        if rel == "CHILD_OF":
            parent[s].append(d)
    keep = set(used_cwe)
    frontier = list(keep)
    while frontier:
        cur = frontier.pop()
        for p in parent.get(cur, []):
            if p not in keep and p in cwe_nodes:
                keep.add(p)
                frontier.append(p)
    for wid in keep:
        meta = cwe_nodes[wid]
        kg.node("WeaknessType", wid, name=meta["name"], name_zh=CWE_ZH.get(wid, ""),
                abstraction=meta["abstraction"], status=meta["status"],
                description=meta["description"], n_cve=used_cwe.get(wid, 0))
    for s, rel, d in cwe_edges:
        if s in keep and d in keep:
            kg.edge(rel, s, d)
    log("[弱点] 被引用 %d 个 CWE，连同祖先共 %d 个节点；关系 %d 条"
        % (len(used_cwe), len(keep), sum(len(v) for k, v in kg.e.items() if k in
                                        ("CHILD_OF", "CAN_PRECEDE", "PEER_OF", "REQUIRES", "CAN_ALSO_BE"))))

    # 7) 攻击模式：只保留能对应到图中弱点的
    n_capec = 0
    for cid, rel, cwe in capec_edges:
        if rel != "IMPLEMENTS" or cwe not in keep:
            continue
        meta = capec_nodes.get(cid)
        if not meta:
            continue
        kg.node("AttackPattern", cid, name=meta["name"], name_zh="",
                severity=meta["severity"], likelihood=meta["likelihood"],
                abstraction=meta["abstraction"], description=meta["description"])
        kg.edge("IMPLEMENTS", cid, cwe)
        n_capec += 1
    log("[攻击模式] 关联到图谱弱点的 CAPEC 节点 %d 个，IMPLEMENTS 关系 %d 条"
        % (len(kg.v["AttackPattern"]), n_capec))

    # 8) 弱点层级深度
    depth = {}

    def _depth(w, seen=None):
        if w in depth:
            return depth[w]
        seen = seen or set()
        if w in seen:
            return 0
        seen.add(w)
        ps = [p for p in parent.get(w, []) if p in keep]
        depth[w] = 0 if not ps else 1 + _depth(ps[0], seen)
        return depth[w]

    for w in keep:
        kg.v["WeaknessType"][w]["depth"] = _depth(w)

    # 9) 严重度字典
    for sid, zh, lo, hi in (("CRITICAL", "严重", 9.0, 10.0), ("HIGH", "高危", 7.0, 8.9),
                            ("MEDIUM", "中危", 4.0, 6.9), ("LOW", "低危", 0.1, 3.9),
                            ("NONE", "无", 0.0, 0.0)):
        kg.node("Severity", sid, name=sid, name_zh=zh, min_score=lo, max_score=hi)

    # 9.5) 产品 -HAS_VERSION-> 版本（版本弱实体挂到产品上）
    for vid, node in kg.v["Version"].items():
        pid = node.get("product_id")
        if pid and pid in kg.v["Product"]:
            kg.edge("HAS_VERSION", pid, vid)

    # 9.6) 知识融合：厂商 / 产品别名对齐
    fuse_aliases(kg)

    # 10) 冗余属性回填
    # 漏洞是否存在可用攻击模式（3 跳：Vuln -HAS_WEAKNESS-> CWE <-IMPLEMENTS- CAPEC）
    col_capec = Counter()
    for cid, cwe, _ in kg.e["IMPLEMENTS"]:
        col_capec[cwe] += 1
    for vid, node in kg.v["Vulnerability"].items():
        node["n_products"] = sum(1 for s, d, p in kg.e["AFFECTS"] if s == vid)
        node["n_weaknesses"] = sum(1 for s, d, p in kg.e["HAS_WEAKNESS"] if s == vid)
        node["has_attack_pattern"] = 1 if any(
            col_capec.get(w) for s, w, p in kg.e["HAS_WEAKNESS"] if s == vid) else 0

    return kg, used_cwe


def _alnum(s):
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def fuse_aliases(kg):
    """实体对齐：把仅大小写/分隔符/法律后缀不同的厂商合并。

    规则（写入报告"知识融合"一节）：
      R1 归一化键 = 去掉所有非字母数字字符后比较（andy_moyle ≡ andymoyle）；
      R2 平台限定词剥离（wordpress/xxx ≡ xxx）；
      R3 同一归一化键下保留产品数最多者为主实体，其余并入并记录 MERGE_LOG。
    产品随厂商一并重映射；合并后自动去重、删除自环。
    """
    vendors = kg.v["Vendor"]
    groups = defaultdict(list)
    for vid in vendors:
        groups[_alnum(vid)].append(vid)
    idmap = {}
    merges = []
    for key, vs in groups.items():
        if len(vs) < 2:
            continue
        keep = max(vs, key=lambda v: vendors[v].get("n_product", 0))
        for v in vs:
            if v != keep:
                idmap[v] = keep
                merges.append({"from": v, "to": keep, "products": vendors[v].get("n_product", 0)})

    if not idmap:
        log("[融合] 未发现可合并的厂商别名")
        return

    # 产品：厂商重映射后若与既有产品重名，则合并
    prod_groups = defaultdict(list)
    for pid in list(kg.v["Product"]):
        vendor_id, _, slug = pid.partition("/")
        nv = idmap.get(vendor_id, vendor_id)
        prod_groups[(nv, _alnum(slug))].append(pid)
    for (nv, _), pids in prod_groups.items():
        if len(pids) < 2:
            continue
        keep = max(pids, key=lambda p: kg.v["Product"][p].get("vendor_id") == nv)
        for p in pids:
            if p != keep:
                idmap[p] = keep

    # 版本节点随产品重映射
    for vid, node in list(kg.v["Version"].items()):
        pid = node.get("product_id")
        if pid in idmap:
            newp = idmap[pid]
            nid = "%s@%s" % (newp, vid.rsplit("@", 1)[-1])
            idmap[vid] = nid
            node["product_id"] = newp
            kg.v["Version"][nid] = node
            del kg.v["Version"][vid]

    # 重写边
    new_e = defaultdict(list)
    seen = set()
    for rel, arr in kg.e.items():
        for s, d, p in arr:
            ns = idmap.get(s, s)
            nd = idmap.get(d, d)
            if ns == nd:
                continue
            key = (rel, ns, nd)
            if key in seen:
                continue
            seen.add(key)
            new_e[rel].append((ns, nd, p))
    kg.e = new_e
    kg.edge_seen = seen

    # 重写顶点
    for label in ("Vendor", "Product"):
        newv = {}
        for nid, node in kg.v[label].items():
            nn = idmap.get(nid, nid)
            node["id"] = nn
            if label == "Vendor" and "vendor_id" in node:
                node["vendor_id"] = idmap.get(node["vendor_id"], node["vendor_id"])
            newv[nn] = node
        kg.v[label] = newv
    for nid, node in kg.v["Product"].items():
        node["vendor_id"] = idmap.get(node["vendor_id"], node["vendor_id"])

    log("[融合] 合并厂商 %d 组，示例：%s"
        % (len(merges), "; ".join("%s→%s" % (m["from"], m["to"]) for m in merges[:8])))
    json.dump(merges, open(os.path.join(BUILD, "merge_log.json"), "w", encoding="utf-8"),
              ensure_ascii=False, indent=1)


def validate(kg):
    """数据校验：悬空边、重复 id、自环、必需属性缺失。"""
    label_of = {}
    for label, nodes in kg.v.items():
        for nid in nodes:
            if nid in label_of:
                log("[校验] 重复节点 id: %s（%s / %s）" % (nid, label_of[nid], label))
            label_of[nid] = label
    dangling = []
    for rel, arr in kg.e.items():
        for s, d, p in arr:
            if s not in label_of:
                dangling.append((rel, s, "src"))
            if d not in label_of:
                dangling.append((rel, d, "dst"))
    empty_desc = sum(1 for n in kg.v["Vulnerability"].values() if not n.get("description"))
    no_prod = sum(1 for v, n in kg.v["Vulnerability"].items()
                  if not any(s == v for s, d, p in kg.e["AFFECTS"]))
    log("[校验] 节点总数 %d，边总数 %d，悬空端点 %d，无描述漏洞 %d，无受影响产品的漏洞 %d"
        % (len(label_of), sum(len(a) for a in kg.e.values()), len(dangling), empty_desc, no_prod))
    return {"dangling": dangling[:20], "n_dangling": len(dangling),
            "empty_desc": empty_desc, "no_product": no_prod}


def dump(kg, fname, cols):
    path = os.path.join(OUT_V, fname)
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(",".join(cols) + "\n")
        for nid, props in sorted(kg.v[fname.replace(".csv", "")].items()):
            row = []
            for c in cols:
                val = props.get(c, "")
                row.append(_csv(val))
            f.write(",".join(row) + "\n")
    return path


def _csv(v):
    if v is None:
        return ""
    s = str(v)
    if any(ch in s for ch in ',"\n\r'):
        s = '"' + s.replace('"', '""') + '"'
    return s


def dump_edges(kg, fname, rel, cols):
    path = os.path.join(OUT_E, fname)
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(",".join(["src", "dst"] + cols) + "\n")
        for s, d, p in kg.e[rel]:
            f.write(",".join([_csv(s), _csv(d)] + [_csv(p.get(c, "")) for c in cols]) + "\n")
    return path


VULN_COLS = ["id", "name", "title", "description", "published", "last_modified", "year", "status",
             "source", "severity", "cvss_score", "cvss_vector", "cvss_version", "attack_vector",
             "attack_complexity", "privileges_required", "user_interaction", "scope",
             "confidentiality", "integrity", "availability", "n_references", "n_products",
             "n_weaknesses", "has_attack_pattern", "cwe_primary"]
VENDOR_COLS = ["id", "name", "n_product"]
PRODUCT_COLS = ["id", "name", "display_name", "vendor_id", "platform"]
WEAKNESS_COLS = ["id", "name", "name_zh", "abstraction", "status", "description", "n_cve", "depth"]
CAPEC_COLS = ["id", "name", "name_zh", "severity", "likelihood", "abstraction", "description"]
REF_COLS = ["id", "url", "domain", "tags"]
VER_COLS = ["id", "product_id", "value", "sort_key"]
SEV_COLS = ["id", "name", "name_zh", "min_score", "max_score"]


def main():
    kg, used_cwe = build()
    problems = validate(kg)
    dump(kg, "Vulnerability.csv", VULN_COLS)
    dump(kg, "Vendor.csv", VENDOR_COLS)
    dump(kg, "Product.csv", PRODUCT_COLS)
    dump(kg, "WeaknessType.csv", WEAKNESS_COLS)
    dump(kg, "AttackPattern.csv", CAPEC_COLS)
    dump(kg, "Reference.csv", REF_COLS)
    dump(kg, "Version.csv", VER_COLS)
    dump(kg, "Severity.csv", SEV_COLS)

    dump_edges(kg, "AFFECTS.csv", "AFFECTS", ["match", "version_range"])
    dump_edges(kg, "BELONGS_TO.csv", "BELONGS_TO", [])
    dump_edges(kg, "HAS_VERSION.csv", "HAS_VERSION", [])
    dump_edges(kg, "HAS_WEAKNESS.csv", "HAS_WEAKNESS", [])
    dump_edges(kg, "CHILD_OF.csv", "CHILD_OF", [])
    dump_edges(kg, "CAN_PRECEDE.csv", "CAN_PRECEDE", [])
    dump_edges(kg, "PEER_OF.csv", "PEER_OF", [])
    dump_edges(kg, "REQUIRES.csv", "REQUIRES", [])
    dump_edges(kg, "CAN_ALSO_BE.csv", "CAN_ALSO_BE", [])
    dump_edges(kg, "IMPLEMENTS.csv", "IMPLEMENTS", [])
    dump_edges(kg, "HAS_SEVERITY.csv", "HAS_SEVERITY", ["score"])
    dump_edges(kg, "REFERENCES.csv", "REFERENCES", ["tag"])
    dump_edges(kg, "AFFECTS_VERSION.csv", "AFFECTS_VERSION", ["status", "range"])

    vc, ec = kg.counts()
    stats = {
        "vertices": vc, "edges": ec,
        "total_vertices": sum(vc.values()), "total_edges": sum(ec.values()),
        "cwe_referenced": len(used_cwe),
        "top_cwe": used_cwe.most_common(20),
        "severity": Counter(n["severity"] for n in kg.v["Vulnerability"].values()),
        "cvss_version": Counter(n["cvss_version"] for n in kg.v["Vulnerability"].values()),
        "top_vendors": Counter({v: sum(1 for s, d, p in kg.e["BELONGS_TO"] if d == v)
                                for v in kg.v["Vendor"]}).most_common(20),
        "validation": problems,
    }
    json.dump(stats, open(os.path.join(BUILD, "kg_stats.json"), "w", encoding="utf-8"),
              ensure_ascii=False, indent=2, default=str)
    open(os.path.join(BUILD, "build_log.txt"), "w", encoding="utf-8").write("\n".join(REPORT))
    log("\n[完成] 顶点 %d（%s）\n[完成] 边 %d（%s）"
        % (stats["total_vertices"], vc, stats["total_edges"], ec))
    print(json.dumps({"vertices": vc, "edges": ec}, ensure_ascii=False))


if __name__ == "__main__":
    main()