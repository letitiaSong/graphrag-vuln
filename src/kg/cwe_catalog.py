# -*- coding: utf-8 -*-
"""解析 MITRE CWE 5.x XML 目录，输出弱点节点与关系。"""
import os
import xml.etree.ElementTree as ET

CWE_XML = r"E:\工作\graphrag-vuln\data\raw_ref\cwec_v5.1.xml"


def _local(tag):
    return tag.split("}")[-1]


def load_catalog(path=CWE_XML):
    """返回 (nodes, edges)。edges 为 (src, rel, dst)。"""
    root = ET.fromstring(open(path, "rb").read())
    nodes, edges = {}, []
    for e in root.iter():
        if _local(e.tag) != "Weakness":
            continue
        wid = "CWE-" + e.get("ID")
        desc = ""
        for ch in e:
            if _local(ch.tag) == "Description":
                desc = " ".join((ch.text or "").split())
        nodes[wid] = {
            "id": wid,
            "name": e.get("Name") or "",
            "abstraction": e.get("Abstraction") or "",
            "status": e.get("Status") or "",
            "structure": e.get("Structure") or "",
            "description": desc[:800],
        }
        for rel_block in e:
            if _local(rel_block.tag) != "Related_Weaknesses":
                continue
            for rw in rel_block:
                if _local(rw.tag) != "Related_Weakness":
                    continue
                nature = rw.get("Nature")
                target = "CWE-" + (rw.get("CWE_ID") or "")
                if target == "CWE-":
                    continue
                rel = {
                    "ChildOf": "CHILD_OF",
                    "CanPrecede": "CAN_PRECEDE",
                    "CanAlsoBe": "CAN_ALSO_BE",
                    "PeerOf": "PEER_OF",
                    "Requires": "REQUIRES",
                    "StartsWith": "STARTS_WITH",
                }.get(nature)
                if rel:
                    edges.append((wid, rel, target))
    # 去重
    seen, uniq = set(), []
    for e in edges:
        if e not in seen:
            seen.add(e)
            uniq.append(e)
    return nodes, uniq


def ancestors(nodes, edges, start, limit=8):
    """沿 CHILD_OF 向上收集祖先，返回从 start 到根的列表。"""
    parent = {}
    for s, r, d in edges:
        if r == "CHILD_OF":
            parent.setdefault(s, []).append(d)
    out, cur, seen = [], start, set()
    while cur and cur not in seen and len(out) < limit:
        out.append(cur)
        seen.add(cur)
        ps = parent.get(cur) or []
        cur = ps[0] if ps else None
    return out


if __name__ == "__main__":
    n, e = load_catalog()
    from collections import Counter
    print("nodes", len(n), "edges", len(e))
    print(Counter(r for _, r, _ in e))
    print("missing node refs:", len({d for _, _, d in e} - set(n)))
    print(ancestors(n, e, "CWE-7208" if "CWE-7208" in n else "CWE-120"))
    print(os.path.getsize(CWE_XML))