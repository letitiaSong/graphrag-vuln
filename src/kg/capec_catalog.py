# -*- coding: utf-8 -*-
"""解析 MITRE CAPEC XML 目录，输出攻击模式节点与 IMPLEMENTS（攻击模式实现弱点）关系。"""
import xml.etree.ElementTree as ET

CAPEC_XML = r"E:\工作\graphrag-vuln\data\raw_ref\capec_latest.xml"


def _local(tag):
    return tag.split("}")[-1]


def _text(e, name):
    for ch in e:
        if _local(ch.tag) == name:
            return " ".join((ch.text or "").split())
    return ""


def load_catalog(path=CAPEC_XML):
    root = ET.fromstring(open(path, "rb").read())
    nodes, edges = {}, []
    for e in root.iter():
        if _local(e.tag) != "Attack_Pattern":
            continue
        cid = "CAPEC-" + (e.get("ID") or "")
        nodes[cid] = {
            "id": cid,
            "name": e.get("Name") or "",
            "abstraction": e.get("Abstraction") or "",
            "status": e.get("Status") or "",
            "severity": _text(e, "Typical_Severity"),
            "likelihood": _text(e, "Likelihood_Of_Attack"),
            "description": _text(e, "Description")[:800],
        }
        for blk in e:
            if _local(blk.tag) != "Related_Weaknesses":
                continue
            for rw in blk:
                if _local(rw.tag) != "Related_Weakness":
                    continue
                cwe = "CWE-" + (rw.get("CWE_ID") or "")
                if cwe != "CWE-":
                    edges.append((cid, "IMPLEMENTS", cwe))
    return nodes, edges


if __name__ == "__main__":
    from collections import Counter
    n, e = load_catalog()
    print("nodes", len(n), "edges", len(e))
    print(Counter(r for _, r, _ in e))
    sample = list(n.values())[:3]
    for s in sample:
        print(s)
    print("distinct cwe referenced:", len({d for _, _, d in e}))