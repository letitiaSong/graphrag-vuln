# -*- coding: utf-8 -*-
"""从 data/processed 的 CSV 载入内存图存储（顶点 + 双向邻接表）。"""
import csv
import json
import os
from collections import defaultdict

ROOT = r"E:\工作\graphrag-vuln"
V_DIR = os.path.join(ROOT, "data", "processed", "vertices")
E_DIR = os.path.join(ROOT, "data", "processed", "edges")

VERTEX_FILES = {
    "Vulnerability": "Vulnerability.csv",
    "Vendor": "Vendor.csv",
    "Product": "Product.csv",
    "WeaknessType": "WeaknessType.csv",
    "AttackPattern": "AttackPattern.csv",
    "Reference": "Reference.csv",
    "Version": "Version.csv",
    "Severity": "Severity.csv",
}
EDGE_FILES = {
    "AFFECTS": "AFFECTS.csv",
    "BELONGS_TO": "BELONGS_TO.csv",
    "HAS_VERSION": "HAS_VERSION.csv",
    "HAS_WEAKNESS": "HAS_WEAKNESS.csv",
    "CHILD_OF": "CHILD_OF.csv",
    "CAN_PRECEDE": "CAN_PRECEDE.csv",
    "PEER_OF": "PEER_OF.csv",
    "REQUIRES": "REQUIRES.csv",
    "CAN_ALSO_BE": "CAN_ALSO_BE.csv",
    "IMPLEMENTS": "IMPLEMENTS.csv",
    "HAS_SEVERITY": "HAS_SEVERITY.csv",
    "REFERENCES": "REFERENCES.csv",
    "AFFECTS_VERSION": "AFFECTS_VERSION.csv",
}

NUMERIC = {"cvss_score", "n_references", "n_products", "n_weaknesses", "n_product",
           "n_cve", "depth", "score", "min_score", "max_score", "has_attack_pattern"}


def _cast(k, v):
    if v is None or v == "":
        return None
    if k in NUMERIC:
        try:
            f = float(v)
            return int(f) if f.is_integer() and k != "cvss_score" else f
        except ValueError:
            return v
    return v


class GraphStore:
    def __init__(self, v_dir=V_DIR, e_dir=E_DIR):
        self.v = {}                       # label -> {id: props}
        self.label_of = {}                # id -> label
        self.out = defaultdict(lambda: defaultdict(list))   # rel -> src -> [(dst, props)]
        self.inn = defaultdict(lambda: defaultdict(list))   # rel -> dst -> [(src, props)]
        self.rel_ends = {}                # rel -> (src_label, dst_label)
        self.load(v_dir, e_dir)

    def load(self, v_dir, e_dir):
        for label, fn in VERTEX_FILES.items():
            path = os.path.join(v_dir, fn)
            if not os.path.exists(path):
                continue
            with open(path, encoding="utf-8") as f:
                for row in csv.DictReader(f):
                    nid = row["id"]
                    props = {k: _cast(k, v) for k, v in row.items() if k != "id"}
                    props["id"] = nid
                    props["__label__"] = label
                    self.v.setdefault(label, {})[nid] = props
                    self.label_of[nid] = label
        for rel, fn in EDGE_FILES.items():
            path = os.path.join(e_dir, fn)
            if not os.path.exists(path):
                continue
            with open(path, encoding="utf-8") as f:
                for row in csv.DictReader(f):
                    s, d = row["src"], row["dst"]
                    props = {k: _cast(k, v) for k, v in row.items() if k not in ("src", "dst")}
                    self.out[rel][s].append((d, props))
                    self.inn[rel][d].append((s, props))
                    if rel not in self.rel_ends:
                        self.rel_ends[rel] = (self.label_of.get(s), self.label_of.get(d))

    # ------------------------------------------------------------- 查询辅助
    def node(self, nid):
        return self.v.get(self.label_of.get(nid), {}).get(nid)

    def label(self, nid):
        return self.label_of.get(nid)

    def neighbors(self, nid, rels, direction="out"):
        """返回 [(rel, dst, props)]；direction: out / in / both。"""
        res = []
        if direction in ("out", "both"):
            for rel, src_map in self.out.items():
                if rels and rel not in rels:
                    continue
                for d, p in src_map.get(nid, []):
                    res.append((rel, d, p))
        if direction in ("in", "both"):
            for rel, dst_map in self.inn.items():
                if rels and rel not in rels:
                    continue
                for s, p in dst_map.get(nid, []):
                    res.append((rel, s, p))
        return res

    def count(self):
        return {"vertices": {k: len(v) for k, v in self.v.items()},
                "edges": {r: sum(len(x) for x in m.values()) for r, m in self.out.items()},
                "total_vertices": sum(len(v) for v in self.v.values()),
                "total_edges": sum(sum(len(x) for x in m.values()) for m in self.out.values())}

    def save_stats(self, path):
        json.dump(self.count(), open(path, "w", encoding="utf-8"), ensure_ascii=False, indent=2)


if __name__ == "__main__":
    import time
    t = time.time()
    s = GraphStore()
    print(json.dumps(s.count(), ensure_ascii=False))
    print("load %.1fs" % (time.time() - t))