# -*- coding: utf-8 -*-
"""TuGraph 后端：通过 HTTP Cypher 接口访问 TuGraph 图数据库。

TuGraph 的 REST 返回是列式结构（header.columnNames + result 二维数组），
这里统一转换成 [{列名: 值}]，与本地后端保持同一契约，上层无需分支。
"""
import base64
import json
import urllib.error
import urllib.request

from .base import GraphBackend

VERTEX_LABELS = ["Vulnerability", "Vendor", "Product", "WeaknessType", "AttackPattern",
                 "Severity", "Reference", "Version"]
EDGE_LABELS = ["AFFECTS", "BELONGS_TO", "HAS_VERSION", "AFFECTS_VERSION", "HAS_WEAKNESS",
               "CHILD_OF", "CAN_PRECEDE", "PEER_OF", "CAN_ALSO_BE", "REQUIRES",
               "IMPLEMENTS", "REFERENCES", "HAS_SEVERITY"]


class TuGraphBackend(GraphBackend):
    name = "tugraph"

    def __init__(self, url="http://127.0.0.1:7070", user="admin",
                 password="73@TuGraph", graph="default", timeout=30, **kw):
        self.url = url.rstrip("/")
        self.user = user
        self.password = password
        self.graph = graph
        self.timeout = timeout
        token = base64.b64encode(("%s:%s" % (user, password)).encode("utf-8")).decode("ascii")
        self._auth = "Basic " + token

    # ------------------------------------------------------------------
    def _post(self, payload):
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(self.url + "/cypher", data=data, method="POST")
        req.add_header("Content-Type", "application/json")
        req.add_header("Authorization", self._auth)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", "replace")
            raise RuntimeError("TuGraph HTTP %s: %s" % (e.code, body[:400]))
        except urllib.error.URLError as e:
            raise RuntimeError("无法连接 TuGraph（%s）：%s；请确认容器已启动且端口 7070 可访问"
                               % (self.url, e.reason))
        try:
            return json.loads(body)
        except ValueError:
            raise RuntimeError("TuGraph 返回非 JSON：%s" % body[:400])

    @staticmethod
    def _to_rows(obj):
        """兼容列式与行式两种返回。"""
        if isinstance(obj, list):
            return obj
        if not isinstance(obj, dict):
            return []
        hdr = obj.get("header") or {}
        cols = hdr.get("columnNames") or obj.get("columnNames")
        res = obj.get("result")
        if res is None:
            res = obj.get("results")
        if isinstance(res, list) and cols:
            if res and isinstance(res[0], list) and len(res[0]) == len(cols):
                return [dict(zip(cols, r)) for r in res]
            if res and isinstance(res[0], dict):
                return res
            return []
        if isinstance(res, list):
            return [r for r in res if isinstance(r, dict)]
        return []

    def _run(self, cypher, params=None):
        payload = {"query": cypher, "parameters": params or {}, "graph": self.graph}
        obj = self._post(payload)
        err = obj.get("error_message") or obj.get("errorMessage") or obj.get("error")
        if err:
            raise RuntimeError("TuGraph 执行失败：%s" % str(err)[:400])
        if isinstance(obj, dict) and obj.get("success") is False:
            raise RuntimeError("TuGraph 执行失败：%s" % str(obj)[:400])
        return self._to_rows(obj)

    # ------------------------------------------------------------------
    def query(self, cypher, params=None, limit=None):
        rows = self._run(cypher, params)
        return rows[:limit] if limit else rows

    def execute(self, cypher, params=None):
        return self._run(cypher, params)

    def stats(self):
        out = {"vertices": {}, "edges": {}, "total_vertices": 0, "total_edges": 0}
        for lbl in VERTEX_LABELS:
            try:
                r = self._run("MATCH (n:%s) RETURN count(n) AS n" % lbl)
                n = int(list(r[0].values())[0]) if r else 0
            except Exception:
                n = 0
            out["vertices"][lbl] = n
            out["total_vertices"] += n
        for rel in EDGE_LABELS:
            try:
                r = self._run("MATCH ()-[e:%s]->() RETURN count(e) AS n" % rel)
                n = int(list(r[0].values())[0]) if r else 0
            except Exception:
                n = 0
            out["edges"][rel] = n
            out["total_edges"] += n
        return out

    def health(self):
        try:
            rows = self._run("MATCH (n:Vulnerability) RETURN count(n) AS n")
            n = int(list(rows[0].values())[0]) if rows else 0
            return {"backend": "tugraph", "ok": True, "url": self.url,
                    "graph": self.graph, "vulnerability": n}
        except Exception as e:
            return {"backend": "tugraph", "ok": False, "url": self.url, "error": str(e)}

    def close(self):
        pass