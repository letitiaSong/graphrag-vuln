# -*- coding: utf-8 -*-
"""本地嵌入式后端：读取与 TuGraph 完全相同的 CSV 导入产物，执行同一批 Cypher。

存在的意义：评测环境没有 Docker/WSL 时系统仍可完整运行；接入 TuGraph 时
只需把 GRAPH_BACKEND 设为 tugraph，上层代码零改动。
"""
import threading

from .base import GraphBackend
from .cypher import Executor
from .store import GraphStore

_LOCK = threading.Lock()
_CACHE = {}


class LocalBackend(GraphBackend):
    name = "local"

    def __init__(self, **kw):
        key = "store"
        if key not in _CACHE:
            with _LOCK:
                if key not in _CACHE:
                    _CACHE[key] = GraphStore()
        self.store = _CACHE[key]
        self.exec = Executor(self.store)

    def query(self, cypher, params=None, limit=None):
        rows = self.exec.run(cypher, params or {})
        return rows[:limit] if limit else rows

    def execute(self, cypher, params=None):
        raise NotImplementedError("本地后端为只读镜像，写入请通过 TuGraph 导入")

    def stats(self):
        return self.store.count()

    def health(self):
        c = self.store.count()
        return {"backend": "local", "ok": True, "vertices": c["total_vertices"],
                "edges": c["total_edges"]}