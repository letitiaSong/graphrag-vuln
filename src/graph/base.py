# -*- coding: utf-8 -*-
"""图数据库后端抽象接口。

设计目标：上层 GraphRAG 只依赖 query(cypher, params)，因此同一份 Cypher
既可以在 TuGraph 上执行，也可以在本地嵌入式引擎上执行（便于离线演示）。
"""
import os


class GraphBackend:
    name = "base"

    def query(self, cypher, params=None, limit=None):
        """执行只读 Cypher，返回 [{列名: 值}, ...]。"""
        raise NotImplementedError

    def execute(self, cypher, params=None):
        """执行写操作，返回受影响信息。"""
        raise NotImplementedError

    def stats(self):
        raise NotImplementedError

    def health(self):
        raise NotImplementedError

    def close(self):
        pass


def get_backend(kind=None, **kw):
    kind = (kind or os.environ.get("GRAPH_BACKEND") or "local").lower()
    if kind == "tugraph":
        from .tugraph import TuGraphBackend
        return TuGraphBackend(
            url=os.environ.get("TUGRAPH_URL", "http://127.0.0.1:7070"),
            user=os.environ.get("TUGRAPH_USER", "admin"),
            password=os.environ.get("TUGRAPH_PASSWORD", "73@TuGraph"),
            graph=os.environ.get("TUGRAPH_GRAPH", "default"),
            **kw,
        )
    from .local import LocalBackend
    return LocalBackend(**kw)