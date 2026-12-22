# -*- coding: utf-8 -*-
"""FastAPI 服务：前后端一体化的 GraphRAG 智能问答接口。

启动：
    cd graphrag-vuln
    python -m uvicorn api.app:app --host 127.0.0.1 --port 8000
    浏览器打开 http://127.0.0.1:8000

接口：
    GET  /                     前端页面
    GET  /api/health           健康检查（含当前图后端）
    GET  /api/stats            图谱与查询集规模
    GET  /api/queries          查询注册表
    GET  /api/queries/{qid}    单条查询的 Cypher
    POST /api/query/{qid}      直接执行某条查询（参数化）
    POST /api/ask              GraphRAG 问答（多轮，带证据）
    POST /api/reset            清空某会话上下文
    GET  /api/graph/{cve}      以漏洞为中心的子图（前端可视化用）
"""
import csv
import json
import os
import sys
import time

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.dirname(HERE)
ROOT = os.path.dirname(SRC)
if SRC not in sys.path:
    sys.path.insert(0, SRC)

from graph.base import get_backend          # noqa: E402
from rag import queries as Q                # noqa: E402
from rag.pipeline import Pipeline           # noqa: E402

WEB = os.path.join(HERE, "web")
BUILD = os.path.join(ROOT, "_build")

app = FastAPI(title="漏洞知识图谱 GraphRAG 问答系统", version="1.0")
_pipe = None


def pipe():
    global _pipe
    if _pipe is None:
        _pipe = Pipeline()
    return _pipe


def kg_stats():
    p = os.path.join(BUILD, "kg_stats.json")
    if os.path.isfile(p):
        with open(p, encoding="utf-8") as f:
            return json.load(f)
    return {}


@app.get("/api/health")
def health():
    be = get_backend()
    try:
        ok = bool(be.health())
    except Exception as e:                       # pragma: no cover
        ok = False
        return JSONResponse({"ok": False, "backend": be.name, "error": str(e)},
                            status_code=503)
    return {"ok": ok, "backend": be.name, "graph": getattr(be, "graph", "local")}


@app.get("/api/stats")
def stats():
    st = Q.stats()
    kg = kg_stats()
    return {
        "kg": kg,
        "queries": st,
        "entities": len(kg.get("vertices", {})),
        "relations": len(kg.get("edges", {})),
        "backend": get_backend().name,
    }


@app.get("/api/queries")
def list_queries():
    return [{"id": q["id"], "name": q["name"], "title": q["title"], "intent": q["intent"],
             "hops": q["hops"], "scenario": q["scenario"], "slots": q["slots"],
             "desc": q["desc"]} for q in Q.QUERIES]


@app.get("/api/queries/{qid}")
def get_query(qid: str):
    q = Q.BY_ID.get(qid.upper())
    if not q:
        return JSONResponse({"error": "查询不存在: %s" % qid}, status_code=404)
    return {"id": q["id"], "title": q["title"], "cypher": q["cypher"],
            "slots": q["slots"], "hops": q["hops"]}


@app.post("/api/query/{qid}")
async def run_query(qid: str, req: Request):
    q = Q.BY_ID.get(qid.upper())
    if not q:
        return JSONResponse({"error": "查询不存在: %s" % qid}, status_code=404)
    body = {}
    try:
        body = await req.json()
    except Exception:
        pass
    params = {k: body.get(k) for k in q["slots"] if body.get(k) not in (None, "")}
    t0 = time.time()
    rows = get_backend().query(q["cypher"], params)
    return {"id": q["id"], "params": params, "rows": rows[:50],
            "row_count": len(rows), "ms": round((time.time() - t0) * 1000, 2)}


@app.post("/api/ask")
async def ask(req: Request):
    body = await req.json()
    question = (body.get("question") or "").strip()
    sid = body.get("sid") or "web"
    if not question:
        return JSONResponse({"error": "问题不能为空"}, status_code=400)
    res = pipe().ask(question, sid=sid, debug=bool(body.get("debug")))
    return res


@app.post("/api/reset")
async def reset(req: Request):
    body = await req.json()
    pipe().reset(body.get("sid") or "web")
    return {"ok": True, "sid": body.get("sid") or "web"}


@app.get("/api/graph/{cve}")
def graph(cve: str):
    """以漏洞为中心构造 1~2 跳子图，供前端做关联分析视图。"""
    cve = cve.strip().upper()
    be = get_backend()
    nodes, edges = [], []
    nodes.append({"id": cve, "label": "Vulnerability", "name": cve})

    def add(nid, label, name):
        if nid and not any(n["id"] == nid for n in nodes):
            nodes.append({"id": nid, "label": label, "name": name or nid})

    def link(a, b, rel):
        if a and b:
            edges.append({"source": a, "target": b, "rel": rel})

    q = [
        ("MATCH (v:Vulnerability {id:$cve})-[:HAS_WEAKNESS]->(w:WeaknessType)"
         " RETURN w.id AS id, w.name_zh AS name_zh, w.name AS name", "HAS_WEAKNESS"),
        ("MATCH (v:Vulnerability {id:$cve})-[:AFFECTS]->(p:Product)"
         " RETURN p.id AS id, p.display_name AS name", "AFFECTS"),
        ("MATCH (v:Vulnerability {id:$cve})-[:HAS_WEAKNESS]->(w:WeaknessType)"
         "<-[:IMPLEMENTS]-(a:AttackPattern) RETURN w.id AS cwe, a.id AS id, a.name AS name",
         "IMPLEMENTS"),
        ("MATCH (v:Vulnerability {id:$cve})-[:AFFECTS]->(p:Product)"
         "-[:BELONGS_TO]->(ve:Vendor) RETURN p.id AS product, ve.id AS id, ve.name AS name",
         "BELONGS_TO"),
    ]
    for cypher, rel in q:
        try:
            rows = be.query(cypher, {"cve": cve})
        except Exception:
            rows = []
        for r in rows:
            if rel == "HAS_WEAKNESS":
                add(r.get("id"), "WeaknessType", r.get("name_zh") or r.get("name"))
                link(cve, r.get("id"), rel)
            elif rel == "AFFECTS":
                add(r.get("id"), "Product", r.get("name"))
                link(cve, r.get("id"), rel)
            elif rel == "IMPLEMENTS":
                add(r.get("id"), "AttackPattern", r.get("name"))
                link(r.get("cwe"), r.get("id"), rel)
            elif rel == "BELONGS_TO":
                add(r.get("id"), "Vendor", r.get("name"))
                link(r.get("product"), r.get("id"), rel)

    # 漏洞自身属性（用于卡片展示）
    try:
        prof = be.query("MATCH (v:Vulnerability {id:$cve}) RETURN v.title AS title,"
                        " v.cvss_score AS score, v.severity AS severity,"
                        " v.attack_vector AS attack_vector, v.published AS published",
                        {"cve": cve})
    except Exception:
        prof = []
    return {"cve": cve, "nodes": nodes, "edges": edges,
            "profile": prof[0] if prof else {}, "backend": be.name}


@app.get("/")
def index():
    return FileResponse(os.path.join(WEB, "index.html"))


app.mount("/static", StaticFiles(directory=WEB), name="static")