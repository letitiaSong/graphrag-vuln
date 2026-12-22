# -*- coding: utf-8 -*-
"""测试集自动评测：意图准确率、槽位准确率、检索命中率、拒答正确率、延迟分布。

用法：python tests/eval.py [--json out.json]
"""
import io
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SRC = os.path.join(ROOT, "src")
sys.path.insert(0, SRC)

from rag.pipeline import Pipeline        # noqa: E402


def same_value(exp, got):
    """数字按数值比较，其余按规范化字符串比较。"""
    if got is None:
        return False
    try:
        return abs(float(exp) - float(got)) < 1e-6
    except (TypeError, ValueError):
        pass
    return str(exp).strip().lower() == str(got).strip().lower()


def slots_ok(exp, got):
    if not exp:
        return True, []
    bad = []
    for k, v in exp.items():
        if not same_value(v, (got or {}).get(k)):
            bad.append("%s: 期望 %s 实际 %s" % (k, v, (got or {}).get(k)))
    return (not bad), bad


def run_single(pipe, item, rows):
    t0 = time.time()
    r = pipe.ask(item["q"], sid="eval-" + item["id"])
    ms = (time.time() - t0) * 1000
    if r["refused"]:
        if item.get("expect_refuse"):
            rows.append(dict(item, actual_intent=r["intent"], pass_intent=True, pass_slots=True,
                             pass_rows=True, rows=0, ms=ms, refused=True, note="按预期拒答"))
            return
        rows.append(dict(item, actual_intent=r["intent"], pass_intent=False, pass_slots=False,
                         pass_rows=False, rows=0, ms=ms, refused=True, note="意外拒答"))
        return
    ok_i = r["intent"] == item["intent"]
    ok_s, bad = slots_ok(item.get("params"), r["params"])
    ok_r = (r["row_count"] or 0) > 0 or bool(item.get("allow_empty"))
    rows.append(dict(item, actual_intent=r["intent"], pass_intent=ok_i, pass_slots=ok_s,
                     pass_rows=ok_r, rows=r["row_count"], ms=ms, refused=False,
                     note="; ".join(bad)))


def run_multi(pipe, group, rows):
    pipe.reset(group["sid"])
    for i, t in enumerate(group["turns"], 1):
        t0 = time.time()
        r = pipe.ask(t["q"], sid=group["sid"])
        ms = (time.time() - t0) * 1000
        ok_i = (not r["refused"]) and r["intent"] == t["intent"]
        ok_s, bad = slots_ok(t.get("params"), r["params"])
        rows.append(dict(id="%s-T%d" % (group["id"], i), q=t["q"], intent=t["intent"],
                         params=t.get("params") or {}, actual_intent=r["intent"],
                         pass_intent=ok_i, pass_slots=ok_s,
                         pass_rows=(r["row_count"] or 0) > 0, rows=r["row_count"],
                         ms=ms, refused=r["refused"], note="; ".join(bad) + ("" if not r["refused"] else "拒答")))


def pct(a, b):
    return round(100.0 * a / b, 1) if b else 0.0


def summarize(rows, refuse_rows):
    asked = [r for r in rows if not r.get("refused_expected_only")]
    n = len(asked)
    ni = sum(1 for r in asked if r["pass_intent"])
    ns = sum(1 for r in asked if r["pass_slots"])
    nr = sum(1 for r in asked if r["pass_rows"])
    lat = sorted(r["ms"] for r in asked) or [0]
    return {
        "total_questions": n + len(refuse_rows),
        "single_turn": len([r for r in asked if "-T" not in str(r["id"])]),
        "multi_turn": len([r for r in asked if "-T" in str(r["id"])]),
        "intent_acc": pct(ni, n),
        "slot_acc": pct(ns, n),
        "retrieval_hit": pct(nr, n),
        "refuse_acc": pct(sum(1 for r in refuse_rows if r["pass_intent"]), len(refuse_rows)),
        "all_pass": pct(sum(1 for r in asked if r["pass_intent"] and r["pass_slots"] and r["pass_rows"]), n),
        "latency_avg_ms": round(sum(lat) / len(lat), 1),
        "latency_p50_ms": round(lat[len(lat) // 2], 1),
        "latency_p95_ms": round(lat[min(len(lat) - 1, int(len(lat) * 0.95))], 1),
        "latency_max_ms": round(max(lat), 1),
        "intent_miss": [{"id": r["id"], "q": r["q"], "expect": r["intent"], "got": r["actual_intent"]}
                        for r in asked if not r["pass_intent"]],
        "slot_miss": [{"id": r["id"], "q": r["q"], "note": r["note"]}
                      for r in asked if r["pass_intent"] and not r["pass_slots"]],
        "row_miss": [{"id": r["id"], "q": r["q"], "note": r["note"] or "0 行"}
                     for r in asked if r["pass_intent"] and not r["pass_rows"]],
        "refuse_miss": [{"id": r["id"], "q": r["q"], "got": r["actual_intent"]}
                        for r in refuse_rows if not r["pass_intent"]],
    }


def main():
    qs = json.load(io.open(os.path.join(HERE, "questions.json"), encoding="utf-8"))
    pipe = Pipeline()
    rows, refuse_rows = [], []

    for item in qs["single"]:
        run_single(pipe, item, rows)
    for g in qs["multi"]:
        run_multi(pipe, g, rows)
    for item in qs["refuse"]:
        item = dict(item, expect_refuse=True)
        n0 = len(rows)
        t0 = time.time()
        r = pipe.ask(item["q"], sid="eval-" + item["id"])
        ms = (time.time() - t0) * 1000
        refuse_rows.append(dict(id=item["id"], q=item["q"], expect="拒答", actual_intent=r["intent"],
                                pass_intent=r["refused"], pass_slots=True, pass_rows=True,
                                rows=0, ms=ms, refused=r["refused"],
                                note=(r.get("refuse_reason") or "")))
        assert len(rows) == n0

    stats = summarize(rows, refuse_rows)
    report = {"stats": stats, "rows": rows, "refuse": refuse_rows}
    out = os.path.join(ROOT, "_build", "eval_result.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    io.open(out, "w", encoding="utf-8").write(json.dumps(report, ensure_ascii=False, indent=1))

    print("问题总数 %d（单轮 %d / 多轮 %d / 拒答 %d）" % (
        stats["total_questions"], stats["single_turn"], stats["multi_turn"], len(refuse_rows)))
    print("意图准确率 %.1f%%  槽位准确率 %.1f%%  检索命中率 %.1f%%  拒答正确率 %.1f%%" % (
        stats["intent_acc"], stats["slot_acc"], stats["retrieval_hit"], stats["refuse_acc"]))
    print("全项通过 %.1f%%   延迟 均值 %.0fms / P95 %.0fms / 最大 %.0fms" % (
        stats["all_pass"], stats["latency_avg_ms"], stats["latency_p95_ms"], stats["latency_max_ms"]))
    for key in ("intent_miss", "slot_miss", "row_miss", "refuse_miss"):
        for m in stats[key]:
            print("  [%s] %s" % (key, json.dumps(m, ensure_ascii=False)))
    return 0


if __name__ == "__main__":
    sys.exit(main())