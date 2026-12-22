# -*- coding: utf-8 -*-
"""泛化留出集测评：只跑一次，用于检验规则对未见问法的泛化能力。

用法：python tests/eval_holdout.py
"""
import io
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "src"))

from rag.pipeline import Pipeline        # noqa: E402
from eval import slots_ok                # noqa: E402  复用槽位比较


def main():
    qs = json.load(io.open(os.path.join(HERE, "questions_holdout.json"), encoding="utf-8"))
    pipe = Pipeline()
    rows = []
    for item in qs["single"]:
        r = pipe.ask(item["q"], sid="hold-" + item["id"])
        ok_i = (not r["refused"]) and r["intent"] == item["intent"]
        ok_s, bad = slots_ok(item.get("params"), r["params"])
        rows.append({"id": item["id"], "q": item["q"], "expect": item["intent"],
                     "got": r["intent"], "refused": r["refused"], "pass_intent": ok_i,
                     "pass_slots": ok_s, "rows": r["row_count"], "note": "; ".join(bad),
                     "answer": r["answer"][:120]})

    n = len(rows)
    ni = sum(1 for r in rows if r["pass_intent"])
    ns = sum(1 for r in rows if r["pass_slots"])
    nr = sum(1 for r in rows if r["rows"] > 0)
    stats = {"total": n, "intent_acc": round(100.0 * ni / n, 1),
             "slot_acc": round(100.0 * ns / n, 1),
             "retrieval_hit": round(100.0 * nr / n, 1)}
    out = os.path.join(ROOT, "_build", "eval_holdout.json")
    io.open(out, "w", encoding="utf-8").write(
        json.dumps({"stats": stats, "rows": rows}, ensure_ascii=False, indent=1))
    print("留出集 %d 条：意图 %.1f%%  槽位 %.1f%%  命中 %.1f%%" % (
        n, stats["intent_acc"], stats["slot_acc"], stats["retrieval_hit"]))
    for r in rows:
        if not (r["pass_intent"] and r["pass_slots"]):
            print("  未通过 %s %s 期望 %s 实际 %s 拒答=%s %s" % (
                r["id"], r["q"], r["expect"], r["got"], r["refused"], r["note"]))


if __name__ == "__main__":
    main()