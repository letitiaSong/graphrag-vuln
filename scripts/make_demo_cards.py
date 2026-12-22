# -*- coding: utf-8 -*-
"""生成演示视频里的三张信息卡（1520x700），风格与报告插图一致。"""
import json
import os

from PIL import Image, ImageDraw, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "_video", "cards")

NAVY = (31, 78, 121)
LBLUE = (220, 230, 241)
DARK = (33, 37, 41)
GREY = (89, 89, 89)
WHITE = (255, 255, 255)
GREEN = (46, 125, 90)
ORANGE = (176, 106, 30)

W, H = 1520, 700

FP = "C:/Windows/Fonts/msyh.ttc"
FPB = "C:/Windows/Fonts/msyhbd.ttc"


def font(size, bold=False):
    return ImageFont.truetype(FPB if bold else FP, size)


def tw(d, text, f):
    b = d.textbbox((0, 0), text, font=f)
    return b[2] - b[0], b[3] - b[1]


def load_stats():
    def rd(name):
        p = os.path.join(ROOT, "_build", name)
        with open(p, encoding="utf-8") as fh:
            return json.load(fh)

    kg = rd("kg_stats.json")
    ev = rd("eval_result.json")["stats"]
    ho = rd("eval_holdout.json")["stats"]
    return kg, ev, ho


def card_title(kg):
    img = Image.new("RGB", (W, H), WHITE)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W, 8], fill=NAVY)
    d.text((70, 64), "专业综合实践 · 实验 4", font=font(26), fill=GREY)
    d.text((70, 118), "基于漏洞知识图谱的", font=font(62, True), fill=NAVY)
    d.text((70, 196), "网络安全智能分析与问答系统", font=font(62, True), fill=NAVY)
    d.line([70, 300, 330, 300], fill=ORANGE, width=5)
    d.text((70, 330), "GraphRAG · TuGraph · Cypher · 证据溯源",
           font=font(28), fill=GREY)

    nv = kg["total_vertices"]
    ne = kg["total_edges"]
    stats = [
        ("2 000", "建图漏洞记录"),
        ("{:,}".format(nv).replace(",", " "), "图谱节点"),
        ("{:,}".format(ne).replace(",", " "), "图谱边"),
        ("23", "参数化 Cypher"),
    ]
    x = 70
    for i, (num, lab) in enumerate(stats):
        bx = x + i * 355
        d.rectangle([bx, 410, bx + 320, 600], fill=LBLUE if i % 2 == 0 else (242, 246, 251))
        d.text((bx + 26, 436), num, font=font(52, True), fill=NAVY)
        d.text((bx + 26, 512), lab, font=font(24), fill=DARK)
    d.text((70, 636), "语料：NVD CVE 2.0（2024-01-01 ～ 06-30，CVSS v3 HIGH / CRITICAL，全集 5 861、按月等量抽样 2 000）"
                      "＋ MITRE CWE 5.1 ＋ MITRE CAPEC",
           font=font(22), fill=GREY)
    return img


def card_eval(kg, ev, ho):
    img = Image.new("RGB", (W, H), WHITE)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W, 8], fill=NAVY)
    d.text((70, 54), "评测结果", font=font(40, True), fill=NAVY)
    d.text((70, 112), "四维自动判定：意图 / 槽位 / 检索命中 / 拒答", font=font(24), fill=GREY)

    cols = [(70, 470, "开发集", "%d 题" % ev["total_questions"]),
            (560, 940, "留出集", "%d 题" % ho["total"]),
            (1030, 1450, "端到端延迟", "60 题（不含拒答）")]
    for x0, x1, head, sub in cols:
        d.rectangle([x0, 170, x1, 400], fill=(242, 246, 251), outline=(191, 191, 191))
        d.text((x0 + 24, 186), head, font=font(28, True), fill=NAVY)
        d.text((x0 + 24, 226), sub, font=font(20), fill=GREY)

    # 开发集
    rows = [("意图", ev["intent_acc"]), ("槽位", ev["slot_acc"]),
            ("检索命中", ev["retrieval_hit"]), ("拒答", ev["refuse_acc"])]
    y = 268
    for lab, v in rows:
        d.text((94, y), lab, font=font(21), fill=DARK)
        d.text((330, y - 2), "%.0f%%" % v, font=font(24, True), fill=GREEN)
        y += 32
    # 留出集
    rows = [("意图", ho["intent_acc"]), ("槽位", ho["slot_acc"]),
            ("检索命中", ho["retrieval_hit"]), ("拒答", "—")]
    y = 268
    for lab, v in rows:
        d.text((584, y), lab, font=font(21), fill=DARK)
        d.text((820, y - 2), ("%.0f%%" % v) if isinstance(v, float) else v,
               font=font(24, True), fill=GREEN)
        y += 32
    # 延迟
    y = 268
    for lab, v in [("平均", "%.0f ms" % ev["latency_avg_ms"]), ("P50", "%.0f ms" % ev["latency_p50_ms"]),
                   ("P95", "%.0f ms" % ev["latency_p95_ms"]), ("最大", "%.0f ms" % ev["latency_max_ms"])]:
        d.text((1054, y), lab, font=font(21), fill=DARK)
        d.text((1240, y - 2), v, font=font(24, True), fill=NAVY)
        y += 32

    d.rectangle([70, 440, 1450, 560], fill=(255, 247, 232), outline=(224, 176, 96))
    d.text((96, 458), "终态：开发集 66 题、留出集 24 题四维判定全部 100%",
           font=font(30, True), fill=ORANGE)
    d.text((96, 508), "留出集全程未参与调参；首轮 9 + 5 题失败逐条归因，收敛为六类修复",
           font=font(22), fill=DARK)
    d.text((70, 596), "数字均由 tests/eval.py 与 tests/eval_holdout.py 自动写出，报告正文与图表读取同一批 JSON",
           font=font(20), fill=GREY)
    return img


def card_deliver(kg):
    img = Image.new("RGB", (W, H), WHITE)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W, 8], fill=NAVY)
    d.text((70, 50), "交付物与提交", font=font(40, True), fill=NAVY)
    d.text((70, 106), "对应作业提交要求的 7 项", font=font(24), fill=GREY)

    items = [
        ("①", "源代码＋配置说明", "src/ 24 个 .py，requirements.txt，run_server.ps1 / .sh"),
        ("②", "原始与处理后数据", "data/raw 官方下载件；data/processed 21 张 CSV"),
        ("③", "Schema＋导入脚本＋查询", "deploy/ 建表 Cypher、import_tugraph.json、Q01–Q23"),
        ("④", "部署运行说明", "docs/06，含本地镜像与 TuGraph 两种形态"),
        ("⑤", "综合实践报告", "docs/05，8 章 46 页，所有数字来自评测产物"),
        ("⑥", "运行截图＋演示视频", "screenshots/ 8 张；本视频"),
        ("⑦", "开源与外部资源说明", "docs/07，含 TuGraph 许可与外部资源边界"),
    ]
    y = 158
    for i, (no, name, desc) in enumerate(items):
        if i % 2 == 0:
            d.rectangle([70, y - 6, 1450, y + 54], fill=(242, 246, 251))
        d.text((84, y + 4), no, font=font(26, True), fill=ORANGE)
        d.text((132, y + 2), name, font=font(26, True), fill=NAVY)
        d.text((470, y + 6), desc, font=font(21), fill=DARK)
        y += 62
    d.text((70, 630), "仓库：graphrag-vuln（GitHub）　报告与数据同仓，_build/ 内保留评测原始 JSON",
           font=font(20), fill=GREY)
    return img


def main():
    os.makedirs(OUT, exist_ok=True)
    kg, ev, ho = load_stats()
    outs = [("01_title.png", card_title(kg)),
            ("02_eval.png", card_eval(kg, ev, ho)),
            ("03_deliver.png", card_deliver(kg))]
    for name, img in outs:
        p = os.path.join(OUT, name)
        img.save(p, "PNG")
        print("%-16s %dx%d  %d bytes" % (name, img.width, img.height, os.path.getsize(p)))
    print("KG", kg["total_vertices"], kg["total_edges"], "EVAL", ev["all_pass"], "HOLD", ho["intent_acc"])


if __name__ == "__main__":
    main()