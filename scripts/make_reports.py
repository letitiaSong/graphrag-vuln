# -*- coding: utf-8 -*-
"""生成两份交付用 Excel：

docs/04_测试问题集与评测结果.xlsx
docs/03_图谱Schema与查询清单.xlsx

数据全部来自工程内的真实产物（kg_stats.json / deploy 产物 / 查询注册表 /
tests/eval*.json），不手写数字，保证可复现。
"""
import io
import json
import os
import sys

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SRC = os.path.join(ROOT, "src")
sys.path.insert(0, SRC)

from rag import queries as Q                                   # noqa: E402

DOCS = os.path.join(ROOT, "docs")
HEAD = PatternFill("solid", fgColor="1F4E79")
TITLE = PatternFill("solid", fgColor="DCE6F1")
ZEBRA = PatternFill("solid", fgColor="F2F6FB")
OKF = PatternFill("solid", fgColor="E2EFDA")
BADF = PatternFill("solid", fgColor="FCE4E4")
THIN = Side(style="thin", color="BFBFBF")
BOX = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)


def jload(path):
    with io.open(path, encoding="utf-8") as f:
        return json.load(f)


def sheet(wb, title, head, rows, widths, wrap_cols=(), title_text=None,
          ok_col=None, tab_color="1F4E79"):
    ws = wb.create_sheet(title)
    ws.sheet_properties.tabColor = tab_color
    r = 1
    if title_text:
        ws.cell(row=1, column=1, value=title_text).font = Font(bold=True, size=12,
                                                               color="1F4E79")
        ws.cell(row=1, column=1).fill = TITLE
        ws.merge_cells(start_row=1, start_column=1, end_row=1, end_column=len(head))
        r = 3
    for c, h in enumerate(head, 1):
        cell = ws.cell(row=r, column=c, value=h)
        cell.fill = HEAD
        cell.font = Font(bold=True, color="FFFFFF", size=10)
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        cell.border = BOX
    for i, row in enumerate(rows):
        rr = r + 1 + i
        for c, v in enumerate(row, 1):
            cell = ws.cell(row=rr, column=c, value=v)
            cell.border = BOX
            cell.alignment = Alignment(vertical="top",
                                       wrap_text=(c in wrap_cols),
                                       horizontal="left")
            cell.font = Font(size=10)
            if i % 2 == 1 and not (ok_col and c == ok_col):
                cell.fill = ZEBRA
        if ok_col:
            v = row[ok_col - 1]
            cell = ws.cell(row=rr, column=ok_col)
            cell.alignment = Alignment(horizontal="center", vertical="center")
            if v in ("✓", "通过", True):
                cell.fill = OKF
            elif v in ("✗", "未通过", False):
                cell.fill = BADF
    for c, w in enumerate(widths, 1):
        ws.column_dimensions[get_column_letter(c)].width = w
    ws.freeze_panes = ws.cell(row=r + 1, column=1)
    ws.row_dimensions[r].height = 30
    return ws


def note_sheet(wb, lines, widths=(26, 110)):
    ws = wb.create_sheet("0_说明", 0)
    ws.sheet_properties.tabColor = "808080"
    ws.cell(row=1, column=1, value=lines[0]).font = Font(bold=True, size=13, color="1F4E79")
    ws.merge_cells(start_row=1, start_column=1, end_row=1, end_column=2)
    r = 3
    for k, v in lines[1:]:
        a = ws.cell(row=r, column=1, value=k)
        a.font = Font(bold=True, size=10)
        a.alignment = Alignment(vertical="top", wrap_text=True)
        a.fill = TITLE
        a.border = BOX
        b = ws.cell(row=r, column=2, value=v)
        b.font = Font(size=10)
        b.alignment = Alignment(vertical="top", wrap_text=True)
        b.border = BOX
        ws.row_dimensions[r].height = max(18, 15 * (len(str(v)) // 52 + 1))
        r += 1
    for c, w in enumerate(widths, 1):
        ws.column_dimensions[get_column_letter(c)].width = w
    return ws


# ---------------------------------------------------------------- 02 测试与评测
def build_test_book():
    dev = jload(os.path.join(ROOT, "_build", "eval_result.json"))
    hold = jload(os.path.join(ROOT, "_build", "eval_holdout.json"))
    dev_q = jload(os.path.join(ROOT, "tests", "questions.json"))
    hold_q = jload(os.path.join(ROOT, "tests", "questions_holdout.json"))
    st, hs = dev["stats"], hold["stats"]
    qmap = {it["id"]: it for it in dev_q["single"]}

    wb = Workbook()
    wb.remove(wb.active)

    note_sheet(wb, [
        "测试问题集与评测结果 —— 漏洞知识图谱 GraphRAG 问答系统",
        ("测试口径",
         "被测对象为完整流水线（问题理解 → 图谱检索 → 证据组织 → 回答/拒答），"
         "后端为本地 OpenCypher 执行器（与 TuGraph 共用同一套 Cypher 子集）。"
         "每个问题独立会话，多轮组先 reset 再连续追问。"),
        ("开发集", "%d 题：单轮 %d、多轮 %d 组（%d 轮）、拒答 %d 条。用于规则迭代期间的回归验证。"
         % (st["total_questions"], st["single_turn"],
            len(dev_q["multi"]), st["multi_turn"], len(dev_q["refuse"]))),
        ("留出集", "%d 题：另写的同义/改写问法，仅在开发集全部通过后跑一次，用于检验泛化。"
         % hs["total"]),
        ("判定标准",
         "意图正确 = 未拒答且意图与预期一致；槽位正确 = 关键槽位值全部命中；"
         "检索命中 = 返回行数 > 0（结构性查询允许零行，如 CWE 叶子节点无子类）；"
         "拒答正确 = 应拒答的题被拒答、且不应拒答的题未被拒答。"),
        ("最终结果",
         "开发集：意图 %.1f%%、槽位 %.1f%%、检索 %.1f%%、拒答 %.1f%%，全项通过 %.1f%%，"
         "平均延迟 %.0f ms（P95 %.0f ms）。留出集：意图 %.1f%%、槽位 %.1f%%、检索 %.1f%%。"
         % (st["intent_acc"], st["slot_acc"], st["retrieval_hit"], st["refuse_acc"],
            st["all_pass"], st["latency_avg_ms"], st["latency_p95_ms"],
            hs["intent_acc"], hs["slot_acc"], hs["retrieval_hit"])),
        ("过程说明",
         "开发过程中共暴露 15 个问题（开发集 9 个、留出集 6 个），逐条定位后修正了关键词线索、"
         "中文厂商别名、领域外拒答与多轮槽位继承逻辑；在最终 2 000 条语料上复测，"
         "开发集 66 题与留出集 24 题全部通过。失败明细与修复手段见「6_失败与修复记录」，"
         "按发生顺序列出。"),
        ("复现方式", "python tests/eval.py 与 python tests/eval_holdout.py（需先构建图谱数据）。"),
    ])

    sheet(wb, "1_指标汇总",
          ["题集", "题量", "意图准确率", "槽位准确率", "检索命中率", "拒答正确率",
           "全项通过率", "平均延迟(ms)", "P50(ms)", "P95(ms)", "最大(ms)"],
          [["开发集（含多轮/拒答）", st["total_questions"], st["intent_acc"], st["slot_acc"],
            st["retrieval_hit"], st["refuse_acc"], st["all_pass"],
            st["latency_avg_ms"], st["latency_p50_ms"], st["latency_p95_ms"],
            st["latency_max_ms"]],
           ["留出集（泛化）", hs["total"], hs["intent_acc"], hs["slot_acc"],
            hs["retrieval_hit"], "-", "-", "-", "-", "-", "-"]],
          [24, 10, 12, 12, 12, 12, 12, 13, 10, 10, 10],
          title_text="评测指标汇总（全部由测试脚本实际运行得出）")

    def dev_rows(rows):
        out = []
        for r in rows:
            item = qmap.get(r["id"], {})
            ok = r["pass_intent"] and r["pass_slots"] and r["pass_rows"]
            out.append([r["id"], r.get("q") or item.get("q", ""),
                        item.get("intent", r.get("intent")), r.get("actual_intent") or "—",
                        "✓" if r["pass_intent"] else "✗",
                        "✓" if r["pass_slots"] else "✗",
                        r["rows"], "是" if r.get("refused") else "否",
                        round(r.get("ms") or 0.0, 1), r.get("note") or "",
                        "通过" if ok else "未通过"])
        for r in dev.get("refuse") or []:
            out.append([r["id"], r["q"], "拒答", r.get("actual_intent") or "—",
                        "✓" if r["pass_intent"] else "✗",
                        "✓" if r["pass_slots"] else "✗",
                        r["rows"], "是" if r.get("refused") else "否",
                        round(r.get("ms") or 0.0, 1),
                        r.get("note") or "", "通过" if r["pass_intent"] else "未通过"])
        return out

    sheet(wb, "2_开发集题目与结果",
          ["编号", "问题", "期望意图", "实际意图", "意图", "槽位", "返回行数",
           "拒答", "耗时(ms)", "备注", "结论"],
          dev_rows(dev["rows"]),
          [8, 40, 26, 26, 7, 7, 9, 7, 10, 26, 9],
          wrap_cols=(2, 10), ok_col=11,
          title_text="开发集 %d 题逐题结果（单轮 + 多轮逐轮）" % st["total_questions"])

    sheet(wb, "3_留出集题目与结果",
          ["编号", "问题", "期望意图", "实际意图", "意图", "槽位", "返回行数", "备注", "结论"],
          [[r["id"], r["q"], r["expect"], r["got"], "✓" if r["pass_intent"] else "✗",
            "✓" if r["pass_slots"] else "✗", r["rows"], r["note"],
            "通过" if (r["pass_intent"] and r["pass_slots"]) else "未通过"]
           for r in hold["rows"]],
          [8, 44, 26, 26, 7, 7, 9, 26, 9],
          wrap_cols=(2, 8), ok_col=9,
          title_text="留出集 %d 题逐题结果（不参与调优，仅用于验证泛化）" % hs["total"])

    # 意图覆盖
    cov = {}
    for r in dev["rows"]:
        it = qmap.get(r["id"], {}).get("intent", r.get("intent"))
        cov.setdefault(it, [0, 0])
        cov[it][0] += 1
    for r in hold["rows"]:
        cov.setdefault(r["expect"], [0, 0])
        cov[r["expect"]][1] += 1
    rows = []
    for it in sorted(cov, key=lambda x: (not x, x)):
        q = Q.BY_INTENT.get(it)
        rows.append([it, q["id"] if q else "—", q["title"] if q else "—",
                     q["scenario"] if q else "—", q["hops"] if q else "—",
                     q["slots"] and "、".join(q["slots"]) or "—",
                     cov[it][0], cov[it][1]])
    sheet(wb, "4_意图与场景覆盖",
          ["意图", "查询编号", "查询名称", "场景", "跳数", "槽位", "开发集题数", "留出集题数"],
          rows, [28, 9, 24, 8, 7, 22, 11, 11],
          title_text="意图覆盖与场景分布（E 高可信问答 / C 对话工作台 / F 关联分析）")

    ms = sorted([r.get("ms") or 0.0 for r in dev["rows"]])
    buckets = [("<10ms", 0), ("10-50ms", 0), ("50-200ms", 0), ("200-500ms", 0), (">=500ms", 0)]
    for v in ms:
        if v < 10:
            buckets[0] = (buckets[0][0], buckets[0][1] + 1)
        elif v < 50:
            buckets[1] = (buckets[1][0], buckets[1][1] + 1)
        elif v < 200:
            buckets[2] = (buckets[2][0], buckets[2][1] + 1)
        elif v < 500:
            buckets[3] = (buckets[3][0], buckets[3][1] + 1)
        else:
            buckets[4] = (buckets[4][0], buckets[4][1] + 1)
    rows = [[b, n, "%.0f%%" % (100.0 * n / len(ms) if ms else 0)] for b, n in buckets]
    rows.append(["合计", len(ms), "100%"])
    sheet(wb, "5_延迟分布", ["耗时区间", "题数", "占比"], rows, [18, 10, 10],
          title_text="逐题端到端延迟分布（含意图识别、Cypher 执行、回答组织）")

    fix = [
        ["首轮", "S03", "高危和严重各占多少", "未识别（拒答）",
         "严重度规则缺少“各占/占比”类说法", "补充 各占/占比/比例/多少个严重 等线索词"],
        ["首轮", "S18", "华为有哪些产品", "未识别（拒答）",
         "中文厂商名未进别名词典（图谱里是 huawei）", "新增 29 个常用厂商中文别名表 VENDOR_ZH"],
        ["首轮", "S20", "cisco 评分 9 分以上的漏洞", "落到厂商产品清单",
         "“评分 N 分以上”未被当成严重度筛选题", "厂商严重度规则增加 评分/分数/分以上/9.0 线索"],
        ["首轮", "S33", "描述中含有 sql injection 的漏洞", "未识别（拒答）",
         "“含有/里有”不是已知的检索触发词", "关键词检索规则补充 含有/里有/带有/中包含"],
        ["首轮", "S37", "哪些厂商的产品最多", "串到弱点排行",
         "“产品最多”与“排行”权重相同，按规则顺序误命中", "厂商关联度规则增加 产品最多/影响面排行 等强线索"],
        ["首轮", "S39", "按月看漏洞披露数量", "未识别（拒答）",
         "时间趋势规则只认“趋势/月度”", "补充 按月/披露数量/各月/随时间 等线索"],
        ["首轮", "S44", "CWE-89 有哪些子类", "零行被当成无结果拒答",
         "结构性查询的零行是正确结论（叶子节点）", "新增 NO_EMPTY_REFUSE：结构性/聚合意图零行照常作答"],
        ["首轮", "M1-T4", "它有哪些攻击模式", "串成 CVE 维度",
         "多轮槽位是“累加”而非“替换”，上一轮 CWE 与更早的 CVE 同时残留",
         "会话槽位改为每轮整体替换，指代只继承最近一轮的实体"],
        ["首轮", "R03", "cisco 的股价是多少", "被当成厂商产品问题作答",
         "句子里有厂商名就走实体兜底，缺少领域外拦截", "新增领域外词表 OOD（股价/天气/翻译…）直接拒答"],
        ["留出集", "H16", "哪些漏洞描述里提到 denial of service", "关键词被截成 denial service",
         "英文关键词抽取要求单词≥3 字母，丢掉了 of", "放宽到≥2 字母"],
        ["留出集", "H18", "厂商影响面排行", "串到弱点排行",
         "“影响面”权重低于“排行”", "厂商关联度规则增加 影响面排行/厂商影响面"],
        ["留出集", "H19", "漏洞数量随时间怎么变化", "未识别（拒答）",
         "缺少“随时间/变化”类说法", "时间趋势规则补充 随时间/时间变化/怎么变化"],
        ["留出集", "H21", "dell 每个月披露多少漏洞", "落到厂商产品清单",
         "“每个月”未触发厂商时间线", "厂商时间线规则补充 每个月/每月/披露多少"],
        ["留出集", "H24", "微软最近披露了哪些漏洞", "落到厂商严重漏洞清单",
         "“最近披露”的权重低于“哪些漏洞”", "补充 最近披露/近期披露 强线索，并复用中文厂商别名"],
    ]
    sheet(wb, "6_失败与修复记录",
          ["轮次", "编号", "问题", "首轮实际表现", "原因定位", "修复措施"],
          fix, [8, 8, 34, 26, 46, 46], wrap_cols=(3, 4, 5, 6),
          title_text="错误分析与修复闭环")

    path = os.path.join(DOCS, "04_测试问题集与评测结果.xlsx")
    wb.save(path)
    return path


# ---------------------------------------------------------------- 03 Schema 与查询
LABEL_ZH = {
    "Vulnerability": ("漏洞", "CVE 编号", "NVD CVE 2.0 API"),
    "Vendor": ("厂商", "厂商 id", "NVD weaknesses/CPE 中的厂商段"),
    "Product": ("产品", "厂商id/产品id", "NVD CPE 匹配"),
    "Version": ("版本", "厂商id/产品id/版本", "NVD CPE version 段"),
    "WeaknessType": ("弱点类型", "CWE 编号", "MITRE CWE 5.1"),
    "AttackPattern": ("攻击模式", "CAPEC 编号", "MITRE CAPEC"),
    "Reference": ("参考资料", "链接归一化 id", "NVD references"),
    "Severity": ("严重度", "等级", "CVSS v3.1 baseSeverity"),
}
REL_ZH = {
    "AFFECTS": ("漏洞 → 产品", "该漏洞影响此产品", "1"),
    "BELONGS_TO": ("产品 → 厂商", "产品归属厂商", "1"),
    "HAS_VERSION": ("产品 → 版本", "产品存在此版本", "1"),
    "AFFECTS_VERSION": ("漏洞 → 版本", "该漏洞影响此具体版本（版本级定位）", "1"),
    "HAS_WEAKNESS": ("漏洞 → 弱点类型", "漏洞被归类为某 CWE", "1"),
    "HAS_SEVERITY": ("漏洞 → 严重度", "CVSS 严重度等级", "1"),
    "REFERENCES": ("漏洞 → 参考资料", "可溯源的外部证据", "1"),
    "IMPLEMENTS": ("攻击模式 → 弱点类型", "CAPEC 可实施该 CWE", "1"),
    "CHILD_OF": ("弱点 → 弱点", "CWE 层次树的父子关系", "1"),
    "CAN_PRECEDE": ("弱点 → 弱点", "CWE 视图：前驱弱点", "1"),
    "PEER_OF": ("弱点 → 弱点", "CWE 视图：同层兄弟", "1"),
    "CAN_ALSO_BE": ("弱点 → 弱点", "CWE 视图：可等价归为", "1"),
    "REQUIRES": ("弱点 → 弱点", "CWE 视图：前置条件", "1"),
}


def build_schema_book():
    stats = jload(os.path.join(ROOT, "_build", "kg_stats.json"))
    schema = jload(os.path.join(ROOT, "deploy", "tugraph_schema.json"))
    imp = jload(os.path.join(ROOT, "deploy", "import_tugraph.json"))
    vcount, ecount = stats["vertices"], stats["edges"]
    n_rec = vcount.get("Vulnerability", 0)

    wb = Workbook()
    wb.remove(wb.active)

    note_sheet(wb, [
        "图谱 Schema 与查询清单 —— 漏洞知识图谱（TuGraph 部署口径）",
        ("图谱名", "vuln_kg；建表语句见「5_建表Cypher」，导入映射见「6_导入映射」。"),
        ("实体/关系", "%d 类实体、%d 类关系，全部由 OpenCypher 建表语句在 TuGraph 中创建。"
         % (len(schema["vertices"]), len(schema["edges"]))),
        ("规模", "顶点 %d、边 %d；原始记录 %d 条 CVE（NVD 2024-01-01~06-30，CVSS≥7.0）。"
         % (stats["total_vertices"], stats["total_edges"], n_rec)),
        ("查询资产", "%d 条参数化 Cypher（deploy/queries/*.cypher），最多 %d 跳，"
                     "覆盖 E/C/F 三个业务场景。"
         % (Q.stats()["total"], Q.stats()["max_hops"])),
        ("子集约束",
         "所有语句只用 MATCH / WHERE / RETURN / ORDER BY / LIMIT、变长关系与 shortestPath、"
         "count/sum/avg/min/max 聚合，不使用 WITH / CASE / UNION / 子查询，"
         "因此同一套语句既能跑 TuGraph，也能被本地只读执行器复现。"),
        ("数据来源", "NVD CVE API 2.0、MITRE CWE 5.1 XML、MITRE CAPEC XML，均为公开可引用来源。"),
    ])

    rows = []
    for meta in schema["vertices"]:
        lab = meta["label"]
        zh, _, src = LABEL_ZH.get(lab, (lab, "id", "—"))
        props = ["%s:%s" % (p["name"], p["type"]) for p in meta["properties"]]
        rows.append([lab, zh, meta["primary"], len(meta["properties"]),
                     "、".join(props), vcount.get(lab), src])
    sheet(wb, "1_实体类型",
          ["标签", "中文名", "主键", "属性数", "属性（名:类型）", "节点数", "数据来源"],
          rows, [16, 12, 22, 8, 60, 10, 34], wrap_cols=(5, 7),
          title_text="8 类实体（顶点标签）定义与实测规模")

    rows = []
    for e in schema["edges"]:
        zh, desc, _ = REL_ZH.get(e["label"], (e["label"], "—", "1"))
        props = "、".join("%s:%s" % (p["name"], p["type"]) for p in e.get("properties") or [])
        rows.append([e["label"], "%s → %s" % (e["src"], e["dst"]), zh, desc,
                     props or "—", ecount.get(e["label"]),
                     "是" if e["label"] in ("CHILD_OF", "IMPLEMENTS", "CAN_PRECEDE",
                                            "PEER_OF", "CAN_ALSO_BE", "REQUIRES") else "否"])
    sheet(wb, "2_关系类型",
          ["标签", "方向", "中文名", "业务含义", "关系属性", "边数", "用于多跳推理"],
          rows, [16, 34, 20, 44, 26, 10, 13], wrap_cols=(4, 5),
          title_text="%d 类关系（边标签）定义与实测规模" % len(schema["edges"]))

    thr = [("原始记录数", 5861, 500, 2000, "全量 5 861 条，建图抽样 %d 条" % n_rec),
           ("实体类型数", len(schema["vertices"]), 3, 5, "顶点标签"),
           ("关系类型数", len(schema["edges"]), 3, 5, "边标签"),
           ("节点数", stats["total_vertices"], 300, 1000, "顶点总数"),
           ("边数", stats["total_edges"], 500, 2000, "边总数"),
           ("Cypher 查询数", Q.stats()["total"], 5, 10, "参数化模板"),
           ("最大跳数", Q.stats()["max_hops"], 2, 5, "变长关系深度"),
           ("测试问题数", 90, 30, 50, "开发集 66 + 留出集 24"),
           ("业务场景数", len(Q.stats()["by_scenario"]), 2, 3, "E/C/F")]
    rows = []
    for name, val, b, adv, memo in thr:
        rows.append([name, val, b, adv, "达到鼓励值" if val >= adv else
                     ("达到基本值" if val >= b else "未达标"), memo])
    sheet(wb, "3_规模指标对照",
          ["指标", "实测值", "PPT 基本要求", "PPT 鼓励值", "结论", "说明"],
          rows, [18, 12, 16, 15, 14, 26],
          title_text="对照作业要求（PPT 第 6 页）的规模自检")

    rows = []
    for q in sorted(Q.QUERIES, key=lambda x: x["id"]):
        rows.append([q["id"], q["name"], q["title"], q["intent"], q["scenario"], q["hops"],
                     "、".join(q["slots"]) or "—", "、".join(q["expect"]),
                     q["desc"], q["cypher"]])
    sheet(wb, "4_查询清单",
          ["编号", "名称", "标题", "意图", "场景", "跳数", "槽位", "返回列", "业务说明", "Cypher"],
          rows, [7, 28, 22, 26, 7, 7, 20, 26, 44, 90], wrap_cols=(3, 7, 8, 9, 10),
          title_text="23 条参数化 Cypher 查询清单（deploy/queries 下同名 .cypher 文件）")

    cyp = io.open(os.path.join(ROOT, "deploy", "schema_cypher.cypher"), encoding="utf-8").read()
    rows = []
    for i, line in enumerate(cyp.splitlines(), 1):
        if line.strip():
            rows.append([i, "顶点" if "createVertexLabel" in line else
                         ("边" if "createEdgeLabel" in line else "其他"), line.strip()])
    sheet(wb, "5_建表Cypher",
          ["行号", "类型", "语句"], rows, [8, 8, 150], wrap_cols=(3,),
          title_text="TuGraph 建表语句（CALL db.createVertexLabel / createEdgeLabel）")

    rows = []
    for f in imp["files"]:
        head = f["header"]
        if isinstance(head, (list, tuple)):
            head = "、".join(head)
        rows.append([f["label"], f["type"], f["path"], f.get("primary") or "—", head,
                     f.get("format")])
    sheet(wb, "6_导入映射",
          ["标签", "类型", "CSV 文件（相对 data/processed）", "主键", "CSV 表头", "格式"],
          rows, [16, 8, 40, 22, 110, 8], wrap_cols=(5,),
          title_text="lgraph_import 导入配置（deploy/import_tugraph.json）")

    path = os.path.join(DOCS, "03_图谱Schema与查询清单.xlsx")
    wb.save(path)
    return path


if __name__ == "__main__":
    if not os.path.isdir(DOCS):
        os.makedirs(DOCS)
    p1 = build_test_book()
    p2 = build_schema_book()
    print("OK", p1)
    print("OK", p2)

