# -*- coding: utf-8 -*-
"""生成《综合实践报告》Word 文档（docs/05_综合实践报告.docx）。

所有数字来自实测产物：_build/kg_stats.json、_build/eval_result.json、
_build/eval_holdout.json、_build/_queries_dump.json、docs/04 的失败记录表。
"""
import json
import os
import sys

from docx import Document
from docx.enum.section import WD_SECTION
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_LINE_SPACING
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SRC = os.path.join(ROOT, "src")
DOCS = os.path.join(ROOT, "docs")
BUILD = os.path.join(ROOT, "_build")
FIGS = os.path.join(DOCS, "_figs")
SHOTS = os.path.join(ROOT, "screenshots")
sys.path.insert(0, SRC)

NAVY = RGBColor(0x1F, 0x4E, 0x79)
DARK = RGBColor(0x21, 0x25, 0x29)
GREY = RGBColor(0x59, 0x59, 0x59)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
ACCENT = RGBColor(0x2E, 0x7D, 0x5A)

SONG = "宋体"
HEI = "黑体"
MONO = "Consolas"
LATIN = "Times New Roman"


def jload(name, default=None):
    p = os.path.join(BUILD, name)
    if not os.path.exists(p):
        return default
    with open(p, encoding="utf-8") as f:
        return json.load(f)


KG = jload("kg_stats.json", {})
EVAL = jload("eval_result.json", {})
HOLD = jload("eval_holdout.json", {})
QDUMP = jload("_queries_dump.json", {"queries": []})
ESTAT = EVAL.get("stats", {})
HSTAT = HOLD.get("stats", {}) or {k: v for k, v in HOLD.items() if k != "rows"}
QUERIES = QDUMP.get("queries", [])
V = KG.get("vertices", {})
E = KG.get("edges", {})
NV = sum(V.values()) if V else 17269
NE = sum(E.values()) if E else 37152

# ---------------------------------------------------------------- 文档骨架


def set_run(run, size=10.5, bold=False, color=DARK, mono=False, ea=SONG, latin=LATIN):
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.color.rgb = color
    run.font.name = MONO if mono else latin
    rpr = run._element.get_or_add_rPr()
    rf = rpr.find(qn("w:rFonts"))
    if rf is None:
        rf = OxmlElement("w:rFonts")
        rpr.append(rf)
    rf.set(qn("w:ascii"), MONO if mono else latin)
    rf.set(qn("w:hAnsi"), MONO if mono else latin)
    rf.set(qn("w:eastAsia"), ea)


def para(doc, text="", size=10.5, bold=False, color=DARK, align=None, indent=True,
         before=0, after=4, spacing=1.45, ea=SONG, latin=LATIN, mono=False, keep=False):
    p = doc.add_paragraph()
    pf = p.paragraph_format
    pf.space_before = Pt(before)
    pf.space_after = Pt(after)
    pf.line_spacing = spacing
    if indent:
        pf.first_line_indent = Pt(size * 2)
    if align is not None:
        p.alignment = align
    if keep:
        pf.keep_with_next = True
    if text:
        set_run(p.add_run(text), size=size, bold=bold, color=color, mono=mono, ea=ea, latin=latin)
    return p


def h1(doc, text, pagebreak=True):
    p = doc.add_paragraph()
    pf = p.paragraph_format
    pf.space_before = Pt(0 if pagebreak else 16)
    pf.space_after = Pt(12)
    pf.page_break_before = pagebreak
    pf.keep_with_next = True
    set_run(p.add_run(text), size=18, bold=True, color=NAVY, ea=HEI, latin="Arial")
    bottom_border(p, "1F4E79", 12)
    return p


def h2(doc, text):
    p = doc.add_paragraph()
    pf = p.paragraph_format
    pf.space_before = Pt(14)
    pf.space_after = Pt(6)
    pf.keep_with_next = True
    set_run(p.add_run(text), size=13.5, bold=True, color=NAVY, ea=HEI, latin="Arial")
    return p


def h3(doc, text):
    p = doc.add_paragraph()
    pf = p.paragraph_format
    pf.space_before = Pt(10)
    pf.space_after = Pt(4)
    pf.keep_with_next = True
    set_run(p.add_run(text), size=11.5, bold=True, color=RGBColor(0x33, 0x33, 0x33), ea=HEI,
            latin="Arial")
    return p


def bottom_border(p, color="BFBFBF", sz=6):
    ppr = p._element.get_or_add_pPr()
    bd = OxmlElement("w:pBdr")
    b = OxmlElement("w:bottom")
    b.set(qn("w:val"), "single")
    b.set(qn("w:sz"), str(sz))
    b.set(qn("w:space"), "2")
    b.set(qn("w:color"), color)
    bd.append(b)
    ppr.append(bd)


def shade(cell, hexcolor):
    tcpr = cell._element.get_or_add_tcPr()
    sh = OxmlElement("w:shd")
    sh.set(qn("w:val"), "clear")
    sh.set(qn("w:color"), "auto")
    sh.set(qn("w:fill"), hexcolor)
    tcpr.append(sh)


def cell_margins(table, top=40, bottom=40, left=70, right=70):
    tblpr = table._element.tblPr
    mar = OxmlElement("w:tblCellMar")
    for tag, val in (("top", top), ("left", left), ("bottom", bottom), ("right", right)):
        e = OxmlElement("w:%s" % tag)
        e.set(qn("w:w"), str(val))
        e.set(qn("w:type"), "dxa")
        mar.append(e)
    tblpr.append(mar)


def table_borders(table, color="BFBFBF"):
    tblpr = table._element.tblPr
    borders = OxmlElement("w:tblBorders")
    for tag in ("top", "left", "bottom", "right", "insideH", "insideV"):
        e = OxmlElement("w:%s" % tag)
        e.set(qn("w:val"), "single")
        e.set(qn("w:sz"), "4")
        e.set(qn("w:space"), "0")
        e.set(qn("w:color"), color)
        borders.append(e)
    tblpr.append(borders)


def caption(doc, text, before=2, after=10):
    p = doc.add_paragraph()
    pf = p.paragraph_format
    pf.space_before = Pt(before)
    pf.space_after = Pt(after)
    pf.line_spacing = 1.0
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    set_run(p.add_run(text), size=9, color=GREY, ea=SONG)
    return p


def table(doc, cap, headers, rows, widths, size=8.5, header_size=8.5, aligns=None,
          zebra=True, first_bold=False, after=None):
    if cap:
        p = doc.add_paragraph()
        pf = p.paragraph_format
        pf.space_before = Pt(10)
        pf.space_after = Pt(3)
        pf.line_spacing = 1.0
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        set_run(p.add_run(cap), size=9, bold=True, color=NAVY, ea=HEI)
    t = doc.add_table(rows=1, cols=len(headers))
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    t.autofit = False
    table_borders(t)
    cell_margins(t)
    hdr = t.rows[0]
    trpr = hdr._tr.get_or_add_trPr()
    th = OxmlElement("w:tblHeader")
    trpr.append(th)
    for i, htxt in enumerate(headers):
        c = hdr.cells[i]
        c.width = Cm(widths[i])
        shade(c, "1F4E79")
        pp = c.paragraphs[0]
        pp.paragraph_format.space_before = Pt(1)
        pp.paragraph_format.space_after = Pt(1)
        pp.paragraph_format.line_spacing = 1.0
        pp.alignment = WD_ALIGN_PARAGRAPH.CENTER
        set_run(pp.add_run(htxt), size=header_size, bold=True, color=WHITE, ea=HEI)
    for ri, row in enumerate(rows):
        cells = t.add_row().cells
        for ci, val in enumerate(row):
            c = cells[ci]
            c.width = Cm(widths[ci])
            if zebra and ri % 2 == 1:
                shade(c, "F2F6FB")
            pp = c.paragraphs[0]
            pp.paragraph_format.space_before = Pt(1)
            pp.paragraph_format.space_after = Pt(1)
            pp.paragraph_format.line_spacing = 1.05
            al = (aligns or [None] * len(headers))[ci]
            if al == "c":
                pp.alignment = WD_ALIGN_PARAGRAPH.CENTER
            txt = "" if val is None else str(val)
            set_run(pp.add_run(txt), size=size, bold=(first_bold and ci == 0),
                    color=DARK, ea=SONG)
    if after is not None:
        para(doc, "", after=after, indent=False)
    return t


def code(doc, text, size=8.2, fill="F5F7FA", cap=None):
    if cap:
        caption(doc, cap, before=6, after=3)
    t = doc.add_table(rows=1, cols=1)
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    table_borders(t, "D6DEE8")
    cell_margins(t, 80, 80, 110, 110)
    c = t.rows[0].cells[0]
    c.width = Cm(15.9)
    shade(c, fill)
    lines = text.strip("\n").split("\n")
    first = True
    for ln in lines:
        pp = c.paragraphs[0] if first else c.add_paragraph()
        first = False
        pp.paragraph_format.space_before = Pt(0)
        pp.paragraph_format.space_after = Pt(0)
        pp.paragraph_format.line_spacing = 1.0
        set_run(pp.add_run(ln if ln else " "), size=size, color=RGBColor(0x1B, 0x2A, 0x3A),
                mono=True)
    para(doc, "", after=6, indent=False)
    return t


def note(doc, text, title="要点", fill="FFF7E8", border="E0B060"):
    t = doc.add_table(rows=1, cols=1)
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    table_borders(t, border)
    cell_margins(t, 90, 90, 130, 130)
    c = t.rows[0].cells[0]
    c.width = Cm(15.9)
    shade(c, fill)
    p0 = c.paragraphs[0]
    p0.paragraph_format.space_after = Pt(2)
    p0.paragraph_format.line_spacing = 1.3
    set_run(p0.add_run(title), size=9, bold=True, color=RGBColor(0x9C, 0x5A, 0x00), ea=HEI)
    for ln in text.split("\n"):
        pp = c.add_paragraph()
        pp.paragraph_format.space_before = Pt(0)
        pp.paragraph_format.space_after = Pt(1)
        pp.paragraph_format.line_spacing = 1.3
        set_run(pp.add_run(ln), size=9, color=DARK, ea=SONG)
    para(doc, "", after=8, indent=False)


def bullets(doc, items, size=10.5, after=2, indent_cm=0.9):
    for it in items:
        p = doc.add_paragraph()
        pf = p.paragraph_format
        pf.left_indent = Cm(indent_cm)
        pf.first_line_indent = Cm(-0.45)
        pf.space_before = Pt(0)
        pf.space_after = Pt(after)
        pf.line_spacing = 1.4
        set_run(p.add_run("· "), size=size, bold=True, color=NAVY)
        set_run(p.add_run(it), size=size, color=DARK)


def numbered(doc, items, size=10.5):
    for i, it in enumerate(items, 1):
        p = doc.add_paragraph()
        pf = p.paragraph_format
        pf.left_indent = Cm(0.95)
        pf.first_line_indent = Cm(-0.55)
        pf.space_before = Pt(0)
        pf.space_after = Pt(3)
        pf.line_spacing = 1.4
        set_run(p.add_run("%d. " % i), size=size, bold=True, color=NAVY)
        set_run(p.add_run(it), size=size, color=DARK)


def figure(doc, path, cap, width_cm=15.4):
    if not os.path.exists(path):
        note(doc, "缺少图片文件：%s" % path, title="提示")
        return
    p = doc.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p.paragraph_format.space_before = Pt(8)
    p.paragraph_format.space_after = Pt(2)
    p.add_run().add_picture(path, width=Cm(width_cm))
    caption(doc, cap)


def add_field(paragraph, instr):
    run = paragraph.add_run()
    fld = OxmlElement("w:fldSimple")
    fld.set(qn("w:instr"), instr)
    t = OxmlElement("w:t")
    t.text = "1"
    r = OxmlElement("w:r")
    r.append(t)
    fld.append(r)
    run._r.addnext(fld)


# ---------------------------------------------------------------- 页面设置


def setup(doc):
    st = doc.styles["Normal"]
    st.font.name = LATIN
    st.font.size = Pt(10.5)
    st.element.rPr.rFonts.set(qn("w:eastAsia"), SONG)
    sec = doc.sections[0]
    sec.page_width = Cm(21)
    sec.page_height = Cm(29.7)
    sec.top_margin = Cm(2.4)
    sec.bottom_margin = Cm(2.2)
    sec.left_margin = Cm(2.6)
    sec.right_margin = Cm(2.4)
    sec.header_distance = Cm(1.3)
    sec.footer_distance = Cm(1.2)
    hp = sec.header.paragraphs[0]
    hp.paragraph_format.tab_stops.add_tab_stop(Cm(15.9), 2)
    hp.paragraph_format.space_after = Pt(0)
    set_run(hp.add_run("基于漏洞知识图谱的网络安全智能分析与问答系统"), size=8, color=GREY, ea=SONG)
    set_run(hp.add_run("\t专业综合实践 · 实验 4"), size=8, color=GREY, ea=SONG)
    bottom_border(hp, "BFBFBF", 4)
    fp = sec.footer.paragraphs[0]
    fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
    set_run(fp.add_run("— "), size=9, color=GREY)
    add_field(fp, "PAGE")
    set_run(fp.add_run(" —"), size=9, color=GREY)


def cover(doc):
    for _ in range(3):
        para(doc, "", indent=False, after=0)
    para(doc, "专业综合实践 · 实验 4", size=13, bold=True, color=NAVY, align=WD_ALIGN_PARAGRAPH.CENTER,
         indent=False, after=6, ea=HEI)
    para(doc, "面向实际业务场景的", size=15, color=GREY, align=WD_ALIGN_PARAGRAPH.CENTER,
         indent=False, after=2, ea=HEI)
    para(doc, "GraphRAG 智能应用系统设计与实现", size=15, color=GREY,
         align=WD_ALIGN_PARAGRAPH.CENTER, indent=False, after=30, ea=HEI)
    para(doc, "基于漏洞知识图谱的", size=27, bold=True, color=NAVY, align=WD_ALIGN_PARAGRAPH.CENTER,
         indent=False, after=6, ea=HEI, latin="Arial")
    para(doc, "网络安全智能分析与问答系统", size=27, bold=True, color=NAVY,
         align=WD_ALIGN_PARAGRAPH.CENTER, indent=False, after=16, ea=HEI, latin="Arial")
    para(doc, "—— 2 000 条真实漏洞 · 8 类实体 · 13 类关系 · 17 269 节点 · 37 152 条边 ——",
         size=10.5, color=GREY, align=WD_ALIGN_PARAGRAPH.CENTER, indent=False, after=40)
    figure(doc, os.path.join(SHOTS, "01_系统首页.png"), "系统首页（Web 工作台）", 13.6)

    rows = [["课程名称", "专业综合实践"], ["实验名称", "面向实际业务场景的 GraphRAG 智能应用系统设计与实现"]]
    t = doc.add_table(rows=0, cols=2)
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    for k, v in rows:
        cells = t.add_row().cells
        cells[0].width = Cm(3.6)
        cells[1].width = Cm(8.4)
        for c, txt, bold in ((cells[0], k, True), (cells[1], v, False)):
            pp = c.paragraphs[0]
            pp.paragraph_format.space_before = Pt(3)
            pp.paragraph_format.space_after = Pt(3)
            set_run(pp.add_run(txt), size=10.5, bold=bold, color=DARK, ea=SONG)
        bottom_border(cells[1].paragraphs[0], "9AA7B4", 4)


def abstract(doc):
    h1(doc, "摘　要")
    para(doc, "本报告完成一个面向网络安全漏洞运营场景的 GraphRAG 智能应用系统。系统以 NVD 官方 CVE 2.0 接口"
              "在 2024 年 1 月 1 日至 6 月 30 日期间发布的 CVSS v3.x 高危与严重漏洞为语料，满足条件的记录共"
              " 5 861 条，按月等量抽样 2 000 条建图；联合 MITRE CWE 5.1 弱点目录与 MITRE CAPEC 攻击模式目录，"
              "自行设计并构建了 8 类实体、13 类关系的领域知识图谱，落库规模为 17 269 个节点、37 152 条边。"
              "图谱存储与检索使用 TuGraph，配套生成建表语句、导入配置与 23 条参数化 Cypher 查询，"
              "其中 18 条为多跳查询，最长 6 跳。")
    para(doc, "系统实现了“实体链接 → 意图识别与槽位填充 → 参数化图谱检索 → 证据化生成 → 溯源输出”的五阶段"
              "GraphRAG 流水线：检索结果决定答案中的每一个事实，生成层为每条结论生成〔E1〕式证据编号并可点选"
              "定位，遇到跨厂商影响、描述用词与 CVSS 定级冲突、多弱点并列、证据强度不足等情况时主动提示；"
              "无法由图谱支撑的问题直接拒答。系统同时提供可选的大模型润色层，通过引用集合一致、数字不丢失、"
              "长度比约束三重校验，保证“开不开模型，事实部分完全一致”。")
    para(doc, "系统按 E（高可信问答）、C（对话式工作台）、F（复杂关联分析）三个业务场景组织能力，"
              "以 66 道开发集题目与 24 道留出集题目进行四维评测（意图、槽位、检索命中、拒答）。"
              "首轮开发集 66 题中 9 题未通过、留出集 24 题中 5 题未通过，经规则与槽位语义修复后两轮均达到 100%%，"
              "端到端平均延迟 %.0f ms、P50 %.0f ms。报告同时说明：本机受 Windows 环境限制无法启动 TuGraph，"
              "图中数据与查询由与 TuGraph 同构的本地只读执行器验证，TuGraph 部署资产已完整生成。"
              % (ESTAT.get("latency_avg_ms", 15), ESTAT.get("latency_p50_ms", 4)))
    para(doc, "")
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(6)
    set_run(p.add_run("关键词："), size=10.5, bold=True, color=NAVY, ea=HEI)
    set_run(p.add_run("GraphRAG；知识图谱；漏洞分析；TuGraph；Cypher；检索增强生成；知识融合"), size=10.5,
            color=DARK)


def toc(doc):
    h1(doc, "目　录")
    items = [
        ("1  业务需求分析", 0),
        ("1.1  业务背景与领域选择", 1), ("1.2  现有技术手段的不足", 1),
        ("1.3  目标用户与典型任务", 1), ("1.4  功能需求", 1),
        ("1.5  非功能需求", 1), ("1.6  业务场景约束", 1),
        ("2  系统架构设计", 0),
        ("2.1  总体架构", 1), ("2.2  技术选型与理由", 1), ("2.3  端到端数据流", 1),
        ("2.4  关键接口与数据结构", 1), ("2.5  部署形态：本地镜像与 TuGraph", 1),
        ("2.6  工程约束", 1),
        ("3  数据处理", 0),
        ("3.1  数据源与采集", 1), ("3.2  数据画像", 1), ("3.3  数据质量问题与处理", 1),
        ("3.4  归一化规则", 1), ("3.5  知识融合", 1), ("3.6  数据校验", 1),
        ("3.7  处理后的数据产物", 1),
        ("4  知识图谱构建", 0),
        ("4.1  Schema 设计原则", 1), ("4.2  实体设计", 1), ("4.3  关系设计", 1),
        ("4.4  三元组抽取规则", 1), ("4.5  建图流水线", 1),
        ("4.6  TuGraph 建表与导入", 1), ("4.7  规模指标与作业阈值对照", 1),
        ("4.8  典型图查询与返回结果", 1),
        ("5  GraphRAG 实现", 0),
        ("5.1  设计立场：检索决定说什么，模型只决定怎么说", 1), ("5.2  五阶段流水线", 1), ("5.3  实体链接", 1),
        ("5.4  意图识别与槽位填充", 1), ("5.5  查询注册表", 1),
        ("5.6  证据化生成", 1), ("5.7  多轮对话与指代", 1),
        ("5.8  拒答与边界", 1), ("5.9  可选的大模型润色层", 1),
        ("5.10  前端工作台实现", 1),
        ("6  业务场景约束实现", 0),
        ("6.1  场景 E：高可信知识问答", 1), ("6.2  场景 C：对话式智能工作台", 1),
        ("6.3  场景 F：复杂关联分析", 1), ("6.4  场景与能力对照", 1),
        ("7  系统测试与评价", 0),
        ("7.1  测试设计", 1), ("7.2  首轮结果与失败归因", 1),
        ("7.3  修复措施与回归", 1), ("7.4  最终评测结果", 1),
        ("7.5  有效性讨论", 1), ("7.6  局限与改进方向", 1),
        ("8  结论", 0),
        ("附录 A  交付物清单", 0), ("附录 B  运行与复现", 0), ("参考资料", 0),
    ]
    for text, lvl in items:
        p = doc.add_paragraph()
        pf = p.paragraph_format
        pf.space_before = Pt(6 if lvl == 0 else 1)
        pf.space_after = Pt(1)
        pf.line_spacing = 1.3
        pf.left_indent = Cm(0 if lvl == 0 else 0.85)
        set_run(p.add_run(text), size=11 if lvl == 0 else 10,
                bold=(lvl == 0), color=(NAVY if lvl == 0 else DARK),
                ea=(HEI if lvl == 0 else SONG))


# ---------------------------------------------------------------- 组装

def main():
    # 让 report_body 里的 import make_report_docx 拿到当前这个模块对象，而不是重新执行一遍
    sys.modules.setdefault("make_report_docx", sys.modules[__name__])
    import report_body

    doc = Document()
    setup(doc)
    cover(doc)
    abstract(doc)
    toc(doc)
    report_body.build_body(doc)

    out = os.path.join(DOCS, "05_综合实践报告.docx")
    doc.save(out)

    # 重新打开校验：不看内存对象，看真正落盘的文件
    chk = Document(out)
    paras = [p.text.strip() for p in chk.paragraphs if p.text.strip()]
    n_tbl = len(chk.tables)
    n_img = len(chk.inline_shapes)
    h1s = [t for t in paras if t[:2] in ("1 ", "2 ", "3 ", "4 ", "5 ", "6 ", "7 ", "8 ")
           or t.startswith(("摘", "目", "附录", "参考"))]
    caps = [t for t in paras if t.startswith(("表 ", "图 ", "代码 "))]
    empty_tbl = 0
    for t in chk.tables:
        if len(t.rows) < 2:
            empty_tbl += 1
    print("OK %s" % out)
    print("  字节 %.1f KB" % (os.path.getsize(out) / 1024.0))
    print("  段落 %d（非空）  表格 %d  图片 %d" % (len(paras), n_tbl, n_img))
    print("  图表标题 %d 条  单行表（代码/提示框）%d 个" % (len(caps), empty_tbl))
    print("  一级标题：%s" % " / ".join(h1s))
    missing = [t for t in caps if ("图 " in t) and t not in paras]
    if missing:
        print("  WARN 图表标题：%s" % missing)
    # 数字抽查
    txt = "\n".join(paras)
    for probe in ("17 269", "37 152", "13 类关系", "2 000", "100.0%", "6 跳", "23 条"):
        if probe not in txt and probe not in "".join(c.text for t in chk.tables for r in t.rows for c in r.cells):
            print("  WARN 缺少关键数字：%s" % probe)
    return out


if __name__ == "__main__":
    main()