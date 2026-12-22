# -*- coding: utf-8 -*-
"""生成报告用的两张结构图：系统架构图、GraphRAG 流水线图（Pillow 手绘）。"""
import os

from PIL import Image, ImageDraw, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "docs", "_figs")
os.makedirs(OUT, exist_ok=True)

CJK = "C:/Windows/Fonts/msyh.ttc"
CJK_B = "C:/Windows/Fonts/msyhbd.ttc"


def font(size, bold=False):
    path = CJK_B if bold else CJK
    try:
        return ImageFont.truetype(path, size)
    except Exception:
        return ImageFont.truetype("C:/Windows/Fonts/simhei.ttf", size)


NAVY = (31, 78, 121)
LBLUE = (220, 230, 241)
GREY = (89, 89, 89)
LINE = (140, 160, 180)
GREEN = (46, 125, 90)
ORANGE = (176, 106, 30)


def center(d, xy, text, f, fill=NAVY):
    x0, y0, x1, y1 = xy
    tw = d.textlength(text, font=f)
    th = f.size
    d.text((x0 + (x1 - x0 - tw) / 2, y0 + (y1 - y0 - th) / 2 - 2), text, font=f, fill=fill)


def box(d, xy, lines, fill=(248, 250, 253), outline=LINE, fs=15, bold_first=False, radius=7):
    d.rounded_rectangle(xy, radius=radius, fill=fill, outline=outline, width=2)
    x0, y0, x1, y1 = xy
    fs_list = lines if isinstance(lines, list) else [lines]
    n = len(fs_list)
    lh = fs + 8
    total = n * lh
    cy = y0 + (y1 - y0 - total) / 2
    for i, t in enumerate(fs_list):
        f = font(fs if not (bold_first and i == 0) else fs + 1, bold=(bold_first and i == 0))
        tw = d.textlength(t, font=f)
        d.text((x0 + (x1 - x0 - tw) / 2, cy + i * lh), t, font=f,
               fill=(NAVY if (bold_first and i == 0) else (33, 37, 41)))


def arrow(d, x, y0, y1, color=NAVY):
    d.line([(x, y0), (x, y1)], fill=color, width=3)
    d.polygon([(x - 7, y1 - 10), (x + 7, y1 - 10), (x, y1)], fill=color)


def architecture():
    W, H = 1240, 1000
    img = Image.new("RGB", (W, H), "white")
    d = ImageDraw.Draw(img)
    d.text((40, 26), "图 2-1  系统总体架构（5 层）", font=font(24, True), fill=NAVY)
    d.line([(40, 66), (W - 40, 66)], fill=NAVY, width=2)

    layers = [
        ("应用层", ["Web 工作台（三栏联动）", "问答 API", "子图 / 证据 / 轨迹视图"], (232, 240, 250)),
        ("生成层", ["意图识别（23）", "槽位填充", "证据模板（22）", "引用与冲突提示"], (226, 238, 232)),
        ("检索层", ["实体链接", "查询注册表（23 条 Cypher）", "图执行器（变长/最短路径/聚合）"], (250, 240, 226)),
        ("图谱层", ["TuGraph（8 顶点 / 14 边）", "本地只读镜像（同构 Cypher）"], (238, 232, 244)),
        ("数据层", ["NVD CVE 5861", "CWE 985", "CAPEC 615", "归一化 / 融合 → 22 个 CSV"], (240, 240, 240)),
    ]
    top, lh, gap = 96, 148, 34
    for i, (name, items, bg) in enumerate(layers):
        y0 = top + i * (lh + gap)
        # 层名条
        d.rounded_rectangle([(40, y0), (196, y0 + lh)], radius=8, fill=NAVY)
        center(d, (40, y0, 196, y0 + lh), name, font(21, True), fill="white")
        # 组件盒
        x = 216
        n = len(items)
        avail = W - 40 - x
        bw = (avail - (n - 1) * 16) / n
        for j, it in enumerate(items):
            bx = x + j * (bw + 16)
            box(d, (bx, y0 + 18, bx + bw, y0 + lh - 18), it.split("|"), fill=bg, fs=15)
        if i < len(layers) - 1:
            arrow(d, W / 2, y0 + lh, y0 + lh + gap)

    # 左侧标注请求方向
    d.text((44, top + lh + 2), "请求方向 ↓", font=font(13), fill=GREEN)

    d.text((40, H - 44), "说明：自上而下为一次问答的请求方向；图谱层的两种后端读同一份 CSV、跑同一批 Cypher。", font=font(14), fill=GREY)
    img.save(os.path.join(OUT, "arch.png"))


def pipeline():
    W, H = 1240, 560
    img = Image.new("RGB", (W, H), "white")
    d = ImageDraw.Draw(img)
    d.text((40, 26), "图 5-1  GraphRAG 五阶段流水线", font=font(24, True), fill=NAVY)
    d.line([(40, 66), (W - 40, 66)], fill=NAVY, width=2)

    steps = [
        ("① 实体链接", ["CVE / CWE / CAPEC", "厂商 / 产品 / 版本", "评分与严重度"]),
        ("② 意图与槽位", ["23 条规则打分", "槽位需求校验", "缺槽位 → 追问"]),
        ("③ 图谱检索", ["参数化 Cypher", "变长关系 / 最短路径", "聚合与计数"]),
        ("④ 证据化生成", ["结论句 + 逐条证据", "〔E1〕引用编号", "冲突与强度提示"]),
        ("⑤ 溯源输出", ["答案 + 子图 + 轨迹", "证据可点选定位", "会话槽位更新"]),
    ]
    n = len(steps)
    bw, gap = 208, 26
    total = n * bw + (n - 1) * gap
    x0 = (W - total) / 2
    y0, bh = 100, 150
    for i, (title, items) in enumerate(steps):
        bx = x0 + i * (bw + gap)
        d.rounded_rectangle([(bx, y0), (bx + bw, y0 + bh)], radius=8, fill=LBLUE, outline=NAVY, width=2)
        center(d, (bx, y0 + 6, bx + bw, y0 + 44), title, font(17, True), fill=NAVY)
        for j, it in enumerate(items):
            f = font(13)
            tw = d.textlength(it, font=f)
            d.text((bx + (bw - tw) / 2, y0 + 54 + j * 26), it, font=f, fill=(33, 37, 41))
        if i < n - 1:
            d.line([(bx + bw, y0 + bh / 2), (bx + bw + gap - 4, y0 + bh / 2)], fill=NAVY, width=3)
            d.polygon([(bx + bw + gap - 10, y0 + bh / 2 - 6), (bx + bw + gap - 10, y0 + bh / 2 + 6),
                       (bx + bw + gap, y0 + bh / 2)], fill=NAVY)

    # 下方辅助说明
    box(d, (x0, y0 + bh + 44, x0 + 520, y0 + bh + 128),
        ["会话槽位：每轮整体替换，指代只继承最近一轮", "零行结果 / 越界问题 → 直接拒答并给出可问范围"],
        fill=(250, 240, 226), fs=14)
    box(d, (x0 + 560, y0 + bh + 44, W - x0, y0 + bh + 128),
        ["可选大模型润色：只改措辞；引用集合与数字必须一致", "任一校验失败 → 静默回退模板答案"],
        fill=(226, 238, 232), fs=14)
    d.text((40, H - 42), "说明：①→⑤ 为一次问答的完整路径；灰底两张卡片为跨轮次状态与可选的表达层增强。",
           font=font(14), fill=GREY)
    img.save(os.path.join(OUT, "pipeline.png"))


if __name__ == "__main__":
    architecture()
    pipeline()
    for name in ("arch.png", "pipeline.png"):
        p = os.path.join(OUT, name)
        print(name, os.path.getsize(p), Image.open(p).size)