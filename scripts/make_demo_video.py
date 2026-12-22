# -*- coding: utf-8 -*-
"""生成实验 4 的演示视频：截图 + 解说 + 字幕，输出 docs/演示视频.mp4。

用法：
    python scripts/make_demo_video.py --json      # 写出 _video/shots.json 与卡片
    powershell ... make_demo_narration.ps1        # 合成 _video/audio/sNN.wav
    python scripts/make_demo_video.py --render    # 渲染帧并编码 mp4
"""
import json
import math
import os
import shutil
import subprocess
import sys
import wave

import numpy as np
from PIL import Image, ImageDraw, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
VID = os.path.join(ROOT, "_video")
AUD = os.path.join(VID, "audio")
CARDS = os.path.join(VID, "cards")
SHOTS_JSON = os.path.join(VID, "shots.json")
OUT = os.path.join(ROOT, "docs", "演示视频.mp4")

W, H = 1600, 1000
FPS = 15
LEAD = 0.6          # 每段开始的静音
FADE = 0.35         # 首尾淡入淡出
BOX = (1500, 690)   # 截图/卡片的最大显示区域

NAVY = (31, 78, 121)
LBLUE = (220, 230, 241)
DARK = (33, 37, 41)
GREY = (89, 89, 89)
WHITE = (255, 255, 255)
ORANGE = (176, 106, 30)

FP = "C:/Windows/Fonts/msyh.ttc"
FPB = "C:/Windows/Fonts/msyhbd.ttc"


def font(size, bold=False):
    return ImageFont.truetype(FPB if bold else FP, size)


SHOTS = [
    dict(seg=1, tag="开场", img="_video/cards/01_title.png", title="实验 4　基于漏洞知识图谱的网络安全智能分析与问答系统",
         caption="2 000 条真实漏洞 · 8 类实体 · 13 类关系 · 17 269 节点 · 37 152 条边",
         narration="这是一次专业综合实践，题目是基于漏洞知识图谱的网络安全智能分析与问答系统。"
                   "语料是二〇二四年上半年 NVD 官方接口发布的高危与严重漏洞，官方窗口共五千八百六十一条，"
                   "按月等量抽样出两千条用于建图，再联合 CWE 与 CAPEC 两个目录，"
                   "自建了八类实体、十三类关系的知识图谱，一共一万七千二百六十九个节点、三万七千一百五十二条边。"),
    dict(seg=2, tag="界面", img="screenshots/01_系统首页.png", title="系统首页：三个场景，一套流水线",
         caption="左栏三个业务场景与 24 个示例问题；中栏对话；右栏子图 / 证据 / 轨迹",
         narration="打开系统首页，左边是三个业务场景，中间是对话区，右边是子图、证据、轨迹三个视图。"
                   "三个场景分别是高可信知识问答、对话式智能工作台和复杂关联分析，"
                   "它们不是三套系统，而是同一套能力的不同约束面。"),
    dict(seg=3, tag="问答", img="screenshots/02_严重程度分布问答.png", title="一次完整问答：从问题到数字",
         caption="问题 → 意图识别 → 参数绑定 → 执行 Q01 → 模板生成，每个数字带证据编号",
         narration="先问一个最基础的问题：严重程度分布是什么样的。系统识别出这是聚合意图，执行第一条查询，"
                   "回答高危一千四百五十九个，占百分之七十三，严重五百四十一个，占百分之二十七点一，"
                   "每一个数字后面都跟着一个证据编号。"),
    dict(seg=4, tag="关联视图", img="screenshots/03_漏洞子图关联视图.png", title="子图视图：以漏洞为中心的一跳邻域",
         caption="厂商、产品、版本、弱点、攻击模式按类型分环排布，颜色区分类型",
         narration="右栏的子图视图以这个漏洞为中心，一跳邻域里的厂商、产品、版本、弱点和攻击模式按类型分环排布。"
                   "这些节点不是画出来的示意图，而是刚才那条查询真实返回的数据。"),
    dict(seg=5, tag="证据", img="screenshots/04_证据溯源面板.png", title="证据面板：每条结论都能点回原句",
         caption="7 个字段：编号 / 结论 / 查询 / 后端 / 参数 / 返回行 / 路径",
         narration="证据面板列出每条结论的来源：用了哪条查询、绑定了哪些参数、返回了多少行。"
                   "运营看到一条可疑结论时，可以一路追到语句级，这就是场景 E 要的可信。"),
    dict(seg=6, tag="轨迹", img="screenshots/05_检索轨迹与Cypher.png", title="检索轨迹：实际执行的 Cypher 与耗时",
         caption="语句、参数、后端、耗时全部摊开，答案与证据由同一份返回结构驱动",
         narration="检索轨迹视图把这一轮真正执行的 Cypher、参数、后端和耗时都摊开。"
                   "前端三个视图由同一份返回结构驱动，所以不会出现答案说五个、证据只显示四条这种错位。"),
    dict(seg=7, tag="多轮", img="screenshots/06_多轮对话工作台.png", title="多轮对话：显式槽位，整体替换",
         caption="先问 CVE-2024-20253 的弱点，再问它的攻击向量，最后问「那 CWE-89 呢」",
         narration="多轮对话靠的是显式的会话槽位，不靠模型记忆。先问 CVE-2024-20253 的弱点，再问它的攻击向量，"
                   "最后问那 CWE-89 呢。新实体整体替换旧槽位，而不是叠加，"
                   "否则追问就会变成在这个漏洞里找 CWE-89，结果为零行。"),
    dict(seg=8, tag="边界", img="screenshots/07_拒答与边界提示.png", title="拒答：把能力边界说清楚",
         caption="cisco 的股价是多少 → 说明只回答漏洞相关问题，并给出 9 条可问示例",
         narration="图谱撑不住的问题直接拒答。比如问 cisco 的股价是多少，系统会说明自己只回答漏洞、弱点、"
                   "攻击模式相关的问题，并给出九条可以问的示例。拒答不是失败，而是能力边界声明。"),
    dict(seg=9, tag="关联分析", img="screenshots/08_最短路径关联分析.png", title="六跳最短路径：cisco 到 dell",
         caption="厂商 → 产品 → 漏洞 → 弱点（CWE-502）→ 漏洞 → 产品 → 厂商，六跳可达",
         narration="复杂关联分析是这个系统的重点。思科和戴尔之间最短路径六跳可达，"
                   "中间经过两个产品、两个漏洞，以及共同的弱点类型，不可信数据反序列化 CWE-502。"
                   "这类问题用一条 SQL 加一个 LIKE 是做不出来的，路径长度事先未知，只有图遍历才找得到。"),
    dict(seg=10, tag="评测", img="_video/cards/02_eval.png", title="评测：四维自动判定，先失败再修复",
         caption="66 道开发题 + 24 道留出题；四维判定终态全部 100%，平均 15 毫秒",
         narration="评测用六十六道开发题和二十四道留出题，按意图、槽位、检索命中、拒答四个维度自动判定。"
                   "首轮共有十四道题失败，逐条归因后归成六类修复，最终两套题集的四个维度全部达到百分之百，"
                   "平均延迟十五毫秒，百分之九十五分位一百四十八毫秒。"),
    dict(seg=11, tag="交付", img="_video/cards/03_deliver.png", title="交付物与提交",
         caption="源代码、数据、Schema 与查询、部署说明、报告、截图与视频、开源资源说明",
         narration="交付物包括源代码、原始与处理后数据、图谱 Schema 与导入脚本、部署运行说明、"
                   "综合实践报告、运行截图与这份演示视频，以及开源与外部资源说明。"
                   "图谱的存储与检索使用 TuGraph，建表语句、导入配置与二十三条参数化查询已经全部生成。"),
]


# ---------------------------------------------------------------- 音频

def wav_duration(path):
    with wave.open(path, "rb") as w:
        return w.getnframes() / float(w.getframerate()), w.getframerate(), w.getnchannels(), w.getsampwidth()


def build_audio():
    """把每段解说拼成一条音轨，段间留 LEAD 秒静音。"""
    parts = []
    total = 0.0
    rate = None
    for i, s in enumerate(SHOTS, 1):
        p = os.path.join(AUD, "s%02d.wav" % i)
        if not os.path.exists(p):
            raise SystemExit("缺少解说音频：%s" % p)
        dur, r, ch, sw = wav_duration(p)
        if sw != 2 or ch != 1:
            raise SystemExit("音频格式不是 16bit 单声道：%s" % p)
        if rate is None:
            rate = r
        elif r != rate:
            raise SystemExit("采样率不一致：%s（%d != %d）" % (p, r, rate))
        parts.append((p, dur))
        total += LEAD + dur
    with wave.open(os.path.join(VID, "narration.wav"), "wb") as out:
        out.setnchannels(1)
        out.setsampwidth(2)
        out.setframerate(rate)
        for p, dur in parts:
            out.writeframes(np.zeros(int(rate * LEAD), dtype="<i2").tobytes())
            with wave.open(p, "rb") as w:
                out.writeframes(w.readframes(w.getnframes()))
    print("音轨 %.1f 秒，%d 段，%d Hz" % (total, len(parts), rate))
    return parts, rate, total


# ---------------------------------------------------------------- 画面

def fit(img, box):
    r = min(box[0] / float(img.width), box[1] / float(img.height))
    return img.resize((max(2, int(img.width * r)), max(2, int(img.height * r))), Image.LANCZOS)


def base_canvas(title, segno):
    img = Image.new("RGB", (W, H), WHITE)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W, 88], fill=NAVY)
    d.text((36, 26), "基于漏洞知识图谱的网络安全智能分析与问答系统", font=font(24, True), fill=WHITE)
    lab = "实验 4 演示　%02d / %02d" % (segno, len(SHOTS))
    f = font(22)
    wd = d.textbbox((0, 0), lab, font=f)[2]
    d.text((W - 36 - wd, 30), lab, font=f, fill=(200, 215, 232))
    d.text((36, 104), title, font=font(28, True), fill=DARK)
    return img


def paste_center(canvas, im):
    x = (W - im.width) // 2
    y = 152 + (BOX[1] - im.height) // 2
    return x, y


def draw_caption(canvas, caption, tag):
    d = ImageDraw.Draw(canvas)
    top = 856
    d.rectangle([0, top, W, H], fill=(242, 246, 251))
    d.rectangle([0, top, 10, H], fill=ORANGE)
    d.text((36, top + 16), tag, font=font(22, True), fill=ORANGE)
    f = font(28)
    # 简单折行
    words = list(caption)
    lines, cur = [], ""
    for ch in words:
        if d.textbbox((0, 0), cur + ch, font=f)[2] > W - 150:
            lines.append(cur)
            cur = ch
        else:
            cur += ch
    if cur:
        lines.append(cur)
    y = top + 54
    for ln in lines[:2]:
        d.text((36, y), ln, font=f, fill=DARK)
        y += 38


def find_ffmpeg():
    """按 PATH -> 环境变量 FFMPEG_DIR -> imageio_ffmpeg 安装目录 的顺序查找 ffmpeg。"""
    cand = shutil.which("ffmpeg")
    if cand:
        return cand
    dirs = []
    if os.environ.get("FFMPEG_DIR"):
        dirs.append(os.environ["FFMPEG_DIR"])
    try:  # pip 安装的 imageio-ffmpeg 自带静态编译版
        import imageio_ffmpeg
        dirs.append(os.path.dirname(imageio_ffmpeg.get_ffmpeg_exe()))
    except Exception:
        pass
    for d in dirs:
        if not d or not os.path.isdir(d):
            continue
        exes = sorted(x for x in os.listdir(d) if x.lower().startswith("ffmpeg") and x.lower().endswith(".exe"))
        if exes:
            return os.path.join(d, exes[0])
    raise SystemExit("找不到 ffmpeg：请把 ffmpeg 加入 PATH，或设置环境变量 FFMPEG_DIR（也可 pip install imageio-ffmpeg）")


def render_frames(parts, out_path):
    """逐帧渲染并写入 ffmpeg 的 stdin。"""
    ffmpeg = find_ffmpeg()

    cmd = [ffmpeg, "-y", "-loglevel", "error",
           "-f", "rawvideo", "-pix_fmt", "rgb24", "-s", "%dx%d" % (W, H), "-r", str(FPS), "-i", "pipe:0",
           "-i", os.path.join(VID, "narration.wav"),
           "-c:v", "libx264", "-preset", "medium", "-crf", "22", "-pix_fmt", "yuv420p",
           "-c:a", "aac", "-b:a", "160k", "-shortest", "-movflags", "+faststart", out_path]
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE)

    total = 0
    for i, (s, (p, dur)) in enumerate(zip(SHOTS, parts), 1):
        path = os.path.join(ROOT, s["img"].replace("/", os.sep))
        src = Image.open(path).convert("RGB")
        fitim = fit(src, BOX)
        big = fitim.resize((int(fitim.width * 1.06), int(fitim.height * 1.06)), Image.LANCZOS)
        canvas = base_canvas(s["title"], i)
        x, y = paste_center(canvas, fitim)
        cap = canvas.copy()
        draw_caption(cap, s["caption"], s["tag"])

        n = max(24, int(round((LEAD + dur) * FPS)))
        fade_n = max(4, int(FADE * FPS))
        for k in range(n):
            t = k / float(n - 1) if n > 1 else 1.0
            z = 1.0 + 0.05 * t
            cw, chh = int(big.width / z), int(big.height / z)
            cx, cy = (big.width - cw) // 2, (big.height - chh) // 2
            crop = big.crop((cx, cy, cx + cw, cy + chh)).resize(fitim.size, Image.LANCZOS)
            frame = cap.copy()
            frame.paste(crop, (x, y))
            if k < fade_n:
                frame = Image.blend(Image.new("RGB", (W, H), WHITE), frame, (k + 1) / float(fade_n))
            elif k >= n - fade_n:
                frame = Image.blend(frame, Image.new("RGB", (W, H), WHITE),
                                    (k - (n - fade_n) + 1) / float(fade_n))
            proc.stdin.write(frame.tobytes())
            total += 1
        print("  段 %02d  %-28s %5.1f s  %4d 帧" % (i, s["tag"], LEAD + dur, n))

    proc.stdin.close()
    proc.wait()
    if proc.returncode != 0:
        raise SystemExit("ffmpeg 失败：%d" % proc.returncode)
    print("总帧数 %d，约 %.1f 秒" % (total, total / float(FPS)))
    print("输出 %s  %.1f MB" % (out_path, os.path.getsize(out_path) / 1048576.0))


def write_json():
    os.makedirs(AUD, exist_ok=True)
    os.makedirs(CARDS, exist_ok=True)
    data = [dict(i=i, seg=s["seg"], tag=s["tag"], title=s["title"], caption=s["caption"],
                 narration=s["narration"]) for i, s in enumerate(SHOTS, 1)]
    with open(SHOTS_JSON, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
    print("写出 %s（%d 段，解说 %d 字）" % (SHOTS_JSON, len(data), sum(len(d["narration"]) for d in data)))


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "--render"
    if mode == "--json":
        write_json()
    else:
        parts, rate, total = build_audio()
        render_frames(parts, OUT)