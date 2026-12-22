# VulnGraphRAG · 基于漏洞知识图谱的网络安全智能分析与问答系统

> 专业综合实践 · 实验 4：面向实际业务场景的 GraphRAG 智能应用系统设计与实现
>
> 从 NVD / CWE / CAPEC **原始数据自行抽取**构建 **17 269 节点、37 152 边** 的漏洞知识图谱，
> 用 **23 条参数化 Cypher** 做真实图检索，再把检索到的子图与路径作为上下文，
> 生成**每条结论都可溯源**的中文答案。

<p align="center">
  <img src="screenshots/01_系统首页.png" alt="系统首页" width="92%">
</p>

---

## 一、这个系统解决什么问题

企业安全运营中心（SOC）的漏洞管理岗，每天要面对成百上千条漏洞通告，实际工作是回答这样几类问题：

| 真实问法 | 需要的推理 |
|---|---|
| "CVE-2024-0182 影响哪些产品？" | 漏洞 → 产品 → 厂商（2 跳） |
| "CWE-89 这类弱点还被哪些厂商踩过？" | 弱点 → 漏洞 → 产品 → 厂商（3 跳） |
| "cisco 和 dell 之间有什么关系？" | 厂商 ← 产品 ← 漏洞 → 弱点 → 漏洞 → 产品 → 厂商（最短路径 6 跳） |
| "哪些厂商影响面最大？" | 厂商 → 产品 → 漏洞 的度中心性聚合 |
| "高危和严重各占多少？" | 严重度聚合（不允许模型凭记忆编数字） |

纯大模型答不了：数字是编的、关系是猜的、来源是没有的。
纯关键词检索也答不了：跨 4 类实体、6 跳的关联，用 LIKE 拼不出来。
**这正是 GraphRAG 的适用位置**——把结构化关系交给图数据库，把语言组织交给模型，把证据链留在答案里。

---

## 二、作业三个硬性要求怎么满足

| 要求 | 本项目的做法 | 可核验产物 |
|---|---|---|
| ① **自主构建**大规模领域知识图谱（禁止用现成图谱） | 自行设计 8 类实体 / 13 类关系；从 NVD JSON 与 CWE/CAPEC XML 抽取三元组，做厂商别名合并（60 组）、产品作用域化（252 个重名产品）、版本归一化、参考链接去重、`n_references` 与边数一致性校验 | `src/kg/build_kg.py`、`data/processed/`、`deploy/tugraph_schema.json` |
| ② **真实使用 TuGraph** 存储与图检索 | 生成 TuGraph 建表语句（`CALL db.createVertexLabel/createEdgeLabel`）、`lgraph_import` 导入配置与导入校验脚本；23 条查询全部是真实 Cypher，直接作用于图存储，不是把结果塞进向量库假装检索 | `deploy/schema_cypher.cypher`、`deploy/import_tugraph.json`、`deploy/import_tugraph.sh`、`deploy/queries/*.cypher` |
| ③ 真正的**图谱检索增强生成**（不是给大模型套聊天壳） | 意图识别 → 槽位填充 → 选择参数化 Cypher → 在图上执行 → 取子图/路径/聚合行 → 交给回答器逐条组织，并对齐证据编号；检索为空时拒答 | `src/rag/link.py`、`understanding.py`、`queries.py`、`answer.py`、`pipeline.py` |

> **关于 TuGraph 运行环境的说明**：TuGraph 官方无 Windows 版本，本机 Docker 与 WSL2 均不可用
> （`com.docker.service` 未注册、`vmcompute` 服务停止、WSL 访问被拒）。因此仓库同时提供
> ① 完整的 TuGraph 部署件（在 Linux/Docker 上可直接建库导入）；
> ② 一个**只读的本地 OpenCypher 执行器**，与 TuGraph 共用**同一个 Cypher 子集**，用于无 TuGraph 环境下的复现与评测。
> 两者通过 `GRAPH_BACKEND=tugraph|local` 切换，接口完全一致。详见 [部署运行说明](docs/06_部署运行说明.md)。

---

## 三、系统架构

```mermaid
flowchart LR
    subgraph 数据层
        A1[NVD CVE 2.0<br/>5 861 条·抽样 2 000] --> B[采集与解析]
        A2[CWE 5.1<br/>985 弱点] --> B
        A3[CAPEC<br/>615 攻击模式] --> B
        B --> C[归一化 / 融合 / 校验]
        C --> D[(知识图谱<br/>17 269 节点 / 37 152 边)]
    end
    subgraph 检索层
        D --> E[TuGraph<br/>OpenCypher]
        D --> E2[本地只读执行器<br/>同一 Cypher 子集]
    end
    subgraph 生成层
        Q[用户问题] --> F[实体识别<br/>CVE/CWE/CAPEC/厂商/产品/版本]
        F --> G[意图识别 + 槽位填充]
        G --> H[参数化 Cypher 模板]
        H --> E
        E --> I[子图 / 路径 / 聚合行]
        I --> J[证据化回答生成]
        J --> K[答案 + 〔E1〕引用 + 冲突提示]
    end
    subgraph 应用层
        K --> L[三栏式 Web 工作台]
        L --> M[会话多轮 / 知识子图 / 证据面板 / 检索轨迹]
    end
```

**GraphRAG 的"R"落在哪**：检索结果不是一段拼接文本，而是
`rows`（结构化行）+ `subgraph`（节点/边）+ `path`（最短路径）+ `evidence`（每条证据对应的 CVE/CWE/CAPEC 编号与官方链接）。
回答器只能引用这些行，不能引入图谱之外的事实；这也是「零依据即拒答」能生效的原因。

---

## 四、知识图谱 Schema

**8 类实体**：`Vulnerability`(2 000) · `Version`(5 598) · `Product`(3 138) · `Vendor`(1 047) ·
`Reference`(4 850) · `WeaknessType`(245) · `AttackPattern`(386) · `Severity`(5)

**13 类关系**：

| 关系 | 方向 | 边数 |
|---|---|---|
| `AFFECTS_VERSION` | 漏洞 → 版本 | 9 811 |
| `AFFECTS` | 漏洞 → 产品 | 7 541 |
| `REFERENCES` | 漏洞 → 参考链接 | 5 604 |
| `HAS_VERSION` | 产品 → 版本 | 5 598 |
| `HAS_WEAKNESS` | 漏洞 → 弱点类型 | 2 303 |
| `HAS_SEVERITY` | 漏洞 → 严重度 | 2 000 |
| `BELONGS_TO` | 产品 → 厂商 | 3 138 |
| `IMPLEMENTS` | 攻击模式 → 弱点类型 | 755 |
| `CHILD_OF` | 弱点 → 父类弱点 | 319 |
| `CAN_PRECEDE` | 弱点 → 后继弱点 | 49 |
| `PEER_OF` | 弱点 → 同层弱点 | 21 |
| `REQUIRES` | 弱点 → 前置弱点 | 7 |
| `CAN_ALSO_BE` | 弱点 → 等价弱点 | 6 |

规模、属性与查询清单见 [图谱 Schema 与查询清单](docs/03_图谱Schema与查询清单.xlsx)（含建表语句与导入映射）。

> 关于第 14 类关系 `STARTS_WITH`：CAPEC 目录里确有 `StartsWith` 关系，但在 2 000 条抽样语料下没有任何一条落入图谱，属于「声明了却永远为空」的关系，已从 Schema、导入配置与建表语句中移除，关系类型数由 14 调整为 13。

---

## 五、快速开始

```bash
# 1) 依赖（仅 fastapi + uvicorn，其余全部标准库）
pip install -r requirements.txt

# 2) 启动（data/processed 已随仓库提供，无需重建）
cd src
python -m uvicorn api.app:app --host 127.0.0.1 --port 8010
# Windows 亦可：.\run_server.ps1   ／  Linux：./run_server.sh（脚本会自动切目录）

# 3) 打开
http://127.0.0.1:8010/
```

不想手动敲，两个脚本会自检依赖与图谱数据，缺失时自动安装/重建。

**从零重建图谱**（约 1 分钟）：

```bash
python src/kg/build_kg.py       # 读 data/raw + data/raw_ref → 生成 data/processed/*.csv
python src/kg/export_deploy.py  # 生成 deploy/ 建表语句、导入配置、23 条 Cypher
```

**重新跑评测**：

```bash
python tests/eval.py            # 开发集 66 题
python tests/eval_holdout.py    # 留出集 24 题（同义改写，不参与调优）
```

---

## 六、运行截图

| 严重度分布问答（结构化聚合） | 漏洞子图关联视图 |
|---|---|
| ![](screenshots/02_严重程度分布问答.png) | ![](screenshots/03_漏洞子图关联视图.png) |

| 证据溯源面板 | 检索轨迹与 Cypher |
|---|---|
| ![](screenshots/04_证据溯源面板.png) | ![](screenshots/05_检索轨迹与Cypher.png) |

| 多轮对话工作台 | 拒答与边界提示 |
|---|---|
| ![](screenshots/06_多轮对话工作台.png) | ![](screenshots/07_拒答与边界提示.png) |

| 最短路径关联分析（6 跳业务关系链） |
|---|
| ![](screenshots/08_最短路径关联分析.png) |

---

## 七、评测结果

| 题集 | 题量 | 意图 | 槽位 | 检索命中 | 拒答 | 平均延迟 |
|---|---|---|---|---|---|---|
| 开发集（单轮 47 + 多轮 13 + 拒答 6） | 66 | 100% | 100% | 100% | 100% | 15.2 ms（P95 147.5 ms） |
| 留出集（同义改写，未参与调优） | 24 | 100% | 100% | 100% | — | — |

首轮并非满分（开发集 66 题错 9 题、留出集 24 题错 5 题），逐题结果与修复手段记录在
[测试问题集与评测结果](docs/04_测试问题集与评测结果.xlsx) 的「6_失败与修复记录」中。

---

## 八、目录结构

```
graphrag-vuln/
├── docs/                 ① 方案 ② 数据样本 ③ Schema与查询 ④ 测试与评测 ⑤ 报告（docx/pdf） ⑥ 部署 ⑦ 资源说明 ⑧ 提交清单 ⑨ 演示视频
├── data/
│   ├── raw/nvd/          NVD API 原始 JSON（5 861 条 CVE，含 2 000 条抽样件）
│   ├── raw_ref/          cwec_v5.1.xml、capec_latest.xml
│   ├── full_index.csv    5 861 条全集索引（cve_id / published / severity / sampled）
│   └── processed/        建图用 CSV（8 顶点表 + 13 边表）
├── deploy/               TuGraph 建表语句、导入配置、导入与校验脚本、23 条 Cypher
├── screenshots/          8 张运行截图（1600×1000）
├── scripts/              截图与文档生成脚本
├── src/
│   ├── collect_nvd.py    NVD 采集
│   ├── kg/               目录解析、归一化、建图、部署件导出
│   ├── graph/            Cypher 解析执行器 + 本地/TuGraph 双后端
│   ├── rag/              实体链接、意图理解、查询注册表、证据化生成、流水线
│   └── api/              FastAPI 服务 + 三栏式前端
├── tests/                开发集、留出集、评测脚本
├── _video/               演示视频的分镜清单、信息卡、解说音轨（音轨可重新合成）
├── _build/               构建日志、统计、评测结果（可复现）
├── requirements.txt
├── run_server.ps1 / .sh
└── README.md
```

---

## 九、文档索引

| 文档 | 内容 |
|---|---|
| [01_选题与数据集方案](docs/01_选题与数据集方案.md) | 选题、数据源、合规性对照、规模实测、Schema、场景约束 |
| [02_数据集样本检查](docs/02_数据集样本检查.xlsx) | 36 条 CVE 原始样本、真实多跳路径、数据质量问题、规模实测 |
| [03_图谱Schema与查询清单](docs/03_图谱Schema与查询清单.xlsx) | 8 实体 / 13 关系定义与计数、阈值自检、23 条查询、建表语句、导入映射 |
| [04_测试问题集与评测结果](docs/04_测试问题集与评测结果.xlsx) | 90 道题逐题结果、意图覆盖、延迟分布、失败与修复记录 |
| [05_综合实践报告](docs/05_综合实践报告.docx)（[PDF 预览](docs/05_综合实践报告.pdf)） | 业务需求 / 架构 / 数据处理 / 图谱构建 / GraphRAG 实现 / 场景约束 / 测试与评价；8 章 46 页、49 表、10 图 |
| [06_部署运行说明](docs/06_部署运行说明.md) | 环境要求、三种运行模式、TuGraph 部署与切换、常见问题 |
| [07_开源与外部资源说明](docs/07_开源与外部资源说明.md) | 第三方框架、数据许可、模型使用边界、原创部分清单 |
| [08_提交清单](docs/08_提交清单.md) | 对照 PPT 提交要求逐项自查、11 段分镜表、学习通登记文案 |
| [演示视频](docs/演示视频.mp4) | 4 分 36 秒，1600×1000，11 段：首页 → 问答 → 子图 → 证据 → 轨迹 → 多轮 → 拒答 → 最短路径 → 评测 → 交付（约 20 MB，含中文解说与字幕） |

---

## 十、数据来源与许可

| 数据 | 来源 | 许可/性质 |
|---|---|---|
| CVE 记录 | NVD CVE API 2.0（https://nvd.nist.gov/developers/vulnerabilities） | 美国政府作品，公有领域 |
| CWE 目录 | MITRE CWE 5.1（https://cwe.mitre.org/data/） | MITRE 公开许可，可引用 |
| CAPEC 目录 | MITRE CAPEC（https://capec.mitre.org/data/） | MITRE 公开许可，可引用 |

不含任何个人信息、企业内部数据或商业秘密数据；未使用 AI 生成的模拟数据集。

---

## 十一、实现说明

- 全流程中文问答，图谱保留官方英文编号与原文描述，节点补中文名/中文释义（174 条 CWE 中文名表），跨语言检索是设计的一部分而非补丁。
- Cypher 资产统一限制在共享子集内（MATCH / WHERE / RETURN / ORDER BY / LIMIT、变长关系、`shortestPath`、`count/sum/avg/min/max`），不使用 `WITH` / `CASE` / `UNION`，保证同一套语句在 TuGraph 与本地执行器上同构可跑。
- 回答由「证据模板」组织而非自由生成：每个数字、每个关系都绑定到具体行，`〔E1〕`〔E2〕 与右侧证据面板一一对应；证据不足、问题越界、槽位缺失时走拒答分支并给出可问范围。