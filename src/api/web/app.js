/* 前端逻辑：问答、证据溯源、检索轨迹、关联视图 */
const $ = (s) => document.querySelector(s);
const SID = "web-" + Math.random().toString(36).slice(2, 8);
let LAST = null;

const SAMPLES = [
  "严重程度分布是什么样的",
  "哪些弱点类型最常见",
  "远程利用的漏洞多吗",
  "CVE-2024-0182 是什么情况",
  "CVE-2024-0182 影响哪些产品",
  "CVE-2024-0182 属于什么弱点类型",
  "CVE-2024-0182 可以通过哪些攻击模式利用",
  "CWE-89 追溯一下父类",
  "CWE-89 关联的漏洞有哪些",
  "CWE-89 有哪些攻击模式",
  "CWE-89 有哪些子类",
  "cisco 有哪些产品",
  "cisco 有哪些高危漏洞",
  "cisco 的弱点画像",
  "cisco 最近的时间线",
  "cisco 和 dell 有什么共同的弱点",
  "cisco 和 dell 之间的最短路径",
  "0xjacky/nginx_ui 2.0.0.beta.12 中招了吗",
  "描述里包含 remote code execution 的漏洞",
  "情报来源都有哪些域名",
  "厂商关联度排行",
  "2024 年上半年披露趋势",
  "CVE-2024-0182 的证据",
  "今天天气怎么样",
];

/* ------------------------------ 启动 ------------------------------ */
/* 支持深链：?q=问题&tab=evidence|trace|graph&cve=CVE-xxxx-xxxx&demo=multi
   便于演示、截图与自动化验收。 */
const QP = new URLSearchParams(location.search);

async function boot() {
  $("#foot-session").textContent = "会话 " + SID;
  const chips = $("#samples");
  SAMPLES.forEach((s) => {
    const b = document.createElement("button");
    b.className = "chip";
    b.textContent = s;
    b.onclick = () => { $("#q").value = s; ask(s); };
    chips.appendChild(b);
  });
  try {
    const st = await (await fetch("/api/stats")).json();
    const v = st.kg.vertices || {}, e = st.kg.edges || {};
    const nv = Object.values(v).reduce((a, b) => a + b, 0);
    const ne = Object.values(e).reduce((a, b) => a + b, 0);
    $("#m-node").textContent = nv.toLocaleString();
    $("#m-edge").textContent = ne.toLocaleString();
    $("#m-query").textContent = st.queries.total;
    $("#m-backend").textContent = st.backend;
  } catch (err) { console.warn(err); }
  try {
    const qs = await (await fetch("/api/queries")).json();
    const box = $("#qlist");
    $("#q-count").textContent = qs.length + " 条";
    qs.forEach((q) => {
      const d = document.createElement("div");
      d.className = "qitem";
      d.innerHTML = `<em>${q.id}</em><span>${q.title}</span><u>${q.hops}跳</u>`;
      d.onclick = async () => {
        document.querySelectorAll(".qitem").forEach((x) => x.classList.remove("on"));
        d.classList.add("on");
        const full = await (await fetch("/api/queries/" + q.id)).json();
        showTrace({ query_id: q.id, intent: q.intent, params: {}, cypher: full.cypher,
                    hops: q.hops, row_count: "-", latency_ms: "-", confidence: "-",
                    scenario: q.scenario });
        switchTab("trace");
      };
      box.appendChild(d);
    });
  } catch (err) { console.warn(err); }
}

/* ------------------------------ 提问 ------------------------------ */
async function ask(text) {
  text = (text || "").trim();
  if (!text) return;
  pushBubble(text, "me");
  $("#q").value = "";
  const t0 = performance.now();
  let res;
  try {
    res = await (await fetch("/api/ask", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ question: text, sid: SID }),
    })).json();
  } catch (err) {
    pushBubble("请求失败：" + err, "sys");
    return;
  }
  LAST = res;
  renderAnswer(res, performance.now() - t0);
  showEvidence(res);
  showTrace(res);
  const cve = (res.params && res.params.cve) || (res.entities && res.entities.cve);
  if (cve) { $("#graph-cve").value = cve; drawGraph(cve); }
}

function pushBubble(text, who) {
  const wrap = document.createElement("div");
  wrap.className = "msg " + who;
  const b = document.createElement("div");
  b.className = "bubble";
  b.textContent = text;
  wrap.appendChild(b);
  $("#chat").appendChild(wrap);
  $("#chat").scrollTop = $("#chat").scrollHeight;
  return b;
}

function renderAnswer(res, totalMs) {
  const box = pushBubble("", "bot");
  box.classList.add("ans");
  if (res.refused) {
    box.innerHTML = `<h3>无法回答</h3><div class="errbox">${esc(res.answer || "")}</div>`;
    return;
  }
  const body = esc(res.answer || "");
  const withCite = body.replace(/〔E(\d+)〕/g,
    (m, n) => `<a class="cite" data-e="${n}">[E${n}]</a>`);
  box.innerHTML = `<h3>${esc(res.headline || "回答")}</h3><div class="body">${withCite}</div>`;

  if (res.warnings && res.warnings.length) {
    const w = document.createElement("div");
    w.className = "warn";
    w.textContent = res.warnings.map((x) => "⚠ " + x.text).join("\n");
    box.appendChild(w);
  }
  const meta = document.createElement("div");
  meta.className = "meta";
  const bits = [
    ["意图", res.intent || "-"],
    ["查询", res.query_id || "-"],
    ["跳数", res.hops ?? "-"],
    ["行数", res.row_count ?? 0],
    ["耗时", Math.round(res.latency_ms || totalMs) + "ms"],
    ["后端", res.backend || "-"],
  ];
  if (res.llm && res.llm.used) bits.push(["生成", "LLM 润色 · " + (res.llm.model || "")]);
  meta.innerHTML = bits.map(([k, v]) => `<span class="tag">${k} <b>${esc(String(v))}</b></span>`).join("");
  box.appendChild(meta);
  box.querySelectorAll(".cite").forEach((a) => {
    a.onclick = () => {
      switchTab("evidence");
      document.querySelectorAll(".evid li").forEach((li) => li.classList.remove("hl"));
      const li = document.querySelector(`.evid li[data-e="${a.dataset.e}"]`);
      if (li) { li.classList.add("hl"); li.scrollIntoView({ block: "center" }); }
    };
  });
  $("#chat").scrollTop = $("#chat").scrollHeight;
}

function showEvidence(res) {
  const ol = $("#evid");
  if (!res.evidence || !res.evidence.length) {
    ol.innerHTML = `<li class="empty">本次回答没有可引用的证据行（可能是拒答或空结果）。</li>`;
    return;
  }
  ol.innerHTML = res.evidence.map((e) => `
    <li data-e="${e.idx}">
      <span class="no">E${e.idx}</span>${esc(e.claim)}
      <span class="q">${esc(e.query || "")} · ${esc(e.backend || "")}</span>
      ${e.row ? `<span class="row">${esc(JSON.stringify(e.row))}</span>` : ""}
    </li>`).join("");
}

function showTrace(res) {
  const el = $("#trace");
  const params = res.params || {};
  const kv = [
    ["意图", res.intent || "-"],
    ["置信度", res.confidence ?? "-"],
    ["场景", res.scenario || "-"],
    ["查询编号", res.query_id || "-"],
    ["跳数", res.hops ?? "-"],
    ["槽位", Object.keys(params).length ? JSON.stringify(params) : "{}"],
    ["识别实体", res.entities ? JSON.stringify(res.entities) : "{}"],
    ["行数 / 耗时", `${res.row_count ?? "-"} / ${res.latency_ms ?? "-"}ms`],
    ["图后端", res.backend || "-"],
  ];
  el.innerHTML = `<dl>${kv.map(([k, v]) => `<dt>${k}</dt><dd>${esc(String(v))}</dd>`).join("")}</dl>`
    + `<pre>${esc(res.cypher || "（本次未生成 Cypher）")}</pre>`;
}

/* ------------------------------ 关联视图 ------------------------------ */
const COLOR = {
  Vulnerability: "#e05d5d", WeaknessType: "#e0a54a", Product: "#4a9fe0",
  Vendor: "#6fbf73", AttackPattern: "#9b7bd4", Reference: "#7f8fa3",
};

async function drawGraph(cve) {
  const svg = $("#graph");
  svg.innerHTML = `<text x="230" y="260" text-anchor="middle">加载中…</text>`;
  let g;
  try {
    g = await (await fetch("/api/graph/" + encodeURIComponent(cve))).json();
  } catch (err) {
    svg.innerHTML = `<text x="230" y="260" text-anchor="middle">加载失败</text>`;
    return;
  }
  const W = 460, H = 520, cx = W / 2, cy = H / 2;
  const rings = { WeaknessType: 105, Product: 165, Vendor: 215, AttackPattern: 250 };
  const groups = {};
  g.nodes.filter((n) => n.label !== "Vulnerability").forEach((n) => {
    (groups[n.label] = groups[n.label] || []).push(n);
  });
  const pos = { [cve]: { x: cx, y: cy } };
  Object.keys(rings).forEach((label) => {
    const arr = groups[label] || [];
    arr.forEach((n, i) => {
      const a = (i / Math.max(arr.length, 1)) * Math.PI * 2 - Math.PI / 2
        + (label === "Product" ? 0.18 : label === "Vendor" ? 0.34 : 0);
      pos[n.id] = { x: cx + rings[label] * Math.cos(a), y: cy + rings[label] * Math.sin(a) };
    });
  });
  const parts = [];
  g.edges.forEach((e) => {
    const a = pos[e.source], b = pos[e.target];
    if (!a || !b) return;
    parts.push(`<line x1="${a.x.toFixed(1)}" y1="${a.y.toFixed(1)}" x2="${b.x.toFixed(1)}" y2="${b.y.toFixed(1)}" stroke="#2c3a4d" stroke-width="1"/>`);
  });
  g.nodes.forEach((n) => {
    const p = pos[n.id];
    if (!p) return;
    const r = n.label === "Vulnerability" ? 13 : 6.5;
    const fill = COLOR[n.label] || "#888";
    parts.push(`<circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${r}" fill="${fill}" fill-opacity="0.92" stroke="#0e1117" stroke-width="1.5"><title>${esc(n.label + " " + n.id)}</title></circle>`);
    const name = String(n.name || n.id);
    const short = name.length > 14 ? name.slice(0, 13) + "…" : name;
    const anchor = p.x < cx - 8 ? "end" : p.x > cx + 8 ? "start" : "middle";
    const dx = anchor === "end" ? -10 : anchor === "start" ? 10 : 0;
    const dy = Math.abs(p.x - cx) < 8 ? -12 : 3;
    parts.push(`<text class="nlabel" x="${(p.x + dx).toFixed(1)}" y="${(p.y + dy).toFixed(1)}" text-anchor="${anchor}">${esc(short)}</text>`);
  });
  const pr = g.profile || {};
  parts.push(`<text x="8" y="16">${esc(cve)}　CVSS ${pr.score ?? "-"}　${esc(pr.severity || "")}　${esc(pr.published || "")}</text>`);
  parts.push(`<text x="8" y="${H - 8}">节点 ${g.nodes.length} 个 · 关系 ${g.edges.length} 条 · 后端 ${esc(g.backend || "")}　（${esc(pr.attack_vector || "")}）</text>`);
  svg.innerHTML = parts.join("");
}

/* ------------------------------ 杂项 ------------------------------ */
function switchTab(name) {
  document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("on", t.dataset.tab === name));
  document.querySelectorAll(".tabpane").forEach((p) =>
    p.classList.toggle("on", p.id === "pane-" + name));
}

function esc(s) {
  return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;")
    .replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

$("#askbar").addEventListener("submit", (e) => { e.preventDefault(); ask($("#q").value); });
$("#reset").onclick = async () => {
  await fetch("/api/reset", { method: "POST", headers: { "Content-Type": "application/json" },
                              body: JSON.stringify({ sid: SID }) });
  $("#chat").innerHTML = "";
  pushBubble("上下文已清空，可以开始新一轮对话。", "sys");
};
$("#graph-go").onclick = () => drawGraph($("#graph-cve").value.trim() || "CVE-2024-0182");
document.querySelectorAll(".tab").forEach((t) => { t.onclick = () => switchTab(t.dataset.tab); });

boot();
if (QP.get("cve")) { $("#graph-cve").value = QP.get("cve"); drawGraph(QP.get("cve")); }
else drawGraph("CVE-2024-0182");

if (QP.get("tab")) setTimeout(() => switchTab(QP.get("tab")), 400);

(async () => {
  if (QP.get("demo") === "multi") {
    const turns = [
      "CVE-2024-0182 是什么情况",
      "它的弱点是什么",
      "那 CWE-89 呢",
    ];
    for (const t of turns) {
      await ask(t);
      await new Promise((r) => setTimeout(r, 700));
    }
    return;
  }
  const q = QP.get("q");
  if (q) { $("#q").value = q; await ask(q); }
})();