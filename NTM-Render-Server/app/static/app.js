"use strict";
/* NTM dashboard. Token lives in memory only. Every button calls a real backend action. */
const S = { token: "", ws: null, nodes: [], topo: null, feed: [], apiFeed: [], page: "overview", timers: [], lastEv: 0, nameOf: {}, radarEvents: [], radarKind: "all", radarVerdict: "all", radarNode: "all", radarLayers: {traffic:true,links:true,tunnels:true}, radarReplayTimer: null };
const $ = (s, r = document) => r.querySelector(s);
const esc = v => String(v ?? "—").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const VL = { accepted: "مقبول", denied: "مرفوض", suspicious: "مشبوه", blocked: "محظور" };
const KL = { tunnel: "نفق", service: "خدمة", dns: "DNS", ping: "فحص", api: "API", handshake: "مصافحة TLS", echo: "نقل بيانات", frame: "إطار تالف", binding: "ربط" };
const KC = { tunnel: "#5aa9ff", service: "#2ee6a6", dns: "#ffd166", ping: "#a0f0ff", api: "#c792ff", handshake: "#ff9f6b", echo: "#7cf5c3", frame: "#ff9f6b", binding: "#7d8fb3" };
const VC = { accepted: "#2ee6a6", denied: "#ff5d73", suspicious: "#ffb020", blocked: "#b36bff" };

function toast(msg, err) {
  const t = $("#toast"); t.textContent = msg; t.className = "toast" + (err ? " err" : "");
  clearTimeout(toast.h); toast.h = setTimeout(() => t.classList.add("hidden"), err ? 6000 : 3500);
}
async function api(path, opt = {}) {
  const r = await fetch("/api/v1" + path, {
    method: opt.method || "GET", headers: { Authorization: "Bearer " + S.token, ...(opt.body ? { "Content-Type": "application/json" } : {}) },
    body: opt.body ? JSON.stringify(opt.body) : undefined
  });
  let d = {}; try { d = await r.json(); } catch { }
  if (!r.ok) throw new Error(typeof d.detail === "string" ? d.detail : JSON.stringify(d.detail || r.status));
  return d;
}
/* run an action: confirmation for dangerous ones, loading state, success/error toast, then refresh */
async function act(btn, fn, { confirmMsg, ok = "تم", refresh = true } = {}) {
  if (confirmMsg && !confirm(confirmMsg)) return;
  if (btn) btn.disabled = true;
  try { const res = await fn(); toast(ok); if (refresh) await render(); return res; }
  catch (e) { toast(e.message, true); }
  finally { if (btn) btn.disabled = false; }
}
const fmtB = n => n > 1e9 ? (n / 1e9).toFixed(2) + " GB" : n > 1e6 ? (n / 1e6).toFixed(1) + " MB" : n > 1e3 ? (n / 1e3).toFixed(1) + " KB" : (n || 0) + " B";
const ago = ts => { if (!ts) return "—"; const s = Math.max(0, (Date.now() - (typeof ts === "number" ? ts * 1000 : Date.parse(ts))) / 1000); return s < 60 ? Math.round(s) + " ث" : s < 3600 ? Math.round(s / 60) + " د" : s < 86400 ? Math.round(s / 3600) + " س" : Math.round(s / 86400) + " يوم"; };
const nm = id => S.nameOf[id] || (id && id.length > 20 ? id.slice(0, 8) + "…" : id);
const hhmm = ts => new Date(ts * 1000).toLocaleTimeString("ar-EG", { hour12: false });

const PAGES = [
  ["overview", "نظرة عامة"], ["radar", "الرادار الحي"], ["nodes", "العقد والانضمام"], ["cloud", "البيئات السحابية"],
  ["dns", "Domains & DNS"], ["svc", "الخدمات والأنفاق"], ["transfers", "نقل البيانات"], ["health", "صحة الشبكة"],
  ["acl", "السياسات والنسخ"], ["security", "الأمان والمراقبة"], ["storage", "التخزين (Hugging Face)"], ["apis", "الـ API"], ["audit", "سجل التدقيق"], ["guide", "دليل التشغيل المبسط"]
];

/* ------------------------------------------------------------------ login / session */
$("#loginForm").addEventListener("submit", async e => {
  e.preventDefault(); S.token = $("#tokenInput").value.trim();
  try { await api("/overview"); $("#login").classList.add("hidden"); $("#app").classList.remove("hidden"); boot(); }
  catch (er) { $("#loginMsg").textContent = "فشل الدخول: " + er.message; }
});
$("#logout").onclick = () => { S.token = ""; location.reload(); };

function boot() {
  $("#nav").innerHTML = PAGES.map(([k, v]) => `<button data-p="${k}">${v}${k === "nodes" ? '<span id="reqBadge" class="badge hidden">0</span>' : ""}</button>`).join("");
  $("#nav").onclick = e => { const b = e.target.closest("button"); if (b) { location.hash = b.dataset.p; } };
  window.addEventListener("hashchange", render);
  connectWS(); render(); setInterval(tick, 5000);
}
function connectWS() {
  const ws = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") + location.host + "/ws/status");
  S.ws = ws;
  ws.onopen = () => ws.send(S.token);
  ws.onmessage = m => {
    const d = JSON.parse(m.data);
    if (d.type === "authenticated") { setWs(true); return; }
    if (d.type === "events") d.events.forEach(ev => pushEvent(ev, d.reporter));
    else if (d.type === "api") { S.apiFeed.unshift(d); S.apiFeed.length = Math.min(S.apiFeed.length, 150); pushEvent({ id: "a" + d.ts, ts: d.ts, src: d.ip, dst: "controller", kind: "api", verdict: d.verdict, reason: `${d.method} ${d.path} → ${d.status}` }); }
    else if (d.type === "storage.replayed") { toast(`تم استرجاع ${d.events} حدث من التخزين (${d.segments} ملف)`); }
    if (S.page === "overview") drawFeed();
  };
  ws.onclose = () => { setWs(false); setTimeout(() => S.token && connectWS(), 3000); };
}
function setWs(on) { const p = $("#wsState"); p.className = "pill " + (on ? "on" : "off"); p.textContent = on ? "بث لحظي متصل" : "غير متصل لحظيًا"; }
function pushEvent(ev) {
  if (S.feed.some(x => x.id === ev.id)) return;
  S.feed.unshift(ev); S.feed.length = Math.min(S.feed.length, 300);
  if (S.map) S.map.spawn(ev);
}
async function tick() {
  try {
    const o = await api("/overview");
    const st = await api("/mesh/stats?window=3600");
    const v = st.verdicts || {};
    $("#topStats").innerHTML = [["العقد المتصلة", `${o.nodes_online}/${o.nodes_total}`], ["مقبول", v.accepted || 0], ["مرفوض", v.denied || 0], ["مشبوه", v.suspicious || 0], ["إنذارات", st.open_alerts]]
      .map(([k, n]) => `<div><b>${n}</b><small>${k}</small></div>`).join("");
    const en = await api("/enrollments?status=pending"); const b = $("#reqBadge");
    if (b) { b.textContent = en.enrollments.length; b.classList.toggle("hidden", !en.enrollments.length); }
    if (S.page === "overview" && S.map) await refreshTopo();
  } catch (e) { if (/Invalid administrator/.test(e.message)) location.reload(); }
}
async function refreshTopo() {
  S.topo = await api("/mesh/topology"); S.nodes = S.topo.nodes; S.nameOf = Object.fromEntries(S.nodes.map(n => [n.id, n.name])); S.nameOf.controller = "المتحكم";
  if (S.map) { S.map.setNodes(S.nodes); S.map.setLinks(S.topo.links || []); }
}

/* ------------------------------------------------------------------ router */
async function render() {
  S.page = (location.hash || "#overview").slice(1); if (!PAGES.some(p => p[0] === S.page)) S.page = "overview";
  document.querySelectorAll("#nav button").forEach(b => b.classList.toggle("on", b.dataset.p === S.page));
  $("#pageTitle").textContent = PAGES.find(p => p[0] === S.page)[1];
  if (S.map) { S.map.stop(); S.map = null; }
  try { await refreshTopo(); await VIEWS[S.page](); tick(); } catch (e) { toast(e.message, true); }
}
const V = html => { $("#view").innerHTML = html; };
const opts = (items, sel) => items.map(([v, l]) => `<option value="${esc(v)}" ${v === sel ? "selected" : ""}>${esc(l)}</option>`).join("");
const nodeOpts = () => opts(S.nodes.filter(n => n.status === "active").map(n => [n.id, `${n.name} (${n.overlay_ip})`]));
const val = id => $("#" + id).value.trim();
const num = id => parseInt($("#" + id).value, 10);

/* ------------------------------------------------------------------ views */
const VIEWS = {
  async overview() {
    const st = await api("/mesh/stats?window=3600");
    const v = st.verdicts || {};
    V(`<div class="tiles">
      <div class="tile good"><b>${st.nodes.online}/${st.nodes.total}</b><small>عُقد متصلة</small></div>
      <div class="tile good"><b>${v.accepted || 0}</b><small>طلبات مقبولة (ساعة)</small></div>
      <div class="tile bad"><b>${(v.denied || 0) + (v.blocked || 0)}</b><small>مرفوضة / محظورة</small></div>
      <div class="tile warn"><b>${v.suspicious || 0}</b><small>مشبوهة</small></div>
      <div class="tile"><b>${fmtB(st.bytes)}</b><small>بيانات منقولة</small></div>
      <div class="tile"><b>v${st.dataset_version}</b><small>نسخة الـ Dataset</small></div>
      <div class="tile ${st.open_alerts ? "warn" : ""}"><b>${st.open_alerts}</b><small>إنذارات مفتوحة</small></div>
      <div class="tile"><b>${st.from_storage}</b><small>أحداث من التخزين</small></div></div>
    <div class="grid" style="grid-template-columns:minmax(0,2fr) minmax(300px,1fr)">
      <div class="stage"><canvas id="map"></canvas><div class="cap">كل نقطة متحركة = طلب فعلي مسجّل من العقد · اللون = نوع الطلب · الانفجار = الحكم</div>
        <div class="legend">${Object.entries(KL).filter(([k]) => ["tunnel", "service", "dns", "ping", "api", "handshake", "echo"].includes(k)).map(([k, l]) => `<span><i style="background:${KC[k]}"></i>${l}</span>`).join("")}</div></div>
      <div class="panel"><h3>الطلبات المباشرة <span class="dim" id="fcount"></span></h3><div id="feed" class="feed"></div></div></div>
    <div class="panel" style="margin-top:14px"><h3>طلبات الـ API (FastAPI) وحالتها</h3><div class="scroll"><table><thead><tr><th>الوقت</th><th>المصدر</th><th>الطلب</th><th>الحالة</th><th>الحكم</th><th>السبب</th></tr></thead><tbody id="apiRows"></tbody></table></div></div>`);
    S.map = new NetMap($("#map")); S.map.setNodes(S.nodes);
    if (!S.feed.length) { const e = await api("/mesh/events?limit=80"); e.events.reverse().forEach(x => { S.feed.unshift(x); }); S.feed.length = Math.min(S.feed.length, 300); }
    const r = await api("/mesh/api-requests?limit=40"); S.apiFeed = r.requests; drawFeed();
  },

  async nodes() {
    const [n, en, tk] = await Promise.all([api("/mesh/nodes"), api("/enrollments"), api("/enroll-tokens")]);
    const pend = en.enrollments.filter(e => e.status === "pending");
    V(`<div class="grid g2">
      <div class="panel"><h3>إضافة سيرفر جديد (توكن مؤقت)</h3>
        <div class="note info">التوكن يُستخدم مرة واحدة فقط وينتهي تلقائيًا، وصلاحيته الوحيدة هي إرسال طلب الانضمام. الجهاز يبدأ الاتصال بنفسه (صادر) ولا يحتاج فتح منفذ للاستقبال.</div>
        <div class="row"><input id="tkLabel" placeholder="اسم للتوكن (مثال: سيرفر الفرع)"><input id="tkTtl" type="number" value="30" min="1" max="1440" title="دقائق"></div>
        <button class="btn primary" id="mkToken">إنشاء توكن وأمر التثبيت</button><div id="tokenOut"></div></div>
      <div class="panel"><h3>طلبات الانضمام المعلّقة (${pend.length})</h3><div class="scroll"><table><thead><tr><th>الاسم</th><th>العنوان</th><th>إثبات الهوية</th><th>منذ</th><th></th></tr></thead><tbody>
        ${pend.map(e => `<tr><td>${esc(e.name)}</td><td class="mono">${esc(e.advertise_host)}:${e.peer_port}</td><td class="${e.proof_ok ? "s-ok" : "s-bad"}">${e.proof_ok ? "✔ مُثبتة" : "✘ غير مُثبتة"}</td><td>${ago(e.created_at)}</td>
        <td><button class="btn small primary" data-ap="${e.request_id}" ${e.proof_ok ? "" : "disabled"}>موافقة</button> <button class="btn small danger" data-rj="${e.request_id}">رفض</button></td></tr>`).join("") || `<tr><td colspan="5" class="dim">لا توجد طلبات.</td></tr>`}</tbody></table></div>
        <h3 style="margin-top:14px">التوكنات</h3><div class="scroll"><table><tbody>${tk.tokens.slice(0, 8).map(t => `<tr><td>${esc(t.label)}</td><td class="s-${t.state === "active" ? "ok" : "stale"}">${{ active: "فعّال", used: "مستخدم", expired: "منتهي", revoked: "ملغى" }[t.state]}</td><td>${ago(t.created_at)}</td><td>${t.state === "active" ? `<button class="btn small" data-rt="${t.id}">إلغاء</button>` : ""}</td></tr>`).join("") || `<tr><td class="dim">—</td></tr>`}</tbody></table></div></div></div>
    <div class="panel" style="margin-top:14px"><h3>العقد (${n.nodes.length})</h3><div class="scroll"><table><thead><tr><th>الاسم</th><th>IP داخلي</th><th>عنوان الاتصال</th><th>الحالة</th><th>اتصال</th><th>Dataset</th><th>جلسات</th><th>نقل</th><th>تخزين</th><th>إجراءات</th></tr></thead><tbody>
      ${n.nodes.map(x => `<tr><td><b>${esc(x.name)}</b></td><td class="mono">${esc(x.overlay_ip)}</td><td class="mono">${esc(x.endpoint_host)}:${x.endpoint_port}</td><td class="s-${x.status}">${{ active: "نشط", quarantined: "معزول", revoked: "ملغى" }[x.status]}</td>
      <td class="${x.online ? "s-ok" : "s-stale"}">${x.online ? "● متصل" : "○ " + ago(x.last_seen)}</td><td class="${x.dataset_state === "current" ? "s-ok" : "s-stale"}">v${x.dataset_version} ${esc(x.dataset_state)}${x.dataset_error ? " ⚠" : ""}</td>
      <td>${x.metrics.active_sessions ?? "—"}</td><td>${fmtB(x.metrics.bytes_total || 0)}</td><td>${esc(x.metrics.storage || "—")}${x.metrics.spooled ? ` (${x.metrics.spooled} بالانتظار)` : ""}</td>
      <td>${x.status === "active" ? `<button class="btn small" data-q="${x.node_id}">عزل</button>` : x.status === "quarantined" ? `<button class="btn small" data-r="${x.node_id}">استعادة</button>` : ""}
        ${x.status !== "revoked" ? `<button class="btn small danger" data-rv="${x.node_id}" data-n="${esc(x.name)}">إلغاء العضوية</button>` : ""}</td></tr>`).join("") || `<tr><td colspan="10" class="dim">لا توجد عقد بعد — أنشئ توكن وثبّت المكتبة على أول سيرفر.</td></tr>`}</tbody></table></div>
      <div class="note">العزل والإلغاء يصلان العقدة عند مزامنتها التالية. العقدة المنقطعة تظل تعمل بآخر نسخة حتى تنتهي صلاحيتها.</div></div>`);
    $("#mkToken").onclick = e => act(e.target, async () => {
      const r = await api("/enroll-tokens", { method: "POST", body: { label: val("tkLabel") || "node", ttl_minutes: num("tkTtl") } });
      $("#tokenOut").innerHTML = `<div class="note">يظهر مرة واحدة فقط. نفّذ على السيرفر الجديد (يتطلب Python 3.12+):</div><pre class="cmd">${esc(r.install_command)}</pre><div class="dim">أو يدويًا بعد تثبيت المكتبة:</div><pre class="cmd">${esc(r.join_command)}</pre><div class="dim">ينتهي: ${esc(r.expires_at)}</div>`;
    }, { refresh: false, ok: "تم إنشاء التوكن" });
    document.querySelectorAll("[data-ap]").forEach(b => b.onclick = () => act(b, () => api(`/enrollments/${b.dataset.ap}/approve`, { method: "POST" }), { confirmMsg: "الموافقة على انضمام هذا السيرفر؟ سيُصدر له شهادة وعنوان داخلي.", ok: "تمت الموافقة" }));
    document.querySelectorAll("[data-rj]").forEach(b => b.onclick = () => act(b, () => api(`/enrollments/${b.dataset.rj}/reject`, { method: "POST" }), { confirmMsg: "رفض الطلب؟" }));
    document.querySelectorAll("[data-rt]").forEach(b => b.onclick = () => act(b, () => api(`/enroll-tokens/${b.dataset.rt}`, { method: "DELETE" })));
    document.querySelectorAll("[data-q]").forEach(b => b.onclick = () => act(b, () => api(`/mesh/nodes/${b.dataset.q}/quarantine`, { method: "POST" }), { confirmMsg: "عزل العقدة؟ سيرفضها الجميع." }));
    document.querySelectorAll("[data-r]").forEach(b => b.onclick = () => act(b, () => api(`/mesh/nodes/${b.dataset.r}/restore`, { method: "POST" })));
    document.querySelectorAll("[data-rv]").forEach(b => b.onclick = () => act(b, () => api(`/mesh/nodes/${b.dataset.rv}/revoke`, { method: "POST" }), { confirmMsg: `إلغاء عضوية ${b.dataset.n} نهائيًا؟ لا يمكن التراجع (يلزم انضمام جديد).` }));
  },

  async dns() {
    const [t, r] = await Promise.all([api("/mesh/tlds"), api("/mesh/dns")]);
    const tree = {}; r.records.forEach(x => { let n = tree; x.name.split(".").reverse().forEach(l => n = n[l] = n[l] || {}); n._r = (n._r || []).concat(x); });
    const draw = (n, pad = 0, name = "") => Object.keys(n).filter(k => k !== "_r").sort().map(k => {
      const full = k + (name ? "." + name : ""), recs = n[k]._r || [];
      return `<div style="padding-inline-start:${pad}px"><span class="n">${esc(k)}</span>${name ? "" : ' <span class="l">(نطاق من المستوى الأعلى — داخلي فقط)</span>'}${recs.map(x => ` <span class="l">${x.type}→</span>${esc(x.value)}`).join("")}</div>` + draw(n[k], pad + 18, full);
    }).join("");
    V(`<div class="note info">النطاقات هنا موجودة داخل شبكتنا فقط: الـ resolver المحلي على كل عقدة يجيب عليها، وأي اسم خارجها يُرفض (لا يتسرب لـ DNS العام). أمثلة: <span class="mono">server.ntm</span> · <span class="mono">api.server.ntm</span> · <span class="mono">server.api</span></div>
    <div class="grid g2"><div class="panel"><h3>امتدادات (TLD) خاصة</h3><div class="row">${t.tlds.map(x => `<span class="chip mono">.${esc(x)}</span>${["ntm", "api"].includes(x) ? "" : `<button class="btn small danger" data-dt="${x}">حذف</button>`}`).join(" ")}</div>
        <div class="row"><input id="tldNew" class="mono" placeholder="مثال: corp"><button class="btn primary" id="addTld">تسجيل امتداد</button></div><div class="dim">الامتدادات العامة الحقيقية (com, net, io…) مرفوضة حتى لا نخفي مواقع حقيقية.</div></div>
      <div class="panel"><h3>ربط نطاق بسيرفر (سجل A تلقائي)</h3><div class="row"><input id="asName" class="mono" placeholder="api.server.ntm"><select id="asNode">${nodeOpts()}</select><button class="btn primary" id="assign">ربط</button></div>
        <h3 style="margin-top:12px">اختبار الاستعلام</h3><div class="row"><input id="rsName" class="mono" placeholder="api.server.ntm"><button class="btn" id="resolve">استعلام</button></div><pre class="cmd" id="rsOut">—</pre></div></div>
    <div class="grid g2" style="margin-top:14px"><div class="panel"><h3>إضافة سجل</h3><div class="row"><input id="rcName" class="mono" placeholder="name.ntm"><select id="rcType">${opts(["A", "AAAA", "CNAME", "TXT"].map(x => [x, x]))}</select></div><div class="row"><input id="rcVal" class="mono" placeholder="القيمة (IP / اسم / نص)"><input id="rcTtl" type="number" value="300" min="30" max="86400"><button class="btn primary" id="addRec">إضافة</button></div></div>
      <div class="panel"><h3>شجرة الأسماء</h3><div class="tree">${draw(tree) || '<span class="dim">لا توجد سجلات</span>'}</div></div></div>
    <div class="panel" style="margin-top:14px"><h3>كل السجلات (${r.records.length})</h3><div class="scroll"><table><thead><tr><th>الاسم</th><th>النوع</th><th>القيمة</th><th>TTL</th><th>المصدر</th><th></th></tr></thead><tbody>${r.records.map(x => `<tr><td class="mono">${esc(x.name)}</td><td>${x.type}</td><td class="mono">${esc(x.value)}</td><td>${x.ttl}</td><td class="dim">${esc(x.source || "")}</td><td><button class="btn small" data-et="${x.id}" data-ttl="${x.ttl}">TTL</button> <button class="btn small" data-ev="${x.id}" data-v="${esc(x.value)}">تعديل</button> <button class="btn small danger" data-dr="${x.id}">حذف</button></td></tr>`).join("")}</tbody></table></div></div>`);
    $("#addTld").onclick = e => act(e.target, () => api("/mesh/tlds", { method: "POST", body: { tld: val("tldNew") } }), { ok: "تم تسجيل الامتداد" });
    document.querySelectorAll("[data-dt]").forEach(b => b.onclick = () => act(b, () => api("/mesh/tlds/" + b.dataset.dt, { method: "DELETE" }), { confirmMsg: "حذف الامتداد؟" }));
    $("#assign").onclick = e => act(e.target, () => api("/mesh/dns/assign", { method: "POST", body: { name: val("asName"), node_id: $("#asNode").value } }), { ok: "تم الربط" });
    $("#addRec").onclick = e => act(e.target, () => api("/mesh/dns", { method: "POST", body: { name: val("rcName"), type: $("#rcType").value, value: val("rcVal"), ttl: num("rcTtl") } }), { ok: "تمت الإضافة" });
    $("#resolve").onclick = async () => { try { const d = await api("/mesh/dns/resolve?name=" + encodeURIComponent(val("rsName"))); $("#rsOut").textContent = `rcode: ${d.rcode}\n` + d.answers.map(a => `${a.name}  ${a.ttl}  ${a.type}  ${a.value}`).join("\n"); } catch (er) { toast(er.message, true); } };
    document.querySelectorAll("[data-dr]").forEach(b => b.onclick = () => act(b, () => api("/mesh/dns/" + b.dataset.dr, { method: "DELETE" }), { confirmMsg: "حذف السجل؟" }));
    document.querySelectorAll("[data-et]").forEach(b => b.onclick = () => { const v = prompt("TTL بالثواني (30–86400)", b.dataset.ttl); if (v) act(b, () => api("/mesh/dns/" + b.dataset.et, { method: "PATCH", body: { ttl: parseInt(v, 10) } })); });
    document.querySelectorAll("[data-ev]").forEach(b => b.onclick = () => { const v = prompt("القيمة الجديدة", b.dataset.v); if (v) act(b, () => api("/mesh/dns/" + b.dataset.ev, { method: "PATCH", body: { value: v } })); });
  },

  async svc() {
    const [s, t] = await Promise.all([api("/mesh/services"), api("/mesh/tunnels")]);
    V(`<div class="note info">النفق = رابط سريع بين سيرفرين: منفذ محلي على السيرفر المصدر يمرّ مشفّرًا (TLS 1.3 متبادل) إلى منفذ على السيرفر الهدف. يُضاف له تلقائيًا قاعدة سماح لهذا المسار فقط.</div>
    <div class="grid g2"><div class="panel"><h3>إنشاء نفق</h3>
      <div class="row"><input id="tnName" placeholder="اسم النفق"><select id="tnFrom">${nodeOpts()}</select><select id="tnTo">${nodeOpts()}</select></div>
      <div class="row"><input id="tnLp" type="number" placeholder="المنفذ المحلي على المصدر"><input id="tnTp" type="number" placeholder="منفذ الخدمة على الهدف"><button class="btn primary" id="addTn">إنشاء</button></div></div>
    <div class="panel"><h3>تسجيل خدمة (رابط داخلي بنطاق)</h3>
      <div class="row"><input id="svName" placeholder="اسم الخدمة"><select id="svNode">${nodeOpts()}</select><input id="svPort" type="number" placeholder="المنفذ"></div>
      <div class="row"><input id="svDom" class="mono" placeholder="النطاق مثل api.server.ntm (اختياري)"><button class="btn primary" id="addSv">تسجيل</button></div>
      <div class="dim">الخدمة خاصة افتراضيًا: لا يصل لها أحد إلا بقاعدة سماح في «السياسات».</div></div></div>
    <div class="panel" style="margin-top:14px"><h3>الأنفاق (${t.tunnels.length})</h3><div class="scroll"><table><thead><tr><th>الاسم</th><th>من</th><th>إلى</th><th>منفذ محلي</th><th>منفذ الهدف</th><th>الحالة</th><th></th></tr></thead><tbody>
      ${t.tunnels.map(x => `<tr><td>${esc(x.name)}</td><td>${esc(nm(x.from_node))}</td><td>${esc(nm(x.to_node))}</td><td class="mono">${esc(x.listen_host)}:${x.listen_port}</td><td class="mono">${x.target_port}</td><td class="${x.enabled ? "s-ok" : "s-stale"}">${x.enabled ? "مفعّل" : "متوقف"}</td>
      <td><button class="btn small" data-te="${x.id}" data-on="${x.enabled ? 0 : 1}">${x.enabled ? "إيقاف" : "تشغيل"}</button> <button class="btn small danger" data-td="${x.id}">حذف</button></td></tr>`).join("") || `<tr><td colspan="7" class="dim">لا توجد أنفاق.</td></tr>`}</tbody></table></div></div>
    <div class="panel" style="margin-top:14px"><h3>الخدمات (${s.services.length})</h3><div class="scroll"><table><thead><tr><th>الاسم</th><th>السيرفر</th><th>المنفذ</th><th>النطاق</th><th>الحالة</th><th></th></tr></thead><tbody>
      ${s.services.map(x => `<tr><td>${esc(x.name)}</td><td>${esc(nm(x.node_id))}</td><td class="mono">${x.port}</td><td class="mono">${esc(x.domain)}</td><td class="${x.enabled ? "s-ok" : "s-stale"}">${x.enabled ? "مفعّلة" : "متوقفة"}</td>
      <td><button class="btn small" data-se="${x.id}" data-on="${x.enabled ? 0 : 1}">${x.enabled ? "إيقاف" : "تشغيل"}</button> <button class="btn small danger" data-sd="${x.id}">حذف</button></td></tr>`).join("") || `<tr><td colspan="6" class="dim">لا توجد خدمات.</td></tr>`}</tbody></table></div></div>`);
    $("#addTn").onclick = e => act(e.target, () => api("/mesh/tunnels", { method: "POST", body: { name: val("tnName"), from_node: $("#tnFrom").value, to_node: $("#tnTo").value, listen_port: num("tnLp"), target_port: num("tnTp") } }), { ok: "تم إنشاء النفق ونشره" });
    $("#addSv").onclick = e => act(e.target, () => api("/mesh/services", { method: "POST", body: { name: val("svName"), node_id: $("#svNode").value, port: num("svPort"), domain: val("svDom") || null } }), { ok: "تم تسجيل الخدمة" });
    document.querySelectorAll("[data-te]").forEach(b => b.onclick = () => act(b, () => api(`/mesh/tunnels/${b.dataset.te}/enabled`, { method: "POST", body: { enabled: b.dataset.on === "1" } })));
    document.querySelectorAll("[data-td]").forEach(b => b.onclick = () => act(b, () => api("/mesh/tunnels/" + b.dataset.td, { method: "DELETE" }), { confirmMsg: "حذف النفق؟ سيُغلق فورًا عند المزامنة." }));
    document.querySelectorAll("[data-se]").forEach(b => b.onclick = () => act(b, () => api(`/mesh/services/${b.dataset.se}/enabled`, { method: "POST", body: { enabled: b.dataset.on === "1" } })));
    document.querySelectorAll("[data-sd]").forEach(b => b.onclick = () => act(b, () => api("/mesh/services/" + b.dataset.sd, { method: "DELETE" }), { confirmMsg: "حذف الخدمة وسجلاتها؟" }));
  },

  async acl() {
    const [a, d] = await Promise.all([api("/mesh/acl"), api("/mesh/dataset")]);
    const targets = [["*", "الكل (*)"], ...S.nodes.map(n => [n.id, "عقدة: " + n.name])];
    V(`<div class="note">السياسة الافتراضية: <b>رفض الكل</b>. أي مسار غير مسموح صراحةً يُرفض ويُسجَّل. قاعدة «رفض» تتغلب دائمًا على «سماح».</div>
    <div class="grid g2"><div class="panel"><h3>قاعدة وصول جديدة</h3>
      <div class="row"><select id="alSrc">${opts(targets)}</select><span>←</span><select id="alDst">${opts(targets)}</select></div>
      <div class="row"><input id="alPort" type="number" placeholder="منفذ (اختياري)"><select id="alAct">${opts([["allow", "سماح"], ["deny", "رفض"]])}</select><input id="alExp" class="mono" placeholder="انتهاء ISO (اختياري)"></div>
      <div class="row"><input id="alNote" placeholder="ملاحظة"><button class="btn primary" id="addAcl">إضافة</button></div></div>
    <div class="panel"><h3>نسخ الـ Dataset الموقّعة <span>الحالية: v${d.current}</span></h3><div class="row"><button class="btn primary" id="pubDs">نشر نسخة الآن</button></div>
      <div class="scroll" style="max-height:200px"><table><tbody>${d.history.slice(0, 12).map(h => `<tr><td>v${h.version}</td><td class="wrap">${esc(h.reason)}</td><td>${ago(h.created_at)}</td><td>${h.version !== d.current ? `<button class="btn small" data-rb="${h.version}">رجوع</button>` : ""}</td></tr>`).join("")}</tbody></table></div></div></div>
    <div class="panel" style="margin-top:14px"><h3>حالة مزامنة العقد</h3><div class="scroll"><table><thead><tr><th>العقدة</th><th>النسخة</th><th>الحالة</th><th>اتصال</th><th>خطأ</th></tr></thead><tbody>${d.nodes.map(n => `<tr><td>${esc(n.name)}</td><td>v${n.version}${n.version < d.current ? ` <span class="s-stale">(متأخرة)</span>` : ""}</td><td class="${n.state === "current" ? "s-ok" : "s-stale"}">${esc(n.state)}</td><td class="${n.online ? "s-ok" : "s-stale"}">${n.online ? "متصل" : "غير متصل"}</td><td class="wrap">${esc(n.error || "")}</td></tr>`).join("")}</tbody></table></div></div>
    <div class="panel" style="margin-top:14px"><h3>القواعد (${a.rules.length})</h3><div class="scroll"><table><thead><tr><th>من</th><th>إلى</th><th>منفذ</th><th>الإجراء</th><th>ينتهي</th><th>ملاحظة</th><th></th></tr></thead><tbody>${a.rules.map(r => `<tr><td>${esc(r.src === "*" ? "الكل" : nm(r.src))}</td><td>${esc(r.dst === "*" ? "الكل" : nm(r.dst))}</td><td class="mono">${esc(r.port ?? "أي")}</td><td class="${r.action === "allow" ? "s-ok" : "s-bad"}">${r.action === "allow" ? "سماح" : "رفض"}</td><td>${esc(r.expires_at || "—")}</td><td class="wrap">${esc(r.note)}</td><td><button class="btn small danger" data-ad="${r.id}">حذف</button></td></tr>`).join("") || `<tr><td colspan="7" class="dim">لا توجد قواعد — كل شيء مرفوض.</td></tr>`}</tbody></table></div></div>`);
    $("#addAcl").onclick = e => act(e.target, () => api("/mesh/acl", { method: "POST", body: { src: $("#alSrc").value, dst: $("#alDst").value, port: $("#alPort").value ? num("alPort") : null, action: $("#alAct").value, expires_at: val("alExp") || null, note: val("alNote") } }), { ok: "تمت إضافة القاعدة ونشرها" });
    document.querySelectorAll("[data-ad]").forEach(b => b.onclick = () => act(b, () => api("/mesh/acl/" + b.dataset.ad, { method: "DELETE" }), { confirmMsg: "حذف القاعدة؟" }));
    $("#pubDs").onclick = e => act(e.target, () => api("/mesh/dataset/publish", { method: "POST" }), { ok: "تم نشر نسخة جديدة" });
    document.querySelectorAll("[data-rb]").forEach(b => b.onclick = () => act(b, () => api("/mesh/dataset/rollback", { method: "POST", body: { version: parseInt(b.dataset.rb, 10) } }), { confirmMsg: `إعادة حالة v${b.dataset.rb} كنسخة جديدة؟` }));
  },

  async security() {
    const [al, df, ap, st] = await Promise.all([api("/mesh/alerts"), api("/mesh/defender"), api("/mesh/api-requests?limit=60"), api("/mesh/stats?window=3600")]);
    const peerDef = S.nodes.map(n => ({ n: n.name, d: (n.metrics || {}).defender || { stats: {}, blocked: {} } }));
    V(`<div class="note info">جدار NTM الداخلي يفرض TLS بشهادة العقدة + ACL (رفض افتراضي) + Defender rate-limit/حظر مؤقت. هذا ليس جدار Kernel. لتفعيل حماية منفذ النظام على Linux استخدم «دليل التشغيل المبسط» وأمر nftables الاختياري على كل Node، بعد تحديد allowlist ومراجعة preview.</div>
    <div class="grid g3"><div class="panel"><h3>الـ Defender (المتحكم)</h3>${Object.entries(df.stats).map(([k, v]) => `<div class="row"><span class="v-${k}">${VL[k]}</span><b>${v}</b></div>`).join("")}<h3>مصادر محظورة</h3>${Object.entries(df.blocked).map(([ip, s]) => `<div class="row"><span class="mono">${esc(ip)}</span><span class="dim">${s}ث</span><button class="btn small" data-ub="${esc(ip)}">رفع</button></div>`).join("") || '<span class="dim">لا يوجد</span>'}</div>
      ${peerDef.map(p => `<div class="panel"><h3>Defender — ${esc(p.n)}</h3>${Object.entries(p.d.stats || {}).map(([k, v]) => `<div class="row"><span class="v-${k}">${VL[k] || k}</span><b>${v}</b></div>`).join("") || '<span class="dim">لا بيانات</span>'}${Object.keys(p.d.blocked || {}).length ? `<div class="s-bad">محظور: ${Object.keys(p.d.blocked).map(esc).join(", ")}</div>` : ""}</div>`).join("")}</div>
    <div class="panel" style="margin-top:14px"><h3>الإنذارات (${al.alerts.filter(a => a.status === "open").length} مفتوحة)</h3><div class="scroll"><table><thead><tr><th>الوقت</th><th>الخطورة</th><th>النوع</th><th>المصدر</th><th>الوصف</th><th></th></tr></thead><tbody>${al.alerts.slice(0, 60).map(a => `<tr><td>${hhmm(a.ts)}</td><td class="${a.severity === "high" ? "s-bad" : "s-stale"}">${a.severity === "high" ? "عالية" : "متوسطة"}</td><td>${esc(a.category)}</td><td class="mono">${esc(a.source)}</td><td class="wrap">${esc(a.description)}</td><td>${a.status === "open" ? `<button class="btn small" data-ak="${a.id}">إقرار</button>` : '<span class="dim">تم الإقرار</span>'}</td></tr>`).join("") || `<tr><td colspan="6" class="dim">لا إنذارات.</td></tr>`}</tbody></table></div></div>
    <div class="panel" style="margin-top:14px"><h3>طلبات الـ API المرصودة</h3>${apiTable(ap.requests)}</div>`);
    document.querySelectorAll("[data-ak]").forEach(b => b.onclick = () => act(b, () => api(`/mesh/alerts/${b.dataset.ak}/ack`, { method: "POST" }), { ok: "تم الإقرار" }));
    document.querySelectorAll("[data-ub]").forEach(b => b.onclick = () => act(b, () => api("/mesh/defender/unblock?source=" + encodeURIComponent(b.dataset.ub), { method: "POST" }), { ok: "رُفع الحظر" }));
  },

  async storage() {
    const [s, i] = await Promise.all([api("/mesh/storage"), api("/mesh/info")]);
    V(`<div class="grid g2"><div class="panel"><h3>ربط مستودع Hugging Face</h3>
      <div class="${s.connected ? "note info" : "note"}">${s.connected ? `متصل بـ <b class="mono">${esc(s.repo_id)}</b> — ${s.segments_ingested} ملف أحداث تم استيعابه.` : "غير متصل: العقد تحفظ الأحداث محليًا (spool) وترفعها عند توفر التخزين."}</div>
      <div class="row"><input id="hfRepo" class="mono" placeholder="username/ntm-state" value="${esc(s.repo_id === "—" ? "" : s.repo_id)}"></div><div class="row"><input id="hfTok" class="mono" type="password" placeholder="hf_… (توكن بصلاحية Write)" autocomplete="off"></div>
      <div class="row"><button class="btn primary" id="hfSave">حفظ وربط</button><button class="btn" id="hfPull">استيراد الأحداث الآن</button><button class="btn danger" id="hfClear">فصل</button></div>
      <div class="dim">Event batches تُشفَّر AES-256-GCM وتُوقَّع من العقد. مفاتيك Hugging Face تظل على Controller؛ لا يتم إرسالها للعقد.</div><div class="note info">Mailbox: ${s.mailbox?.enabled?'مفعّل':'سيظهر بعد ربط Dataset'} · Controller public mailbox key: <code>${esc(s.mailbox?.public_key||'—')}</code></div></div>
    <div class="panel"><h3>الخطوات</h3><ol class="steps"><li>أنشئ Dataset خاص (Private) باسم <span class="mono">user/ntm-state</span>.</li><li>أنشئ Fine-grained token بصلاحية Write لهذا المستودع فقط، ثم اربطه بالـController. توكن Controller لا يخرج منه.</li><li>لـKaggle mailbox، أضف توكن منفصل read/write على Dataset في Notebook Secrets باسم <code>NTM_DATASET_TOKEN</code> وRepo ID باسم <code>NTM_DATASET_REPO</code>.</li><li>الـController يكتب <code>mailbox/controller.json</code> ويستقبل الطلبات المشفّرة ويُعالج الموافقات؛ العقدة ترفع أحداثًا/حالة مشفرة وموقعة وتسحب الـDataset والمهام.</li><li>الـController يستورد الأحداث التي حدثت أثناء انقطاعه تلقائيًا.</li></ol>
      <div class="note warn">توكن Kaggle/Notebook يسمح بالكتابة على Dataset وقد يتعرض إذا اختُرقت الجلسة؛ استخدم توكن scoped منفصلًا وقم بتدويره. بيانات enrollment والردود مشفرة إلى مفاتيح الطرف المقصود.</div></div></div>`);
    $("#hfSave").onclick = e => act(e.target, () => api("/mesh/storage", { method: "PUT", body: { repo_id: val("hfRepo"), token: val("hfTok") } }), { ok: "تم الربط والاختبار" });
    $("#hfPull").onclick = e => act(e.target, async () => { const r = await api("/mesh/storage/pull", { method: "POST" }); toast(`ملفات: ${r.segments} · أحداث: ${r.events}`); }, { refresh: false, ok: "اكتمل الاستيراد" });
    $("#hfClear").onclick = e => act(e.target, () => api("/mesh/storage", { method: "DELETE" }), { confirmMsg: "فصل التخزين؟ ستعود العقد للحفظ المحلي." });
  },

  async apis() {
    const [m, r] = await Promise.all([api("/mesh/api-map"), api("/mesh/api-requests?limit=100")]);
    V(`<div class="grid g2"><div class="panel"><h3>مسارات الـ API (FastAPI) — ${m.routes.length}</h3><div class="scroll" style="max-height:560px"><table><thead><tr><th>الطريقة</th><th>المسار</th><th>المصادقة</th></tr></thead><tbody>${m.routes.map(x => `<tr><td>${x.method}</td><td class="mono">${esc(x.path)}</td><td class="${x.auth === "public" ? "s-stale" : "s-ok"}">${{ admin: "مدير", node: "عقدة", token: "توكن انضمام", public: "عام" }[x.auth]}</td></tr>`).join("")}</tbody></table></div></div>
    <div class="panel"><h3>آخر الطلبات وحالتها</h3>${apiTable(r.requests)}</div></div>`);
  },

  async guide() {
    V(`<div class="panel hero"><h2>ابدأ تشغيل NTM من هنا</h2><p>المتحكم يدير الشبكة؛ كل Node تشغّل Agent محليًا. لا تنشئ نفقًا قبل أن تكون العقدتان Active، ولا تفتح منفذًا عامًا إلا عند الحاجة وبقواعد Firewall محددة.</p></div>
    <div class="grid g2">
      <div class="panel"><h3>١ — ضم سيرفر</h3><ol class="steps">
        <li>من «العقد والانضمام» أنشئ توكنًا مؤقتًا لمدة قصيرة.</li>
        <li>على الجهاز الجديد، ثبت Python 3.12+ ثم نفذ أمر التثبيت الذي تعرضه اللوحة.</li>
        <li>املأ اسم الجهاز وعنوانه الخارجي/القابل للوصول (ليس IP داخليًا غير قابل للوصول).</li>
        <li>ارجع للوحة، وافتح طلب Pending، وراجع الاسم والعنوان ثم وافق.</li>
        <li>على الجهاز الجديد شغّل Agent: <code>ntm-mesh run</code>. تأكد من <code>ntm-mesh status</code>.</li>
      </ol><div class="note warn">لا تشارك التوكن المؤقت في قناة عامة. لا توافق على جهاز لا تعرفه.</div></div>
      <div class="panel"><h3>٢ — أنشئ Domain وخدمة</h3><ol class="steps">
        <li>في «النطاقات و DNS» أضف الامتداد الخاص مثل <code>ntm</code> (لا يُسجل عالميًا).</li>
        <li>أضف سجلًا يربط الاسم بـ Node أو عنوان Overlay/خدمة.</li>
        <li>في «الخدمات والأنفاق» سجل خدمة بالاسم والعقدة والمنفذ الصحيح.</li>
        <li>أضف سياسة Allow محددة للعقدة المصدر والهدف والمنفذ. الافتراضي Deny.</li>
        <li>انشر Dataset وتأكد من وصولها للعقدتين من صفحة العقد.</li>
      </ol></div>
      <div class="panel"><h3>٣ — نفق TCP (رابط سريع)</h3><ol class="steps">
        <li>اختار From = الجهاز الذي تريد الاتصال منه و To = الجهاز الذي عليه الخدمة.</li>
        <li>Local port = منفذ محلي غير مستخدم؛ Target port = منفذ الخدمة الحقيقي على الهدف.</li>
        <li>الأنفاق الافتراضية تستمع على localhost فقط (127.0.0.1)، فلا تعرضها تلقائيًا على الشبكة.</li>
        <li>على جهاز المصدر استخدم <code>127.0.0.1:LocalPort</code> للوصول للخدمة عبر TLS mesh.</li>
        <li>اختبر الاتصال من المصدر، راجع سجل الأحداث، ثم عطّل/احذف النفق إذا لم يعد مطلوبًا.</li>
      </ol><div class="note info">نفق TCP لا ينقل UDP أو ICMP. IP Overlay هنا منطقي وليس Adapter/TUN.</div></div>
      <div class="panel"><h3>٤ — Firewall: طبقتان</h3>
        <p><b>NTM Application Firewall:</b> TLS بشهادة Node، ACL default-deny، Defender rate-limit/temporary block. هذا يعمل داخل التطبيق.</p>
        <p><b>Host Firewall:</b> Linux nftables — إضافة اختيارية لكل Node، لا تُطبق عن بعد من اللوحة. تحمي منفذ TCP الخاص بالـ peer فقط، وتترك جداول Firewall الأخرى كما هي.</p>
        <p class="note warn">قبل التطبيق، جهز allowlist لعناوين peers الحقيقية. قائمة فارغة تعني حظر كل الاتصالات الواردة إلى منفذ peer.</p>
        <pre>ntm-mesh firewall preview --port 7443 --allow 203.0.113.10/32
sudo ntm-mesh firewall apply --port 7443 --allow 203.0.113.10/32 --confirm</pre>
        <button class="btn" id="fwCopy">نسخ مثال الأوامر</button>
        <p>الحالة: <code>ntm-mesh firewall status</code> · إزالة قواعد NTM فقط: <code>sudo ntm-mesh firewall remove --confirm</code></p>
      </div>
      <div class="panel"><h3>٥ — Hugging Face Storage</h3><ol class="steps">
        <li>أنشئ Dataset خاصة (Private).</li><li>أنشئ Fine-grained token بصلاحية Write للمستودع فقط.</li>
        <li>من «التخزين» أدخل Repo ID والتوكن ثم حفظ/اختبار.</li><li>راقب حالة الاتصال وعمليات استيراد الملفات. لا تستخدم Token عام أو واسع الصلاحيات.</li>
      </ol><div class="note warn">لا تضع HF token داخل config أو Git. للـKaggle mailbox استخدم Notebook Secret؛ صلاحية token تكون على Dataset واحدة فقط وقم بتدويره بعد الاستخدام/الشك.</div></div>
      <div class="panel"><h3>٦ — عند إغلاق Controller</h3><ul><li>العقد المتصلة تستمر وفق آخر Dataset موقعة وغير منتهية.</li><li>DNS المحلي والأنفاق التي تطبقها العقد تستمر ما دامت العقد والخدمات شغالة.</li><li>الموافقات والتغييرات والمراقبة المركزية تتوقف.</li><li>العقد offline تحتفظ بإعدادات قديمة حتى sync أو expiry؛ إلغاء Node قد لا يكون فوريًا.</li></ul></div>
    </div>`);
    $("#fwCopy").onclick = () => { navigator.clipboard?.writeText("ntm-mesh firewall preview --port 7443 --allow PEER_IP/32\\nsudo ntm-mesh firewall apply --port 7443 --allow PEER_IP/32 --confirm\\nsudo ntm-mesh firewall status"); toast("نسخت المثال؛ استبدل PEER_IP قبل التنفيذ."); };
  },

  async audit() {
    const e = await api("/events?limit=200");
    V(`<div class="panel"><div class="scroll"><table><thead><tr><th>الوقت</th><th>الفاعل</th><th>الإجراء</th><th>العقدة</th><th>تفاصيل</th></tr></thead><tbody>${e.events.map(x => `<tr><td>${esc(x.occurred_at.slice(0, 19).replace("T", " "))}</td><td>${esc(x.actor)}</td><td class="mono">${esc(x.action)}</td><td>${esc(nm(x.node_id))}</td><td class="wrap mono">${esc(JSON.stringify(x.details))}</td></tr>`).join("")}</tbody></table></div></div>`);
  },

  async radar() {
    const [top, stats, events] = await Promise.all([api("/mesh/topology"), api("/mesh/stats?window=3600"), api("/mesh/events?limit=120")]);
    S.topo = top; S.nodes = top.nodes || []; S.nameOf = Object.fromEntries(S.nodes.map(n => [n.id, n.name])); S.nameOf.controller = "المتحكم";
    const allEvents = (events.events || []).slice().reverse();
    V(`<div class="radar-shell"><div class="radar-toolbar"><div><strong>Live Network Topology</strong><small>روابط العقد من بيانات الـTopology · الحركة من Events الفعلية فقط</small></div><div class="radar-actions"><span class="chip">${S.nodes.length} Nodes</span><span class="chip">${(top.tunnels||[]).filter(t=>t.enabled).length} Tunnels</span><button class="btn" id="radarRefresh">تحديث</button><button class="btn" id="radarReplay">Replay events</button></div></div><div class="radar-filters"><label>Event kind<select id="radarKind">${opts([["all","All"],...Object.entries(KL)],"all")}</select></label><label>Verdict<select id="radarVerdict">${opts([["all","All"],["accepted","Accepted"],["denied","Denied"],["suspicious","Suspicious"],["blocked","Blocked"]],"all")}</select></label><label>Node<select id="radarNode">${opts([["all","All nodes"],...S.nodes.map(n=>[n.id,n.name])],"all")}</select></label><div class="radar-layer-controls"><label><input type="checkbox" id="layerTraffic" checked>Traffic</label><label><input type="checkbox" id="layerLinks" checked>Measured links</label><label><input type="checkbox" id="layerTunnels" checked>Tunnels</label></div></div><div class="stage radar-stage"><canvas id="map"></canvas><div class="legend">${Object.entries(KL).filter(([k])=>["tunnel","service","dns","ping","api","handshake","echo"].includes(k)).map(([k,l])=>`<span><i style="background:${KC[k]}"></i>${l}</span>`).join("")}</div><div class="cap">لا يتم رسم Traffic إلا عند وصول حدث مسجل</div></div><div class="radar-bottom"><div class="panel"><h3>ملخص الشبكة</h3><div class="tiles compact"><div class="tile good"><b>${stats.nodes?.online||0}</b><small>Online</small></div><div class="tile"><b>${stats.nodes?.total||0}</b><small>Nodes</small></div><div class="tile"><b>${fmtB(stats.bytes||0)}</b><small>Bytes مسجلة</small></div><div class="tile warn"><b>${stats.open_alerts||0}</b><small>Alerts</small></div></div></div><div class="panel"><h3>أحدث أحداث الشبكة</h3><div class="feed" id="radarFeed"></div></div></div></div>`);
    S.radarEvents=allEvents; S.map = new NetMap($("#map")); S.map.setNodes(S.nodes); S.map.setLinks(top.links||[]); S.map.layers={...S.radarLayers}; filteredRadarEvents().forEach(ev=>{S.feed.unshift(ev);S.map.spawn(ev)}); drawRadarFeed(filteredRadarEvents());
    $("#radarRefresh").onclick=()=>render();
    ["radarKind","radarVerdict","radarNode"].forEach(id=>$("#"+id).onchange=()=>{S[({radarKind:"radarKind",radarVerdict:"radarVerdict",radarNode:"radarNode"})[id]]=$("#"+id).value;drawRadarFeed(filteredRadarEvents());});
    [["layerTraffic","traffic"],["layerLinks","links"],["layerTunnels","tunnels"]].forEach(([id,key])=>$("#"+id).onchange=()=>{S.radarLayers[key]=$("#"+id).checked;if(S.map)S.map.layers={...S.radarLayers};});
    $("#radarReplay").onclick=()=>{if(S.radarReplayTimer)clearInterval(S.radarReplayTimer);if(S.map){S.map.parts=[];S.map.bursts=[];S.map.blips=[];}const replay=filteredRadarEvents();let i=0;S.radarReplayTimer=setInterval(()=>{if(!S.map||i>=replay.length){clearInterval(S.radarReplayTimer);S.radarReplayTimer=null;return;}S.map.spawn(replay[i++]);},350);};
  },
  async cloud() {
    const [{nodes=[]},{jobs=[]}]=await Promise.all([api("/mesh/nodes"),api("/jobs")]);
    const eligible=nodes.filter(n=>n.status==="active");
    V(`<div class="hero panel"><div><h2>Cloud & SSH-less Agent Control</h2><p>Remote tasks تُنفّذ بواسطة Agent متصل، عبر allowlist فقط؛ لا يوجد shell أو تنفيذ arbitrary commands.</p></div></div>
      <div class="tiles"><div class="tile"><b>${eligible.length}</b><small>Active nodes</small></div><div class="tile good"><b>${eligible.filter(n=>n.online).length}</b><small>Online</small></div><div class="tile warn"><b>${jobs.filter(j=>j.state==='queued'||j.state==='dispatched').length}</b><small>Tasks pending</small></div></div>
      <div class="panel"><h3>إرسال مهمة آمنة لعقدة</h3><div class="form-grid"><label>Node<select id="cloudNode">${nodeOpts()}</select></label><label>Task<select id="cloudTask"><option value="system_info">System information</option><option value="collect_diagnostics">Diagnostics (redacted)</option><option value="runtime_checkpoint">Local state checkpoint (no secrets)</option><option value="hash_file">SHA256 file in transfer folder</option></select></label><label id="hashPathWrap" class="hidden">Relative file path<input id="hashPath" placeholder="example.txt"></label></div><button class="btn primary" id="sendCloudTask">إرسال المهمة</button><small class="dim">Hash-file يعمل فقط داخل مجلد NTM_TRANSFER_DIR/transfer وبحد 64MB. لا يُقبل path خارج المجلد.</small></div>
      <div class="panel"><h3>Task Ledger</h3><div class="scroll"><table><thead><tr><th>Task ID</th><th>Node</th><th>Type</th><th>Status</th><th>Created</th><th>Result</th></tr></thead><tbody>${jobs.map(j=>`<tr><td class="mono">${esc(j.id)}</td><td>${esc(nm(j.target_node))}</td><td>${esc(j.task_type)}</td><td>${esc(j.state)}</td><td>${esc(j.created_at)}</td><td class="wrap mono">${esc(j.result?JSON.stringify(j.result):'—')}</td></tr>`).join('')||'<tr><td colspan="6">No tasks yet</td></tr>'}</tbody></table></div></div>
      <div class="panel"><h3>Cloud lifecycle</h3><p class="note info">Provider start/stop/restart and true kernel checkpoint/restore require provider-specific credentials and adapter APIs. This release supports metadata discovery, heartbeat, health pings, secure peer networking, and agent tasks. It does not claim Kaggle session lifecycle control.</p></div>`);
    $('#cloudTask').onchange=()=>$('#hashPathWrap').classList.toggle('hidden',$('#cloudTask').value!=='hash_file');
    $('#sendCloudTask').onclick=()=>act($('#sendCloudTask'),()=>api('/jobs',{method:'POST',body:{task_type:$('#cloudTask').value,target_node:$('#cloudNode').value,payload:$('#cloudTask').value==='hash_file'?{path:val('hashPath')}:{}}}),{ok:'Task queued'});
  },
  async transfers() {
    const {files=[]}=await api('/files');
    V(`<div class="hero panel"><h2>Encrypted File Vault & Transfers</h2><p>الرفع إلى الـController عبر HTTPS، الملفات encrypted at rest باستخدام AES-256-GCM، وفحص SHA-256 عند التنزيل.</p></div><div class="panel"><h3>Upload from this computer</h3><div class="row"><input type="file" id="vaultFile"><button class="btn primary" id="uploadFile">رفع مشفر</button></div><small class="dim">الحد وفق إعداد السيرفر. لا يُرسل المحتوى إلى Hugging Face.</small></div><div class="panel"><h3>Vault Files</h3><div class="scroll"><table><thead><tr><th>File</th><th>Size</th><th>SHA256</th><th>Owner</th><th>Created</th><th></th></tr></thead><tbody>${files.map(f=>`<tr><td>${esc(f.filename)}</td><td>${fmtB(f.size)}</td><td class="mono">${esc(f.sha256)}</td><td>${esc(nm(f.owner_id)||'admin')}</td><td>${esc(f.created_at)}</td><td><button class="btn small" data-dl="${esc(f.id)}">Download</button></td></tr>`).join('')||'<tr><td colspan="6">No files stored</td></tr>'}</tbody></table></div></div><div class="note info">النقل Node-to-Node المباشر لا يتم عبر هذه الواجهة بعد؛ الملف vault transfer هو Controller-mediated. تنزيل عقدة أخرى يتطلب صلاحية Owner أو policy صريحة.</div>`);
    $('#uploadFile').onclick=async()=>{const file=$('#vaultFile').files[0];if(!file){toast('اختار ملف الأول',true);return;}const b=$('#uploadFile');b.disabled=true;try{const r=await fetch('/api/v1/admin/files',{method:'POST',headers:{Authorization:'Bearer '+S.token,'X-Filename':encodeURIComponent(file.name)},body:file});const d=await r.json();if(!r.ok)throw Error(d.detail||r.status);toast('تم رفع الملف وتشفيره');await render();}catch(e){toast(e.message,true);}finally{b.disabled=false;}};
    document.querySelectorAll('[data-dl]').forEach(b=>b.onclick=async()=>{try{const r=await fetch('/api/v1/admin/files/'+b.dataset.dl,{headers:{Authorization:'Bearer '+S.token}});if(!r.ok)throw Error('Download failed '+r.status);const blob=await r.blob();const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=files.find(f=>f.id===b.dataset.dl)?.filename||'file';a.click();URL.revokeObjectURL(a.href);}catch(e){toast(e.message,true);}});
  },
  async health() {
    const [top,stats,alerts]=await Promise.all([api("/mesh/topology"),api("/mesh/stats?window=3600"),api("/mesh/alerts")]);
    const links=top.links||[]; const alertList=alerts.alerts||[];
    V(`<div class="tiles"><div class="tile good"><b>${stats.nodes?.online||0}/${stats.nodes?.total||0}</b><small>Nodes online</small></div><div class="tile"><b>${links.length}</b><small>Topology links</small></div><div class="tile warn"><b>${stats.open_alerts||0}</b><small>Alerts</small></div><div class="tile"><b>${fmtB(stats.bytes||0)}</b><small>Reported bytes</small></div></div><div class="grid g2"><div class="panel"><h3>Connection Health</h3><div class="scroll"><table><thead><tr><th>Link</th><th>Status</th><th>Latency</th><th>Last seen</th></tr></thead><tbody>${links.map(l=>`<tr><td class="mono">${esc(nm(l.src))} ↔ ${esc(nm(l.dst))}</td><td>${l.health==="healthy"?"Healthy":l.health==="failed"?"Degraded":l.ok?"Healthy":l.bad?"Degraded":"Event-only / Unknown"}</td><td>${l.latency_ms==null?"Unknown":esc(l.latency_ms)+" ms"}</td><td>${esc(ago(l.last_seen))}</td></tr>`).join("")||'<tr><td colspan="4">لا توجد بيانات Link telemetry.</td></tr>'}</tbody></table></div></div><div class="panel"><h3>Alerts</h3><div class="feed">${alertList.map(a=>`<div class="fi"><span class="chip">${esc(a.severity||"Alert")}</span><span>${esc(a.title||a.message||a.kind||"Alert")}</span><span class="t">${esc(ago(a.created_at||a.ts))}</span></div>`).join("")||'<p class="dim">لا توجد إنذارات ظاهرة.</p>'}</div></div></div><div class="panel"><h3>Node telemetry</h3><div class="scroll"><table><thead><tr><th>Node</th><th>Runtime</th><th>Active sessions</th><th>Throughput</th><th>Bytes total</th><th>Dataset</th><th>Last seen</th></tr></thead><tbody>${(top.nodes||[]).map(n=>`<tr><td>${esc(n.name)}</td><td>${esc(n.provider||'unknown')} / ${esc(n.runtime||'unknown')}</td><td>${n.metrics?.active_sessions??'—'}</td><td>${n.metrics?.throughput_bps==null?'—':fmtB(n.metrics.throughput_bps)+'/s'}</td><td>${fmtB(n.metrics?.bytes_total||0)}</td><td>${esc(n.dataset_state||'unknown')} v${n.dataset_version||0}</td><td>${esc(ago(n.last_seen))}</td></tr>`).join('')||'<tr><td colspan="7">No node telemetry.</td></tr>'}</tbody></table></div></div><div class="note info">RTT / Throughput are agent-reported measured values; missing metrics stay Unknown. No traffic content inspection is performed.</div>`);
  }

};

function filteredRadarEvents(){return (S.radarEvents||[]).filter(e=>(S.radarKind==="all"||e.kind===S.radarKind)&&(S.radarVerdict==="all"||e.verdict===S.radarVerdict)&&(S.radarNode==="all"||e.src===S.radarNode||e.dst===S.radarNode));}
function drawRadarFeed(events) {
  const el=$("#radarFeed"); if(!el) return;
  el.innerHTML=(events||[]).slice(-35).reverse().map(e=>`<div class="fi v-${esc(e.verdict||"accepted")}"><span class="chip k-${esc(e.kind||"api")}">${esc(KL[e.kind]||e.kind||"Event")}</span><span class="mono">${esc(nm(e.src))} → ${esc(nm(e.dst))}</span><span class="t">${hhmm(e.ts)}</span><span class="r">${esc(e.reason||"")} · ${e.bytes?fmtB(e.bytes):""}</span></div>`).join("")||'<p class="dim">لا أحداث بعد.</p>';
}
function apiTable(rows) {
  return `<div class="scroll"><table><thead><tr><th>الوقت</th><th>المصدر</th><th>الطلب</th><th>الحالة</th><th>الحكم</th><th>السبب</th></tr></thead><tbody>${rows.map(a => `<tr><td>${hhmm(a.ts)}</td><td class="mono">${esc(a.ip)}</td><td class="mono">${esc(a.method)} ${esc(a.path)}</td><td>${a.status}</td><td><span class="chip v-${a.verdict}">${VL[a.verdict]}</span></td><td class="wrap">${esc(a.reason)}</td></tr>`).join("") || '<tr><td colspan="6" class="dim">لا طلبات.</td></tr>'}</tbody></table></div>`;
}
function drawFeed() {
  const f = $("#feed"); if (!f) return;
  $("#fcount").textContent = S.feed.length + " حدث";
  f.innerHTML = S.feed.slice(0, 60).map(e => `<div class="fi v-${e.verdict}"><span class="chip k-${e.kind}">${KL[e.kind] || e.kind}</span><span class="mono">${esc(nm(e.src))} → ${esc(nm(e.dst))}</span><span class="t">${hhmm(e.ts)}</span><span class="r"><span class="v-${e.verdict}">${VL[e.verdict] || e.verdict}</span> · ${esc(e.reason)}${e.bytes ? " · " + fmtB(e.bytes) : ""}${e.latency_ms ? " · " + e.latency_ms + "ms" : ""}</span></div>`).join("") || '<div class="dim">بانتظار حركة…</div>';
  const t = $("#apiRows");
  if (t) t.innerHTML = S.apiFeed.slice(0, 15).map(a => `<tr><td>${hhmm(a.ts)}</td><td class="mono">${esc(a.ip)}</td><td class="mono">${esc(a.method)} ${esc(a.path)}</td><td>${a.status}</td><td><span class="chip v-${a.verdict}">${VL[a.verdict]}</span></td><td class="wrap">${esc(a.reason)}</td></tr>`).join("") || '<tr><td colspan="6" class="dim">لا طلبات API بعد.</td></tr>';
}

/* ------------------------------------------------------------------ live network map (canvas) */
class NetMap {
  constructor(cv) {
    this.cv = cv; this.ctx = cv.getContext("2d"); this.nodes = []; this.pos = {}; this.parts = []; this.bursts = []; this.blips = []; this.running = true; this.sweep = 0; this.last = performance.now(); this.layers={traffic:true,links:true,tunnels:true}; this.links=[];
    this.resize = () => { const r = cv.getBoundingClientRect(), d = devicePixelRatio || 1; cv.width = r.width * d; cv.height = r.height * d; this.w = r.width; this.h = r.height; this.ctx.setTransform(d, 0, 0, d, 0, 0); this.layout(); };
    addEventListener("resize", this.resize); this.resize(); requestAnimationFrame(t => this.frame(t));
    this.reduced = matchMedia("(prefers-reduced-motion: reduce)").matches;
  }
  stop() { this.running = false; removeEventListener("resize", this.resize); }
  setNodes(n) { this.nodes = n; this.layout(); }
  setLinks(l) { this.links = l || []; }
  layout() {
    const cx = this.w / 2, cy = this.h / 2, R = Math.min(this.w, this.h) * 0.34; this.cx = cx; this.cy = cy; this.R = R;
    this.pos = { controller: { x: cx, y: cy } };
    this.nodes.forEach((n, i) => { const a = -Math.PI / 2 + i * 2 * Math.PI / Math.max(1, this.nodes.length); this.pos[n.id] = { x: cx + R * Math.cos(a), y: cy + R * Math.sin(a) }; });
  }
  where(id) {                                   // unknown ids (IP addresses of outsiders) sit on the outer rim
    if (this.pos[id]) return this.pos[id];
    let h = 0; for (const c of String(id)) h = (h * 31 + c.charCodeAt(0)) >>> 0;
    const a = (h % 360) * Math.PI / 180, r = Math.min(this.w, this.h) * 0.47;
    return (this.pos[id] = { x: this.cx + r * Math.cos(a), y: this.cy + r * Math.sin(a), ext: true });
  }
  spawn(ev) {
    const a = this.where(ev.src), b = this.where(ev.dst);
    if (ev.src === ev.dst) { this.bursts.push({ x: a.x, y: a.y, t: 0, c: KC[ev.kind] || "#fff", r: 26 }); return; }
    this.parts.push({ a, b, t: 0, dur: 1.1 + Math.random() * 0.5, c: KC[ev.kind] || "#fff", v: ev.verdict });
    if (this.parts.length > 220) this.parts.shift();
    if (ev.verdict === "suspicious" || ev.verdict === "blocked") this.blips.push({ x: a.x, y: a.y, t: 0, c: VC[ev.verdict] });
  }
  frame(now) {
    if (!this.running) return;
    const dt = Math.min(0.05, (now - this.last) / 1000); this.last = now; const c = this.ctx;
    c.clearRect(0, 0, this.w, this.h);
    for (let i = 1; i <= 4; i++) { c.beginPath(); c.arc(this.cx, this.cy, this.R * i / 3 * 1.05, 0, 7); c.strokeStyle = "#16294a"; c.lineWidth = 1; c.stroke(); }   // radar rings
    this.sweep += dt * 1.1;                                                                                                                                 // radar sweep
    const g = c.createConicGradient ? c.createConicGradient(this.sweep, this.cx, this.cy) : null;
    if (g) { g.addColorStop(0, "#4cc9f000"); g.addColorStop(0.9, "#4cc9f000"); g.addColorStop(1, "#4cc9f033"); c.fillStyle = g; c.beginPath(); c.arc(this.cx, this.cy, Math.min(this.w, this.h) * 0.5, 0, 7); c.fill(); }
    const tun = (this.topoTunnels = (S.topo && S.topo.tunnels) || []);
    c.lineWidth = 1.2;
    this.nodes.forEach(n => { const p = this.pos[n.id]; c.beginPath(); c.moveTo(this.cx, this.cy); c.lineTo(p.x, p.y); c.strokeStyle = "#1b2f55"; c.setLineDash([2, 6]); c.stroke(); });
    c.setLineDash([]);
    if(this.layers.tunnels) tun.filter(t => t.enabled).forEach(t => { const a = this.pos[t.from], b = this.pos[t.to]; if (a && b) { c.beginPath(); c.moveTo(a.x, a.y); c.lineTo(b.x, b.y); c.strokeStyle = "#5aa9ff70"; c.lineWidth = 2; c.stroke(); } });
    if(this.layers.links) (this.links||[]).forEach(l => { const a = this.pos[l.src], b = this.pos[l.dst]; if (a && b) { c.beginPath(); c.moveTo(a.x, a.y); c.lineTo(b.x, b.y); c.strokeStyle = l.health==="healthy" ? "#2ee6a655" : l.health==="failed" ? "#ff5d7355" : "#a0f0ff33"; c.lineWidth = 1.5; c.stroke(); } });
    if(this.layers.traffic) for (const p of this.parts) {                                                       // traffic particles
      p.t += dt / p.dur; const k = Math.min(1, p.t), x = p.a.x + (p.b.x - p.a.x) * k, y = p.a.y + (p.b.y - p.a.y) * k;
      for (let i = 1; i <= 5; i++) { const kk = Math.max(0, k - i * 0.025); c.globalAlpha = 0.5 - i * 0.09; c.fillStyle = p.c; c.beginPath(); c.arc(p.a.x + (p.b.x - p.a.x) * kk, p.a.y + (p.b.y - p.a.y) * kk, 3.6 - i * 0.4, 0, 7); c.fill(); }
      c.globalAlpha = 1; c.shadowColor = p.c; c.shadowBlur = 12; c.fillStyle = p.c; c.beginPath(); c.arc(x, y, 4, 0, 7); c.fill(); c.shadowBlur = 0;
      if (k >= 1 && !p.done) { p.done = true; this.bursts.push({ x: p.b.x, y: p.b.y, t: 0, c: VC[p.v] || "#fff", r: p.v === "accepted" ? 16 : 24, x2: p.v === "denied" || p.v === "blocked" }); }
    }
    this.parts = this.parts.filter(p => p.t < 1.05);
    for (const b of this.bursts) {
      b.t += dt * 1.6; c.globalAlpha = Math.max(0, 1 - b.t); c.strokeStyle = b.c; c.lineWidth = 2; c.beginPath(); c.arc(b.x, b.y, 4 + b.r * b.t, 0, 7); c.stroke();
      if (b.x2) { const s = 7; c.beginPath(); c.moveTo(b.x - s, b.y - s); c.lineTo(b.x + s, b.y + s); c.moveTo(b.x + s, b.y - s); c.lineTo(b.x - s, b.y + s); c.stroke(); }
    }
    c.globalAlpha = 1; this.bursts = this.bursts.filter(b => b.t < 1);
    for (const b of this.blips) { b.t += dt * 0.35; c.globalAlpha = Math.max(0, 1 - b.t); c.fillStyle = b.c; c.beginPath(); c.arc(b.x, b.y, 5, 0, 7); c.fill(); c.strokeStyle = b.c; c.beginPath(); c.arc(b.x, b.y, 8 + b.t * 20, 0, 7); c.stroke(); }
    c.globalAlpha = 1; this.blips = this.blips.filter(b => b.t < 1);
    Object.entries(this.pos).forEach(([id, p]) => { if (p.ext) { c.fillStyle = "#ffb02088"; c.beginPath(); c.arc(p.x, p.y, 3, 0, 7); c.fill(); } });
    c.fillStyle = "#4cc9f0"; c.beginPath(); c.arc(this.cx, this.cy, 9, 0, 7); c.fill(); c.fillStyle = "#9ad"; c.font = "11px sans-serif"; c.textAlign = "center"; c.fillText("المتحكم", this.cx, this.cy + 24);
    this.nodes.forEach(n => {
      const p = this.pos[n.id], col = n.status === "quarantined" ? "#ffb020" : n.online ? "#2ee6a6" : "#5b6b8c";
      c.shadowColor = col; c.shadowBlur = n.online ? 16 : 0; c.fillStyle = "#0b1426"; c.strokeStyle = col; c.lineWidth = 2.5; c.beginPath(); c.arc(p.x, p.y, 15, 0, 7); c.fill(); c.stroke(); c.shadowBlur = 0;
      c.fillStyle = col; c.beginPath(); c.arc(p.x, p.y, 5, 0, 7); c.fill();
      c.fillStyle = "#dde7ff"; c.font = "bold 12px sans-serif"; c.fillText(n.name, p.x, p.y - 24); c.fillStyle = "#7d8fb3"; c.font = "10px monospace"; c.fillText(n.overlay_ip, p.x, p.y + 30);
    });
    requestAnimationFrame(t => this.frame(t));
  }
}
