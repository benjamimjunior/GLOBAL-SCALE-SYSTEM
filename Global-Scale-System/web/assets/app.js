"use strict";
const S = { token: sessionStorage.getItem("gss_token") || "", user: JSON.parse(sessionStorage.getItem("gss_user") || "null"),
  page: "overview", ov: null, lastEvent: null, timer: null, tab: "customers", error: "", fx: null, demoBusy: false };
const REGION_NAME = { EU: "Europa", AM: "Américas", AF: "África", AS: "Ásia" };
const CCY = { EU: "EUR", AM: "USD", AF: "MZN", AS: "CNY" };
const SYM = { USD: "$", EUR: "€", MZN: "MT ", CNY: "¥" };
const NAV = [
  ["overview", "Visão geral"], ["nodes", "Nós e failover"], ["pay", "Pagamentos"], ["records", "Registos"],
  ["fx", "Câmbio"], ["consistency", "Consistência"], ["legacy", "Legado e DFS"], ["security", "Segurança"], ["demo", "Demonstração"],
];
const $ = (s, r = document) => r.querySelector(s);
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const money = (c, ccy) => (c < 0 ? "-" : "") + (SYM[ccy] || ccy + " ") + (Math.abs(c) / 100).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
const uuid = () => (crypto.randomUUID ? crypto.randomUUID() : "k-" + Date.now() + "-" + Math.random().toString(16).slice(2));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const isAdmin = () => S.user && S.user.role === "admin";
const canWrite = () => S.user && (S.user.role === "admin" || S.user.role === "operator");

function sortKeys(v) { if (Array.isArray(v)) return v.map(sortKeys); if (v && typeof v === "object") return Object.keys(v).sort().reduce((o, k) => (o[k] = sortKeys(v[k]), o), {}); return v; }
const canonical = (o) => JSON.stringify(sortKeys(o));
function sha256Fallback(str) { // SHA-256 em JS puro para contextos sem crypto.subtle (HTTP fora de localhost)
  const K = [], H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
  for (let c = 2, n = 0; n < 64; c++) { let p = true; for (let d = 2; d * d <= c; d++) if (c % d === 0) { p = false; break; } if (p) { K[n++] = (Math.cbrt(c) % 1 * 4294967296) | 0; } }
  const b = new TextEncoder().encode(str), l = b.length, w = new Uint32Array(((l + 9 + 63) >> 6) << 4);
  for (let i = 0; i < l; i++) w[i >> 2] |= b[i] << (24 - (i & 3) * 8);
  w[l >> 2] |= 0x80 << (24 - (l & 3) * 8); w[w.length - 1] = l * 8;
  const rr = (x, n) => (x >>> n) | (x << (32 - n));
  for (let o = 0; o < w.length; o += 16) {
    const s = new Uint32Array(64); s.set(w.subarray(o, o + 16));
    for (let i = 16; i < 64; i++) { const a = rr(s[i - 15], 7) ^ rr(s[i - 15], 18) ^ (s[i - 15] >>> 3), c = rr(s[i - 2], 17) ^ rr(s[i - 2], 19) ^ (s[i - 2] >>> 10); s[i] = (s[i - 16] + a + s[i - 7] + c) | 0; }
    let [a, b2, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) { const t1 = (h + (rr(e, 6) ^ rr(e, 11) ^ rr(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + s[i]) | 0, t2 = ((rr(a, 2) ^ rr(a, 13) ^ rr(a, 22)) + ((a & b2) ^ (a & c) ^ (b2 & c))) | 0; h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b2; b2 = a; a = (t1 + t2) | 0; }
    H[0] = (H[0] + a) | 0; H[1] = (H[1] + b2) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0; H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
  }
  return H.map((x) => (x >>> 0).toString(16).padStart(8, "0")).join("");
}
async function sha256Hex(text) {
  if (window.crypto && crypto.subtle) { const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)); return [...new Uint8Array(d)].map((x) => x.toString(16).padStart(2, "0")).join(""); }
  return sha256Fallback(text);
}

async function api(path, opts = {}) {
  const r = await fetch(path, { ...opts, headers: { "Content-Type": "application/json", ...(S.token ? { Authorization: "Bearer " + S.token } : {}), ...(opts.headers || {}) } });
  let data = {}; try { data = await r.json(); } catch (e) { /* vazio */ }
  if (r.status === 401 && S.token) { logout(); throw new Error("Sessão expirada"); }
  if (!r.ok) { const d = data.detail; const msg = typeof d === "string" ? d : (d && (d.error || (d.transaction && d.transaction.error))) || "Erro " + r.status; const e = new Error(msg); e.data = data; e.status = r.status; throw e; }
  return data;
}
const post = (p, b) => api(p, { method: "POST", body: JSON.stringify(b || {}) });

function toast(msg, level = "info", ms = 6000) {
  const t = document.createElement("div"); t.className = "toast " + level; t.textContent = msg;
  $("#toasts").appendChild(t); setTimeout(() => t.remove(), ms);
}
function logout() { S.token = ""; S.user = null; sessionStorage.clear(); clearInterval(S.timer); render(); }

/* ---------- login / shell ---------- */
function loginView() {
  return `<section class="login"><div class="login-brand"><div>
    <div class="brand-row"><div class="mark">G</div><div><strong>Global Scale</strong><span>International Clearing</span></div></div>
    <h1>Pagamentos globais que sobrevivem à queda de um nó.</h1>
    <p class="lead">Quatro regiões, réplicas com failover automático, commit em duas fases, câmbio e um banco legado Java — tudo operável a partir deste painel.</p>
    <div class="facts"><div><strong>EU · AM · AF · AS</strong><span>regiões</span></div><div><strong>2PC</strong><span>transacção</span></div><div><strong>JWT · TLS</strong><span>segurança</span></div></div></div>
    <div class="inst"><img src="/assets/isutc.png" alt="ISUTC"/><span>Laboratório de Sistemas Distribuídos e Paralelos</span></div></div>
    <div class="login-panel"><form class="card-form" id="login-form"><h2>Entrar</h2><p class="sub">O coordenador emite o JWT. Cada nó valida-o sozinho.</p>
    <label>Utilizador</label><input name="username" value="admin" autocomplete="username" required />
    <label>Palavra-passe</label><input name="password" type="password" value="Admin#2026" autocomplete="current-password" required />
    <button class="primary" type="submit">Entrar</button>${S.error ? `<div class="error">${esc(S.error)}</div>` : ""}
    <div class="creds"><b>Laboratório</b><br>admin / Admin#2026 (controlo total)<br>operador / Operador#2026 (pagamentos)<br>auditor / Auditor#2026 (só leitura)</div></form></div></section>`;
}
function shell() {
  return `<div class="frame"><aside><div class="team"><div class="mark">G</div><div><strong>Global Scale</strong><span>${esc(S.user.full_name)} · ${esc(S.user.role)}</span></div></div>
  <div class="nav-label">Painel</div><nav>${NAV.map(([k, l]) => `<button data-nav="${k}" class="${S.page === k ? "active" : ""}">${esc(l)}</button>`).join("")}</nav>
  <div class="side-foot"><button class="ghost" id="logout">Terminar sessão</button><img src="/assets/isutc.png" alt="ISUTC" /></div></aside>
  <main><div class="top"><div class="crumbs">Global Scale / <b>${esc(NAV.find((n) => n[0] === S.page)[1])}</b></div><div id="topstat"></div></div><div id="page"></div></main></div><div id="toasts"></div><div id="drawer"></div>`;
}
function render() {
  $("#app").innerHTML = S.token ? shell() : loginView();
  if (!S.token) { $("#login-form").onsubmit = doLogin; return; }
  document.querySelectorAll("[data-nav]").forEach((b) => (b.onclick = () => { S.page = b.dataset.nav; render(); }));
  $("#logout").onclick = logout;
  clearInterval(S.timer); S.formBuilt = false;
  loadPage(); S.timer = setInterval(tick, 2000);
}
async function doLogin(e) {
  e.preventDefault(); const f = new FormData(e.target);
  try { const d = await post("/api/auth/login", { username: f.get("username"), password: f.get("password") });
    S.token = d.access_token; S.user = d.user; sessionStorage.setItem("gss_token", S.token); sessionStorage.setItem("gss_user", JSON.stringify(S.user)); S.error = ""; S.lastEvent = null; render();
  } catch (err) { S.error = err.message; render(); }
}

/* ---------- ciclo de actualização + notificações ---------- */
async function tick() {
  try {
    const first = S.lastEvent === null;
    const ev = await api("/api/events?after=" + (first ? 0 : S.lastEvent) + "&limit=" + (first ? 1 : 30));
    const list = ev.events.slice().reverse();
    if (first) S.lastEvent = list.length ? list[list.length - 1].id : 0;
    else for (const e of list) { S.lastEvent = Math.max(S.lastEvent, e.id); toast(e.message, e.level === "info" ? "info" : e.level); }
  } catch (e) { /* ignora */ }
  if (["overview", "nodes"].includes(S.page)) loadPage(true);
  else topStat();
}
async function topStat() { try { S.ov = await api("/api/overview"); topStatRender(); } catch (e) { /* ignora */ } }
async function loadPage(silent) {
  const el = $("#page"); if (!el) return;
  const auto = ["overview", "nodes"].includes(S.page);
  if (silent && !auto) return;
  const VIEWS = { overview: overviewView, nodes: nodesView, pay: payView, records: recordsView, fx: fxView, consistency: consistencyView, legacy: legacyView, security: securityView, demo: demoView };
  try {
    if (auto) S.ov = await api("/api/overview");
    const html = await VIEWS[S.page]();
    if (html !== undefined) el.innerHTML = html;
    bindPage();
    if (S.ov) topStatRender();
  } catch (e) { if (!silent) el.innerHTML = `<div class="panel"><div class="error">${esc(e.message)}</div></div>`; }
}
function topStatRender() {
  const down = S.ov.regions.flatMap((r) => r.nodes).filter((n) => !["online", "syncing"].includes(n.status)).length;
  const el = $("#topstat"); if (el) el.innerHTML = down ? `<span class="pill bad">${down} nó(s) em baixo</span>` : `<span class="pill ok">8/8 nós activos</span>`;
}

/* ---------- componentes ---------- */
const stPill = (n) => ({ online: ["ok", "ONLINE"], syncing: ["warn", "A SINCRONIZAR"], offline: ["bad", "OFFLINE"], failed: ["bad", "FALHA SIMULADA"], stopped: ["bad", "DESLIGADO"], degraded: ["warn", "DEGRADADO"], unknown: ["", "…"] }[n.status] || ["", n.status]);
function nodeCard(n, region) {
  const [cls, label] = stPill(n); const up = ["online", "syncing"].includes(n.status);
  const adm = isAdmin();
  const act = (a, txt, dis, danger) => `<button data-node="${n.id}" data-act="${a}" class="${danger ? "danger" : ""}" ${adm && !dis ? "" : "disabled"}>${txt}</button>`;
  return `<div class="nodecard ${n.role === "leader" && up ? "leader" : ""} ${up ? (n.status === "syncing" ? "sync" : "") : "off"}">
   <div class="row"><b>${esc(n.id)}</b><span>${n.role === "leader" ? '<span class="pill lead">LÍDER</span>' : '<span class="pill">STANDBY</span>'} <span class="pill ${cls}">${label}</span></span></div>
   <small>${up ? `latência ${n.latency_ms ?? "–"} ms · sync: <b>${esc(n.sync_state || "–")}</b> · outbox: ${n.outbox_pending ?? "–"} · ops replicadas: ${n.total_synced_ops ?? 0}${n.fault && n.fault.mode !== "none" ? ` · falha: <b>${esc(n.fault.mode)}</b>` : ""}` : esc(n.error || "sem resposta")}<br>${esc(n.url)}</small>
   <div class="acts">${act("start", "Ligar", up)}${act("stop", "Desligar", !up, true)}${act("kill", "Crash (kill -9)", !up, true)}${act("fail", "Simular falha", !up || (n.fault && n.fault.mode === "unavailable"), true)}${act("slow", "Latência", !up)}${act("heal", "Curar falha", !up || !n.fault || n.fault.mode === "none")}${act("sync", "Sincronizar", !up)}${n.role !== "leader" ? `<button data-promote="${region}:${n.id}" ${adm && up ? "" : "disabled"}>Promover a líder</button>` : ""}</div></div>`;
}
function regionCard(r) {
  return `<div class="region ${r.available ? "" : "down"}"><header><strong>${esc(r.name)} <span class="muted">(${r.region} · ${r.currency})</span></strong><span class="pill ${r.available ? "ok" : "bad"}">${r.available ? "região activa" : "INDISPONÍVEL"} · época ${r.epoch}</span></header>${r.nodes.map((n) => nodeCard(n, r.region)).join("")}</div>`;
}
function substitutionBanner() {
  const subs = S.ov.regions.filter((r) => r.nodes.find((n) => n.id === r.leader && n.role === "leader") && r.leader !== r.nodes[0].id && r.epoch > 1);
  const out = []; for (const r of S.ov.regions) { const first = r.nodes[0]; if (r.leader !== first.id) out.push(`<div class="banner warn">⚠ ${r.region}: <b>${esc(r.leader)}</b> substituiu <b>${esc(first.id)}</b> (${esc(first.status)}) — os pagamentos continuam a ser processados.</div>`); if (!r.available) out.push(`<div class="banner bad">✖ ${r.region}: sem nós disponíveis; pagamentos que a envolvam são recusados sem mexer em saldos.</div>`); }
  return out.join("");
}
async function eventsList(n = 25) { const d = await api("/api/events?limit=" + n); return `<ul class="tl">${d.events.map((e) => `<li class="${esc(e.level)}"><time>${esc(e.ts.slice(11, 19))}</time><span class="k ${esc(e.level)}">${esc(e.kind)}</span><span>${esc(e.message)}</span></li>`).join("") || "<li>Sem eventos.</li>"}</ul>`; }
function txRows(list, full) {
  return `<div class="tablewrap"><table><thead><tr><th>Tx</th><th>Origem → Destino</th><th>Débito</th><th>Crédito</th><th>Tipo</th><th>Estado</th>${full ? "<th>Nós</th><th>Legado</th>" : ""}</tr></thead><tbody>${list.map((t) => `<tr class="click" data-tx="${esc(t.txid)}"><td class="mono">${esc(t.txid.slice(3))}</td><td>${esc(t.from_account)} → ${esc(t.to_account)}</td><td>${esc(t.amount_display)}</td><td>${esc(t.credit_display)}</td><td>${t.purpose === "payment" ? "pagamento" : "transf."} · ${t.kind === "twopc" ? "2PC" : "local"}</td><td>${txPill(t.state)}</td>${full ? `<td class="mono">${esc([t.phases.debit_node, t.phases.credit_node, t.phases.local_node].filter(Boolean).join(" · "))}</td><td>${esc(t.legacy_status || "–")}</td>` : ""}</tr>`).join("") || `<tr><td colspan="8" class="muted">Sem transacções.</td></tr>`}</tbody></table></div>`;
}
const txPill = (s) => `<span class="pill ${s === "COMMITTED" ? "ok" : s === "ABORTED" ? "bad" : "warn"}">${esc({ COMMITTED: "CONCLUÍDA", ABORTED: "RECUSADA", COMMITTING: "A CONCLUIR", PREPARING: "A PREPARAR", ABORTING: "A REVERTER" }[s] || s)}</span>`;

/* ---------- páginas ---------- */
async function overviewView() {
  const o = S.ov, t = o.transactions;
  return `<h1 class="hello">Olá, ${esc(o.operator)}</h1>${substitutionBanner()}
  <div class="cols g4"><div class="panel kpi"><b>${o.customers}</b><span>clientes · ${o.accounts} contas</span></div>
  <div class="panel kpi"><b>${esc(o.supply_usd_display)}</b><span>massa monetária (equivalente USD)</span></div>
  <div class="panel kpi"><b>${t.committed}</b><span>concluídas (${t.twopc} 2PC · ${t.local} locais)</span></div>
  <div class="panel kpi"><b>${t.aborted} / ${t.pending}</b><span>recusadas / pendentes</span></div></div>
  <div class="cols g2" style="margin-top:14px">${o.regions.map(regionCard).join("")}</div>
  <div class="cols g2" style="margin-top:14px"><div class="panel"><h2>Saldos por moeda</h2><table>${Object.entries(o.per_currency).map(([c, v]) => `<tr><td><b>${c}</b></td><td>${esc(v.display)}</td></tr>`).join("")}</table>
  <p class="muted">Legado (Java): <span class="pill ${o.legacy.status === "online" ? "ok" : "bad"}">${esc(o.legacy.status)}</span> · DFS: <span class="pill ${o.dfs.writable ? "ok" : "bad"}">${esc(o.dfs.label)}</span></p></div>
  <div class="panel"><h2>Eventos do cluster</h2>${await eventsList(10)}</div></div>
  <div class="panel" style="margin-top:14px"><h2>Transacções recentes</h2>${txRows(o.recent, true)}</div>`;
}
async function nodesView() {
  const o = S.ov;
  return `<h1 class="hello">Nós, failover e replicação</h1>${substitutionBanner() || `<div class="banner ok">Todas as regiões com líder original e réplicas em sincronia.</div>`}
  ${isAdmin() ? "" : `<div class="banner warn">Apenas o administrador pode ligar/desligar nós e injectar falhas.</div>`}
  <p class="muted">Ligar/Desligar/Crash actuam sobre o processo real (SIGTERM/SIGKILL ou contentor Docker). “Simular falha” faz o nó responder 503 sem terminar o processo. O coordenador detecta a falha em ≤ 2 s, promove a réplica e, quando o nó volta, dispara a sincronização (anti-entropia).</p>
  <div class="cols g2">${o.regions.map(regionCard).join("")}</div>
  <div class="panel" style="margin-top:14px"><h2>Linha temporal (failover, recuperação, sincronização)</h2>${await eventsList(40)}</div>`;
}
function acctOptions(accts, sel) { return accts.map((a) => `<option value="${a.id}" ${a.id === sel ? "selected" : ""}>${esc(a.id)} · ${esc(a.holder)} · ${esc(a.balance_display)}</option>`).join(""); }
async function payView() {
  if (S.formBuilt && $("#pay-form")) return undefined;
  const { accounts } = await api("/api/accounts"); S.accts = accounts; S.formBuilt = false;
  return `<h1 class="hello">Pagamentos e transferências</h1><div class="cols g2"><div class="panel"><form id="pay-form" class="form">
  <div class="tabs"><button type="button" data-purpose="transfer" class="on">Transferência</button><button type="button" data-purpose="payment">Pagamento a comerciante</button></div>
  <label>Conta de origem</label><select name="src">${acctOptions(accounts.filter((a) => a.kind === "customer"), "EU-1001")}</select>
  <label>Conta de destino</label><select name="dst">${acctOptions(accounts, "AF-3001")}</select>
  <div class="row2"><div><label>Montante (moeda de origem)</label><input name="amount" value="50.00" pattern="\\d+\\.\\d{2}" required /></div><div><label>Referência</label><input name="ref" value="" maxlength="100" /></div></div>
  <div id="quote" class="banner ok" style="margin-top:12px">–</div>
  <p class="muted">Chave de idempotência: <span class="mono" id="idem"></span> <button type="button" class="tiny" id="newkey">Novo pedido</button></p>
  <button class="primary" ${canWrite() ? "" : "disabled"} type="submit">Enviar</button> <button class="ghost" type="button" id="resend" ${canWrite() ? "" : "disabled"}>Reenviar o MESMO pedido (teste de duplicado)</button>
  ${canWrite() ? "" : '<p class="muted">O perfil auditor é só de leitura.</p>'}</form></div><div class="panel"><h2>Resultado</h2><div id="pay-out" class="muted">Ainda sem envio. Cada envio assina o pedido com SHA-256, o coordenador valida, executa 2PC entre regiões (com conversão cambial) e o legado Java recebe o aviso (XML nas transferências, JSON nos pagamentos).</div></div></div>`;
}
let payState = { purpose: "transfer", key: uuid(), last: null };
function bindPage() {
  document.querySelectorAll("[data-node]").forEach((b) => (b.onclick = () => nodeAct(b)));
  document.querySelectorAll("[data-promote]").forEach((b) => (b.onclick = async () => { const [r, n] = b.dataset.promote.split(":"); try { await post(`/api/admin/regions/${r}/promote/${n}`); toast(`${n} promovido a líder de ${r}`, "success"); loadPage(); } catch (e) { toast(e.message, "error"); } }));
  document.querySelectorAll("[data-tx]").forEach((r) => (r.onclick = () => openTx(r.dataset.tx)));
  const form = $("#pay-form"); if (form && !S.formBuilt) { S.formBuilt = true; bindPay(form); }
  document.querySelectorAll("[data-tab]").forEach((b) => (b.onclick = () => { S.tab = b.dataset.tab; fillRecords(); }));
  if (S.page === "records") fillRecords();
}
async function nodeAct(b) {
  const id = b.dataset.node, act = b.dataset.act; b.disabled = true;
  try { await post(`/api/admin/nodes/${id}/${act}`, act === "slow" ? { delay_ms: 1200 } : {}); toast(`${id}: ${act} executado`, "info"); } catch (e) { toast(e.message, "error"); }
  await sleep(600); loadPage();
}
function bindPay(form) {
  payState.key = uuid(); $("#idem").textContent = payState.key.slice(0, 18) + "…";
  const quote = async () => { const f = new FormData(form); const sr = f.get("src").split("-")[0], dr = f.get("dst").split("-")[0];
    try { const q = await api(`/api/fx/quote?src=${CCY[sr]}&dst=${CCY[dr]}&amount=${encodeURIComponent(f.get("amount"))}`); $("#quote").className = "banner ok"; $("#quote").innerHTML = `Débito <b>${esc(q.debit)}</b> → crédito <b>${esc(q.credit)}</b> · taxa ${esc(q.rate)} · ${sr === dr ? "transferência local (ACID)" : "2PC entre regiões"}`; } catch (e) { $("#quote").className = "banner bad"; $("#quote").textContent = e.message; } };
  form.querySelectorAll("select,input").forEach((i) => (i.oninput = quote)); quote();
  form.querySelectorAll("[data-purpose]").forEach((b) => (b.onclick = () => { payState.purpose = b.dataset.purpose; form.querySelectorAll("[data-purpose]").forEach((x) => x.classList.toggle("on", x === b)); }));
  $("#newkey").onclick = () => { payState.key = uuid(); $("#idem").textContent = payState.key.slice(0, 18) + "…"; };
  const send = async (reuse) => {
    const f = new FormData(form); const out = $("#pay-out"); out.innerHTML = `<span class="spin"></span> a processar…`;
    const payload = { from_account: f.get("src"), to_account: f.get("dst"), amount: f.get("amount"), purpose: payState.purpose, reference: f.get("ref"), idempotency_key: reuse && payState.last ? payState.last.idempotency_key : payState.key };
    payState.last = payload;
    try { const d = await post("/api/transfers", { payload, sha256: await sha256Hex(canonical(payload)) }); showResult(d); if (d.duplicate) toast("Pedido duplicado bloqueado: devolvida a transacção original, sem novo movimento.", "warn"); else toast(`${d.transaction.purpose === "payment" ? "Pagamento" : "Transferência"} ${d.state === "COMMITTED" ? "concluída" : "recusada"}: ${d.transaction.amount_display} → ${d.transaction.credit_display}`, d.state === "COMMITTED" ? "success" : "error"); if (!reuse) { payState.key = uuid(); $("#idem").textContent = payState.key.slice(0, 18) + "…"; } }
    catch (e) { const d = e.data && e.data.detail; if (d && d.transaction) { showResult(d); toast("Transacção pendente: será concluída automaticamente (sem duplicar).", "warn"); } else { out.innerHTML = `<div class="banner bad">${esc(e.message)}</div>`; toast(e.message, "error"); } }
    api("/api/accounts").then((r) => { S.accts = r.accounts; });
  };
  form.onsubmit = (e) => { e.preventDefault(); send(false); }; $("#resend").onclick = () => send(true);
}
function showResult(d) {
  const t = d.transaction; $("#pay-out").innerHTML = `<div class="banner ${t.state === "COMMITTED" ? "ok" : t.state === "ABORTED" ? "bad" : "warn"}">${txPill(t.state)} ${d.duplicate ? "<b>DUPLICADO — não reprocessado.</b> " : ""}${esc(t.error || "")}</div>${txDetail(t)}`;
}
function txDetail(t) {
  const p = t.phases || {};
  return `<dl class="kv"><dt>Transacção</dt><dd class="mono">${esc(t.txid)}</dd><dt>Origem → destino</dt><dd>${esc(t.from_account)} → ${esc(t.to_account)}</dd><dt>Débito</dt><dd>${esc(t.amount_display)}</dd><dt>Crédito</dt><dd>${esc(t.credit_display)} (taxa ${esc(t.fx_rate || "1")})</dd><dt>Tipo</dt><dd>${t.purpose} · ${t.kind === "twopc" ? "2PC (duas regiões)" : "ACID local"}</dd><dt>Referência</dt><dd>${esc(t.reference || "–")}</dd>
  <dt>Nó do débito</dt><dd>${esc(p.debit_node || p.local_node || "–")}</dd><dt>Nó do crédito</dt><dd>${esc(p.credit_node || "–")}</dd><dt>Prepare</dt><dd>${esc(p.prepare_debit || "–")} / ${esc(p.prepare_credit || "–")}</dd><dt>Commit</dt><dd>${esc(p.commit_debit || "–")} / ${esc(p.commit_credit || "–")}</dd>
  <dt>Legado</dt><dd>${esc(t.legacy_status || "–")} (${esc(p.legacy_format || "–")})</dd><dt>DFS</dt><dd>${esc(t.dfs_status || "–")}</dd><dt>SHA-256</dt><dd class="mono">${esc(t.payload_hash)}</dd><dt>Criada</dt><dd>${esc(t.created_at)}</dd><dt>Por</dt><dd>${esc(t.requested_by || "–")}</dd></dl>`;
}
async function openTx(txid) {
  const d = await api("/api/transactions/" + txid); $("#drawer").innerHTML = `<div class="drawer"><button class="ghost" id="cl">Fechar</button><h2>Transacção</h2>${txPill(d.transaction.state)}<div style="height:10px"></div>${txDetail(d.transaction)}</div>`; $("#cl").onclick = () => ($("#drawer").innerHTML = "");
}

async function recordsView() { return `<h1 class="hello">Registos</h1><div class="tabs">${[["customers", "Clientes"], ["accounts", "Contas e saldos"], ["tx", "Transacções"], ["new", "Nova conta"]].map(([k, l]) => `<button data-tab="${k}" class="${S.tab === k ? "on" : ""}">${l}</button>`).join("")}</div><div id="rec"></div>`; }
async function fillRecords() {
  const el = $("#rec"); if (!el) return; document.querySelectorAll("[data-tab]").forEach((b) => b.classList.toggle("on", b.dataset.tab === S.tab));
  if (S.tab === "customers") { const d = await api("/api/customers"); el.innerHTML = `<div class="panel tablewrap"><table><thead><tr><th>Cliente</th><th>Tipo</th><th>Contas (região · moeda · saldo)</th></tr></thead><tbody>${d.customers.map((c) => `<tr><td><b>${esc(c.holder)}</b></td><td>${c.kind === "merchant" ? "comerciante" : "cliente"}</td><td>${c.accounts.map((a) => `<span class="pill">${esc(a.id)} · ${esc(a.city)} · ${esc(a.balance_display)}</span>`).join(" ")}</td></tr>`).join("")}</tbody></table>${d.errors.length ? `<div class="error">${esc(d.errors.join("; "))}</div>` : ""}</div>`; }
  if (S.tab === "accounts") { const d = await api("/api/accounts"); el.innerHTML = `<div class="panel tablewrap"><table><thead><tr><th>Conta</th><th>Titular</th><th>Região</th><th>Moeda</th><th>Saldo</th><th>Retido</th><th>Servida por</th></tr></thead><tbody>${d.accounts.map((a) => `<tr><td class="mono">${esc(a.id)}</td><td>${esc(a.holder)}</td><td>${esc(a.region)}</td><td>${esc(a.currency)}</td><td><b>${esc(a.balance_display)}</b></td><td>${esc(money(a.held_cents, a.currency))}</td><td class="mono">${esc(a.served_by)}</td></tr>`).join("")}</tbody></table></div>`; }
  if (S.tab === "tx") { const d = await api("/api/transactions"); el.innerHTML = `<div class="panel">${txRows(d.transactions, true)}</div>`; document.querySelectorAll("[data-tx]").forEach((r) => (r.onclick = () => openTx(r.dataset.tx))); }
  if (S.tab === "new") { el.innerHTML = `<div class="panel"><form class="form" id="newacc"><label>Região</label><select name="region">${Object.keys(REGION_NAME).map((r) => `<option value="${r}">${REGION_NAME[r]} (${CCY[r]})</option>`).join("")}</select><label>Titular</label><input name="holder" required minlength="2" /><label>Cidade</label><input name="city" required minlength="2" /><label>Tipo</label><select name="kind"><option value="customer">Cliente</option><option value="merchant">Comerciante</option></select><button class="primary" ${canWrite() ? "" : "disabled"}>Criar conta (replicada nos dois nós)</button></form></div>`;
    $("#newacc").onsubmit = async (e) => { e.preventDefault(); const f = new FormData(e.target); try { const d = await post("/api/accounts", Object.fromEntries(f)); toast(`Conta ${d.created.id} criada para ${f.get("holder")}`, "success"); } catch (er) { toast(er.message, "error"); } }; }
}

async function fxView() {
  const d = await api("/api/fx"); const cs = Object.keys(d.per_usd);
  setTimeout(() => document.querySelectorAll("[data-fx]").forEach((b) => (b.onclick = async () => { const c = b.dataset.fx; const v = $(`#fx-${c}`).value; try { await api(`/api/fx/${c}`, { method: "PUT", body: JSON.stringify({ per_usd: v }) }); toast(`Taxa ${c} actualizada`, "success"); loadPage(); } catch (e) { toast(e.message, "error"); } })), 0);
  return `<h1 class="hello">Câmbio</h1><div class="cols g2"><div class="panel"><h2>Taxas (unidades por 1 USD)</h2><table>${cs.map((c) => `<tr><td><b>${c}</b></td><td><input id="fx-${c}" value="${esc(d.per_usd[c])}" ${c === "USD" || !isAdmin() ? "disabled" : ""} style="height:34px"/></td><td>${c === "USD" ? "" : `<button class="tiny" data-fx="${c}" ${isAdmin() ? "" : "disabled"}>Guardar</button>`}</td></tr>`).join("")}</table><p class="muted">Conversão com Decimal (arredondamento bancário) no coordenador; o mesmo valor é debitado, convertido e creditado de forma atómica por 2PC.</p></div>
  <div class="panel"><h2>Taxas cruzadas</h2><table><tr><th></th>${cs.map((c) => `<th>${c}</th>`).join("")}</tr>${cs.map((a) => `<tr><td><b>${a}</b></td>${cs.map((b) => `<td>${esc(Number(d.cross[a][b]).toFixed(4))}</td>`).join("")}</tr>`).join("")}</table></div></div>`;
}
async function consistencyView() {
  setTimeout(() => { const b = $("#rec-run"); if (b) b.onclick = () => loadPage(); const r = $("#recover"); if (r) r.onclick = async () => { try { const d = await post("/api/admin/recover"); toast(`Recuperação: ${d.resumed.length} transacção(ões) retomadas`, "success"); loadPage(); } catch (e) { toast(e.message, "error"); } };
    const x = $("#reset"); if (x) x.onclick = async () => { if (!confirm("Repor saldos iniciais e apagar o histórico?")) return; try { await post("/api/admin/reset"); toast("Laboratório reposto", "success"); loadPage(); } catch (e) { toast(e.message, "error"); } }; }, 0);
  const d = await api("/api/reconcile");
  return `<h1 class="hello">Consistência e integridade</h1><div class="banner ${d.consistent ? "ok" : "bad"}">${d.consistent ? "✔ Nenhuma transacção perdida ou duplicada; réplicas idênticas e saldos = abertura + movimentos concluídos." : "✖ Inconsistência detectada (ver detalhe)."} ${d.pending_transactions ? `· ${d.pending_transactions} pendente(s)` : ""}</div>
  <p class="muted">Verificação feita agora (${esc(d.checked_at.slice(11, 19))}): ${d.committed_transactions} transacções concluídas · chaves de idempotência duplicadas: ${d.duplicate_idempotency_keys}.</p>
  <div class="cols g2">${d.regions.map((r) => `<div class="panel"><h3>${r.region} <span class="pill ${r.consistent ? "ok" : "bad"}">${r.consistent ? "consistente" : "divergente"}</span></h3><p class="muted">Nós comparados: ${esc(r.nodes_checked.join(", ") || "–")}${r.nodes_unreachable.length ? ` · inacessíveis: ${esc(r.nodes_unreachable.join(", "))}` : ""}</p>${r.ledger_mismatches.length || r.replica_divergence.length ? `<pre class="mono">${esc(JSON.stringify([r.ledger_mismatches, r.replica_divergence], null, 1))}</pre>` : ""}</div>`).join("")}</div>
  <div class="panel" style="margin-top:14px"><button class="ghost" id="rec-run">Verificar de novo</button> <button class="ghost" id="recover" ${isAdmin() ? "" : "disabled"}>Forçar recuperação de pendentes</button> <button class="ghost" id="reset" ${isAdmin() ? "" : "disabled"}>Repor laboratório</button></div>`;
}
async function legacyView() {
  let lg = { transfers: [] }, au = { files: [], dfs: {} };
  try { lg = await api("/api/legacy/transfers"); } catch (e) { lg.err = e.message; }
  try { au = await api("/api/audit"); } catch (e) { au.err = e.message; }
  setTimeout(() => document.querySelectorAll("[data-file]").forEach((b) => (b.onclick = async () => { const d = await api("/api/audit/file?name=" + encodeURIComponent(b.dataset.file)); $("#drawer").innerHTML = `<div class="drawer"><button class="ghost" id="cl">Fechar</button><h3>${esc(b.dataset.file)}</h3><pre class="mono">${esc(JSON.stringify(d.document, null, 2))}</pre></div>`; $("#cl").onclick = () => ($("#drawer").innerHTML = ""); })), 0);
  return `<h1 class="hello">Interoperabilidade e DFS</h1><div class="cols g2"><div class="panel"><h2>Banco legado (Java, mainframe simulado)</h2><p class="muted">Recebe XML (transferências) e JSON (pagamentos) por HTTPS, valida o SHA-256 e responde com ACK assinado. Lista abaixo em JSON.</p>${lg.err ? `<div class="error">${esc(lg.err)}</div>` : ""}<div class="tablewrap"><table><tr><th>Tx</th><th>De</th><th>Para</th><th>Montante</th><th>Moeda</th></tr>${(lg.transfers || []).slice(-30).reverse().map((t) => `<tr><td class="mono">${esc(t.txid.slice(3))}</td><td>${esc(t.from)}</td><td>${esc(t.to)}</td><td>${esc(money(t.amountCents, t.currency))}</td><td>${esc(t.currency)}</td></tr>`).join("")}</table></div></div>
  <div class="panel"><h2>Sistema de ficheiros distribuído</h2><p class="muted">${esc(au.dfs.label || "–")} · ${esc(au.dfs.path || "")} · gravável: ${au.dfs.writable ? "sim" : "não"}. Cada nó e o coordenador gravam auditoria JSON (<span class="mono">audit/</span>, <span class="mono">audit/nodes/</span>).</p>${au.err ? `<div class="error">${esc(au.err)}</div>` : ""}<ul class="tl">${au.files.slice(0, 40).map((f) => `<li><span class="mono"><a href="#" data-file="${esc(f.name)}" onclick="return false">${esc(f.name)}</a></span><time>${f.bytes} B</time></li>`).join("")}</ul></div></div>`;
}
async function securityView() {
  setTimeout(() => { const f = $("#sec-form"); if (f) f.onsubmit = async (e) => { e.preventDefault(); const p = { from_account: "EU-1001", to_account: "AM-2001", amount: f.amount.value }; const h = await sha256Hex(canonical(p)); const bad = f.tamper.checked ? h.replace(/^./, (c) => (c === "0" ? "1" : "0")) : h; try { const r = await post("/api/security/verify", { payload: p, sha256: bad }); $("#sec-out").innerHTML = `<div class="banner ${r.match ? "ok" : "bad"}">${r.match ? "Integridade confirmada" : "Integridade REJEITADA"}</div><p class="mono">cliente: ${esc(bad)}<br>servidor: ${esc(r.computed)}</p>`; } catch (er) { toast(er.message, "error"); } }; }, 0);
  const claims = JSON.parse(atob(S.token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")));
  return `<h1 class="hello">Segurança</h1><div class="cols g2"><div class="panel"><h2>Token JWT (HS256)</h2><p class="muted">Emitido pelo coordenador e validado de forma independente por cada nó com o segredo partilhado (validação distribuída). Expira em ${esc(new Date(claims.exp * 1000).toLocaleTimeString())}.</p><pre class="mono">${esc(JSON.stringify(claims, null, 1))}</pre></div>
  <div class="panel"><h2>Integridade SHA-256</h2><form id="sec-form" class="form"><label>Montante</label><input name="amount" value="25.00"/><label style="display:flex;gap:8px;align-items:center"><input type="checkbox" name="tamper" style="width:auto;height:auto"/> Adulterar o hash (simular ataque)</label><button class="primary">Verificar no servidor</button></form><div id="sec-out"></div>
  <p class="muted">Camadas: TLS em todas as ligações (nós, PostgreSQL com verify-full, legado) · JWT · SHA-256 em cada mensagem do cliente aos nós e do/para o legado · HMAC-SHA256 nas mensagens de replicação entre nós.</p></div></div>`;
}

/* ---------- demonstração guiada (acções reais via API) ---------- */
async function demoView() {
  setTimeout(() => { const b = $("#demo-go"); if (b) b.onclick = runDemo; const c = $("#demo-rec"); if (c) c.onclick = runRecovery; }, 0);
  return `<h1 class="hello">Demonstração guiada</h1><p class="muted">Executa os cenários obrigatórios com chamadas reais ao coordenador — sem terminal. Requer perfil administrador.</p>
  <div class="cols g2"><div class="panel"><h2>1 · Pagamentos durante a queda de um nó</h2><label>Região cujo líder vai cair</label><select id="demo-region">${Object.keys(REGION_NAME).map((r) => `<option value="${r}">${REGION_NAME[r]}</option>`).join("")}</select>
  <p class="muted">Dispara 12 pagamentos concorrentes que envolvem a região; a meio, o líder sofre <b>crash (kill -9)</b>. Mostra quantos foram concluídos, o nó substituto e a prova de consistência.</p><button class="primary" id="demo-go" ${isAdmin() ? "" : "disabled"}>Executar</button></div>
  <div class="panel"><h2>2 · Recuperação e sincronização</h2><p class="muted">Liga todos os nós que estejam desligados, aguarda a anti-entropia e verifica que as réplicas ficaram idênticas.</p><button class="primary" id="demo-rec" ${isAdmin() ? "" : "disabled"}>Recuperar nós</button></div></div><div class="panel" style="margin-top:14px"><h2>Progresso</h2><ul class="steps" id="demo-steps"><li>Pronto.</li></ul></div>`;
}
function step(txt, cls) { const ul = $("#demo-steps"); if (!ul) return null; const li = document.createElement("li"); li.className = cls || ""; li.innerHTML = txt; ul.appendChild(li); return li; }
async function runDemo() {
  if (S.demoBusy) return; S.demoBusy = true; $("#demo-steps").innerHTML = "";
  try {
    const region = $("#demo-region").value; const ov = await api("/api/overview"); const r = ov.regions.find((x) => x.region === region); const leader = r.leader;
    const peers = ov.regions.filter((x) => x.region !== region); const others = ["EU", "AM", "AF", "AS"].filter((x) => x !== region);
    const accts = (await api("/api/accounts")).accounts.filter((a) => a.kind === "customer"); const mine = accts.filter((a) => a.region === region), oth = accts.filter((a) => a.region !== region);
    step(`Líder actual de ${region}: <b>${leader}</b>. A lançar 12 pagamentos…`, "done");
    const jobs = []; let killed = false;
    for (let i = 0; i < 12; i++) jobs.push((async () => {
      if (i === 4 && !killed) { killed = true; await post(`/api/admin/nodes/${leader}/kill`); step(`💥 ${leader} terminado (kill -9) a meio dos pagamentos`, "err"); }
      const out = i % 2; const src = out ? mine[i % mine.length] : oth[i % oth.length], dst = out ? oth[(i + 1) % oth.length] : mine[(i + 1) % mine.length];
      const payload = { from_account: src.id, to_account: dst.id, amount: (5 + i).toFixed(2), purpose: "payment", reference: "demo-" + i, idempotency_key: uuid() };
      try { const d = await post("/api/transfers", { payload, sha256: await sha256Hex(canonical(payload)) }); return d.state; } catch (e) { return e.data && e.data.detail && e.data.detail.state ? e.data.detail.state : "ERRO"; }
    })());
    const res = await Promise.all(jobs); const c = res.filter((x) => x === "COMMITTED").length;
    step(`Resultado: ${c} concluídas, ${res.filter((x) => x === "ABORTED").length} recusadas, ${res.filter((x) => x === "COMMITTING").length} a concluir pela recuperação automática`, c ? "done" : "err");
    await sleep(2500); const o2 = await api("/api/overview"); const r2 = o2.regions.find((x) => x.region === region);
    step(`Nó substituto: <b>${r2.leader}</b> (época ${r2.epoch}) — ${leader} está ${r2.nodes.find((n) => n.id === leader).status}`, r2.leader !== leader ? "done" : "err");
    for (let i = 0; i < 20; i++) { const rc = await api("/api/reconcile"); if (rc.pending_transactions === 0) { step(rc.consistent ? "✔ Consistência: nenhuma transacção perdida nem duplicada" : "✖ Inconsistência", rc.consistent ? "done" : "err"); break; } await sleep(2000); }
    toast("Demonstração 1 concluída. Agora execute a recuperação do nó.", "success");
  } catch (e) { step(esc(e.message), "err"); } finally { S.demoBusy = false; }
}
async function runRecovery() {
  if (S.demoBusy) return; S.demoBusy = true; $("#demo-steps").innerHTML = "";
  try {
    const ov = await api("/api/overview"); const down = ov.regions.flatMap((r) => r.nodes).filter((n) => !["online", "syncing"].includes(n.status));
    if (!down.length) step("Todos os nós já estão activos.", "done");
    for (const n of down) { await post(`/api/admin/nodes/${n.id}/start`); if (n.fault && n.fault.mode !== "none") await post(`/api/admin/nodes/${n.id}/heal`); step(`A ligar ${n.id}…`, "run"); }
    for (let i = 0; i < 40; i++) { const o = await api("/api/overview"); const bad = o.regions.flatMap((r) => r.nodes).filter((n) => n.status !== "online"); if (!bad.length) break; await sleep(1500); }
    const o = await api("/api/overview"); for (const n of down) { const x = o.regions.flatMap((r) => r.nodes).find((y) => y.id === n.id); step(`${n.id}: ${x.status}, sync=${x.sync_state}, outbox=${x.outbox_pending}, ops replicadas=${x.total_synced_ops}`, x.status === "online" ? "done" : "err"); }
    const rc = await api("/api/reconcile"); step(rc.consistent ? "✔ Réplicas idênticas e saldos consistentes" : "✖ Divergência detectada", rc.consistent ? "done" : "err");
  } catch (e) { step(esc(e.message), "err"); } finally { S.demoBusy = false; }
}

render();
