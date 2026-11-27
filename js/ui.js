const $ = selector => document.querySelector(selector);
export function showToast(message) {
  const toast = $("#toast");
  toast.textContent = message;
  toast.classList.add("show");
  setTimeout(() => toast.classList.remove("show"), 3200);
}
export function setMessage(selector, message, error = false) {
  const el = $(selector); el.textContent = message; el.style.color = error ? "#ef9999" : "#8ed2ad";
}
export function showWorkspace(session) {
  $("#auth-section").classList.add("hidden");
  $("#workspace").classList.remove("hidden");
  $("#logout").classList.remove("hidden");
  $("#open-auth").classList.add("hidden");
  $("#analyst-label").textContent = `Analista: ${session.username} · ${session.email}`;
  $("#workspace").scrollIntoView({ behavior: "smooth" });
}
export function showLoggedOut() {
  $("#workspace").classList.add("hidden");
  $("#logout").classList.add("hidden");
  $("#open-auth").classList.remove("hidden");
}
export function renderAnalysis(result) {
  const { stats, risk, threats, events } = result;
  $("#metric-events").textContent = stats.total;
  $("#metric-threats").textContent = stats.threats;
  $("#metric-entities").textContent = stats.suspiciousEntities;
  $("#metric-files").textContent = stats.affectedFiles;
  $("#metric-score").innerHTML = `${risk.score}<span>/100</span>`;
  $("#metric-level").textContent = risk.level;
  $("#peak-hour").textContent = `Pico de atividade: ${stats.peakHour}`;
  $("#threat-count").textContent = `${threats.length} achados`;
  const levels = ["CRÍTICO", "ALTO", "MÉDIO", "BAIXO", "INFORMATIVO"];
  $("#risk-bars").innerHTML = levels.map(level => {
    const count = stats.bySeverity[level] || 0;
    const pct = threats.length ? count / threats.length * 100 : 0;
    return `<div class="risk-line"><span>${level}</span><div class="bar-track"><div class="bar-fill ${level === "CRÍTICO" ? "critical" : level === "ALTO" ? "high" : level === "MÉDIO" ? "medium" : "low"}" style="width:${pct}%"></div></div><b>${count}</b></div>`;
  }).join("");
  $("#threat-list").innerHTML = threats.length ? threats.map(t => `<article class="threat"><div class="threat-top"><h4>${escapeHtml(t.title)}</h4><span class="severity ${t.severity}">${t.severity}</span></div><p>${escapeHtml(t.reason)}</p><p><strong>Score:</strong> ${t.score}/100 · <strong>Primeira ocorrência:</strong> ${t.firstSeen ? new Date(t.firstSeen).toLocaleString("pt-BR") : "Sem data"}</p><p><strong>Recomendação:</strong> ${escapeHtml(t.recommendation)}</p><div class="evidence">Evidências vinculadas: ${t.eventIds.length} · ${escapeHtml(t.entities.join(", "))}</div></article>`).join("") : `<div class="empty">Nenhum achado identificado pelas regras atuais.</div>`;
  renderEvents(events);
}
export function renderEvents(events) {
  const search = $("#event-search").value.toLowerCase();
  const severity = $("#severity-filter").value;
  const filtered = events.filter(e => [e.actor,e.ip,e.host,e.eventType,e.target].join(" ").toLowerCase().includes(search) && (severity === "TODOS" || e.severity === severity));
  $("#event-table").innerHTML = filtered.length ? filtered.map(e => `<tr><td>${e.timestamp ? new Date(e.timestamp).toLocaleString("pt-BR") : "Inválido / ausente"}</td><td><span class="severity ${e.severity}">${e.severity}</span></td><td>${escapeHtml(e.eventType)}</td><td>${escapeHtml(e.actor)}</td><td>${escapeHtml([e.ip,e.host].filter(Boolean).join(" / "))}</td><td>${escapeHtml(e.target || "—")}</td></tr>`).join("") : `<tr><td colspan="6" class="empty">Nenhum evento corresponde ao filtro.</td></tr>`;
}
export function renderHistory(items, onOpen, onDelete) {
  $("#history-list").innerHTML = items.length ? items.sort((a,b) => b.createdAt.localeCompare(a.createdAt)).map(item => `<div class="history-item"><div><strong>${escapeHtml(item.title)}</strong><small>${item.id.slice(0,8)} · ${new Date(item.createdAt).toLocaleString("pt-BR")} · ${item.eventCount} eventos · ${item.riskLevel}</small></div><div><button class="btn btn-secondary" data-open="${item.id}">Abrir</button> <button class="btn btn-quiet" data-delete="${item.id}">Excluir</button></div></div>`).join("") : `<p class="empty">Nenhuma investigação salva.</p>`;
  $("#history-list").querySelectorAll("[data-open]").forEach(b => b.addEventListener("click", () => onOpen(b.dataset.open)));
  $("#history-list").querySelectorAll("[data-delete]").forEach(b => b.addEventListener("click", () => onDelete(b.dataset.delete)));
}
export function setCaseId(id) { $("#case-id").textContent = id ? `CASO ${id.slice(0,8).toUpperCase()}` : "Nenhum caso ativo"; }
export function setStorageCount(counts) { $("#storage-count").textContent = `Registros locais — usuários: ${counts.users}, casos: ${counts.investigations}, eventos: ${counts.events}, achados: ${counts.threats}, auditoria: ${counts.audit_logs}`; }
export function escapeHtml(value) { return String(value ?? "").replace(/[&<>"']/g, c => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[c])); }
