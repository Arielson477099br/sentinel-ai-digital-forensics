import { CONFIG } from "./config.js";
import { register, login, currentSession, logout, simulatedGoogleLogin, googleCredentialLogin } from "./auth.js";
import { dbPut, dbAll, dbDelete, dbClearAll, audit, exportBackup, importBackup, storageSummary, storageMode } from "./storage.js";
import { parseText, parseFiles } from "./ingestion.js";
import { analyzeEvents } from "./forensics-engine.js";
import { exportPdf } from "./report-pdf.js";
import { showToast, setMessage, showWorkspace, showLoggedOut, renderAnalysis, renderEvents, renderHistory, setCaseId, setStorageCount } from "./ui.js";

let activeCase = null;
let latestResult = null;
let session = currentSession();
const $ = s => document.querySelector(s);

const demoFailedLoginStart =
  new Date("2026-11-27T02:13:00-03:00").getTime();

const demo = [
  {
    timestamp: "2026-11-27T02:11:02-03:00",
    user: "svc-backup",
    host: "SRV-BACKUP-01",
    ip: "10.10.0.12",
    event: "login",
    status: "success",
    target: ""
  },

  ...Array.from({ length: 5 }, (_, i) => ({
    timestamp: new Date(
      demoFailedLoginStart + i * 35_000
    ).toISOString(),
    user: "admin",
    host: "WS-044",
    ip: "185.220.101.14",
    event: "login",
    status: "failed",
    target: ""
  })),

  {
    timestamp: "2026-11-27T02:16:20-03:00",
    user: "svc-unknown",
    host: "WS-044",
    ip: "185.220.101.14",
    event: "login",
    status: "success",
    target: ""
  },
  {
    timestamp: "2026-11-27T02:18:04-03:00",
    user: "svc-unknown",
    host: "FILE-02",
    ip: "185.220.101.14",
    event: "file_delete",
    status: "success",
    target: "/finance/fechamento.xlsx"
  },
  {
    timestamp: "2026-11-27T02:19:11-03:00",
    user: "svc-unknown",
    host: "FILE-02",
    ip: "185.220.101.14",
    event: "file_modify",
    status: "success",
    target: "/finance/relatorio.csv"
  },
  {
    timestamp: "2026-11-27T02:20:40-03:00",
    user: "svc-unknown",
    host: "DB-01",
    ip: "185.220.101.14",
    event: "session_end",
    status: "success",
    target: ""
  },
  {
    timestamp: "2026-11-27T02:22:15-03:00",
    user: "admin",
    host: "WS-044",
    ip: "10.10.0.21",
    event: "login",
    status: "failed",
    target: ""
  },    
  {
    timestamp: "2026-11-27T02:24:00-03:00",
    user: "svc-backup",
    host: "SRV-BACKUP-01",
    ip: "10.10.0.12",
    event: "backup_complete",
    status: "success",
    target: "/backup/nightly"
  }
];

function showAuth() { $("#auth-section").classList.remove("hidden"); $("#auth-section").scrollIntoView({behavior:"smooth"}); }
function switchAuth(tab) {
  document.querySelectorAll("[data-auth-tab]").forEach(b => b.classList.toggle("active", b.dataset.authTab === tab));
  $("#login-form").classList.toggle("hidden", tab !== "login");
  $("#register-form").classList.toggle("hidden", tab !== "register");
  $("#auth-message").textContent = "";
}
async function refreshStorage() { setStorageCount(await storageSummary()); $("#db-status").textContent = storageMode(); }
async function saveAnalysis(events, title = "Investigação importada") {
  if (!session) throw new Error("Acesse sua conta para salvar a investigação.");
  if (!events.length) throw new Error("Nenhum registro válido para analisar.");
  const caseId = activeCase?.id || crypto.randomUUID();
  const result = analyzeEvents(events);
  const investigation = { id: caseId, title, createdAt: activeCase?.createdAt || new Date().toISOString(), updatedAt: new Date().toISOString(), analystId: session.id, analyst: session.username, eventCount: result.stats.total, riskScore: result.risk.score, riskLevel: result.risk.level, summary: `${result.stats.threats} achados; ${result.risk.level}; score ${result.risk.score}/100` };
  activeCase = investigation; latestResult = result;
  // Substitui os resultados anteriores do mesmo caso para evitar duplicação em reanálises.
  for (const name of ["events", "threats"]) {
    for (const record of await dbAll(name)) if (record.investigationId === caseId) await dbDelete(name, record.id);
  }
  for (const event of result.events) await dbPut("events", { ...event, investigationId: caseId });
  for (const threat of result.threats) await dbPut("threats", { ...threat, investigationId: caseId });
  await dbPut("investigations", investigation);
  await audit("ANALISE_EXECUTADA", { caseId, eventCount: result.stats.total, threatCount: result.stats.threats, riskScore: result.risk.score });
  renderAnalysis(result); setCaseId(caseId);
  await refreshHistory(); await refreshStorage();
  showToast("Análise concluída e investigação salva.");
}
async function refreshHistory() {
  const cases = (await dbAll("investigations")).filter(c => c.analystId === session?.id);
  renderHistory(cases, openCase, deleteCase);
}

async function openCase(id) {
  const item = await dbAll("investigations")
    .then(all => all.find(c => c.id === id));

  if (!item) {
    return showToast("Investigação não encontrada.");
  }

  const events = (await dbAll("events"))
    .filter(e => e.investigationId === id);

  activeCase = item;
  latestResult = analyzeEvents(events);

  renderAnalysis(latestResult);
  setCaseId(id);

  showToast(
    `Investigação reaberta: ${events.length} eventos carregados.`
  );

  $("#metrics").scrollIntoView({
    behavior: "smooth",
    block: "start"
  });
}

async function deleteCase(id) {
  try {
    const investigations = await dbAll("investigations");
    const item = investigations.find(c => c.id === id);

    if (!item) {
      showToast("Investigação não encontrada.");
      return;
    }

    const confirmation = window.prompt(
      `Você está prestes a excluir "${item.title}".\n\n` +
      "Essa ação não pode ser desfeita.\n\n" +
      'Digite EXCLUIR para confirmar:'
    );

    if (confirmation !== "EXCLUIR") {
      showToast("Exclusão cancelada.");
      return;
    }

    for (const name of ["events", "threats"]) {
      const records = await dbAll(name);

      for (const record of records) {
        if (record.investigationId === id) {
          await dbDelete(name, record.id);
        }
      }
    }

    await dbDelete("investigations", id);

    await audit("INVESTIGACAO_EXCLUIDA", {
      caseId: id,
      title: item.title
    });

    if (activeCase?.id === id) {
      activeCase = null;
      latestResult = null;
      setCaseId(null);
    }

    await refreshHistory();
    await refreshStorage();

    showToast("Investigação excluída.");

  } catch (error) {
    console.error("Erro ao excluir investigação:", error);
    showToast(`Falha na exclusão: ${error.message}`);
  }
}

async function ingestFiles(files) {
  try {
    const events = await parseFiles(files);
    await saveAnalysis(events, `Importação: ${[...files].map(f=>f.name).join(", ").slice(0,80)}`);
    setMessage("#ingest-message", `${events.length} registros processados.`);
  } catch (error) { setMessage("#ingest-message", error.message, true); }
}
function download(name, content, type) {
  const url = URL.createObjectURL(new Blob([content], {type}));
  const a = document.createElement("a"); a.href = url; a.download = name; a.click(); URL.revokeObjectURL(url);
}
function initGoogle() {
  if (!CONFIG.GOOGLE_CLIENT_ID) return;
  const check = () => {
    if (!window.google?.accounts?.id) return setTimeout(check, 300);
    window.google.accounts.id.initialize({ client_id: CONFIG.GOOGLE_CLIENT_ID, callback: async response => {
      try { await googleCredentialLogin(response); } catch (e) { setMessage("#auth-message", e.message, true); }
    }});
    window.google.accounts.id.renderButton($("#google-button"), { theme:"outline", size:"large", width:340, text:"continue_with" });
  };
  check();
}
async function initialize() {
  $("#open-auth").addEventListener("click", showAuth);
  $("#hero-login").addEventListener("click", showAuth);
  $("#hero-demo").addEventListener("click", async () => {
    if (!session) { showAuth(); setMessage("#auth-message", "Entre ou crie uma conta para abrir a demonstração."); return; }
    await loadDemo();
    $("#workspace").scrollIntoView({behavior:"smooth"});
  });
  $("#nav-workspace").addEventListener("click", e => { e.preventDefault(); session ? $("#workspace").scrollIntoView({behavior:"smooth"}) : showAuth(); });
  document.querySelectorAll("[data-auth-tab]").forEach(b => b.addEventListener("click", () => switchAuth(b.dataset.authTab)));
  $("#login-form").addEventListener("submit", async e => {
    e.preventDefault(); const data = new FormData(e.currentTarget);
    try { session = await login(data.get("identity"), data.get("password")); showWorkspace(session); await refreshHistory(); await refreshStorage(); setMessage("#auth-message","Login realizado."); }
    catch (err) { setMessage("#auth-message",err.message,true); }
  });
  $("#register-form").addEventListener("submit", async e => {
    e.preventDefault(); const data = new FormData(e.currentTarget);
    try { session = await register({username:data.get("username"),email:data.get("email"),password:data.get("password")}); showWorkspace(session); await refreshHistory(); await refreshStorage(); setMessage("#auth-message","Conta criada com sucesso."); }
    catch (err) { setMessage("#auth-message",err.message,true); }
  });
  $("#google-sim").addEventListener("click", async () => {
    try { session = await simulatedGoogleLogin(); showWorkspace(session); await refreshHistory(); await refreshStorage(); showToast("Sessão Google simulada — não verificada por Google."); }
    catch(e) { setMessage("#auth-message",e.message,true); }
  });
  $("#logout").addEventListener("click", async () => { await logout(); session = null; showLoggedOut(); showToast("Sessão encerrada."); });
  $("#file-input").addEventListener("change", e => { if (e.target.files.length) ingestFiles(e.target.files); e.target.value=""; });
  const dz = $("#dropzone");
  ["dragenter","dragover"].forEach(type => dz.addEventListener(type,e=>{e.preventDefault();dz.classList.add("dragging")}));
  ["dragleave","drop"].forEach(type => dz.addEventListener(type,e=>{e.preventDefault();dz.classList.remove("dragging")}));
  dz.addEventListener("drop", e => { if (e.dataTransfer.files.length) ingestFiles(e.dataTransfer.files); });
  $("#parse-paste").addEventListener("click", async () => {
    try { const events = parseText($("#raw-input").value); await saveAnalysis(events,"Registros colados"); setMessage("#ingest-message",`${events.length} registros analisados.`); }
    catch(e) { setMessage("#ingest-message",e.message,true); }
  });
  $("#clear-paste").addEventListener("click",()=>$("#raw-input").value="");
  $("#load-demo").addEventListener("click",loadDemo);
  $("#reanalyze").addEventListener("click",async()=>{if(!latestResult)return showToast("Nenhuma evidência carregada.");const raw=latestResult.events.map(({severity,riskScore,...e})=>e);await saveAnalysis(raw,activeCase?.title||"Reanálise");});
  $("#event-search").addEventListener("input",()=>latestResult&&renderEvents(latestResult.events));
  $("#severity-filter").addEventListener("change",()=>latestResult&&renderEvents(latestResult.events));
  $("#export-pdf").addEventListener("click",()=>{if(!activeCase||!latestResult)return showToast("Nenhuma investigação ativa.");try{exportPdf(activeCase,latestResult,session);}catch(e){showToast(e.message);}});
  $("#export-backup").addEventListener("click",async()=>download("sentinel-backup.json",JSON.stringify(await exportBackup(),null,2),"application/json"));
  $("#backup-input").addEventListener("change",async e=>{try{const file=e.target.files[0];if(!file)return;await importBackup(JSON.parse(await file.text()));await refreshHistory();await refreshStorage();showToast("Backup importado.");}catch(err){showToast(`Falha no backup: ${err.message}`);}e.target.value="";});
  $("#clear-data").addEventListener("click",async()=>{if(!confirm("Isso apagará usuários, investigações, eventos, achados e auditoria deste navegador. Continuar?"))return;await logout();await dbClearAll();session=null;activeCase=null;latestResult=null;showLoggedOut();setCaseId(null);await refreshStorage();await refreshHistory();showToast("Dados locais apagados.");});
  initGoogle();
  try { await refreshStorage(); } catch(e) { $("#db-status").textContent="Banco indisponível"; showToast(e.message); }
  if (session) { showWorkspace(session); await refreshHistory(); }
}
async function loadDemo() {
  if (!session) { showAuth(); return; }
  const events = parseText(JSON.stringify(demo));
  await saveAnalysis(events,"Incidente da Madrugada — Caso Simulado");
}
initialize().catch(error => showToast(`Falha ao iniciar: ${error.message}`));
