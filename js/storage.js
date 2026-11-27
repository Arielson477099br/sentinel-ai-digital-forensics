import { CONFIG } from "./config.js";

const STORE_NAMES = ["users", "investigations", "events", "threats", "audit_logs"];
let dbPromise;
let fallbackMode = false;
const fallbackKey = name => `sentinel.fallback.${name}`;
function fallbackRead(name) { try { return JSON.parse(localStorage.getItem(fallbackKey(name)) || "[]"); } catch { return []; } }
function fallbackWrite(name, records) { localStorage.setItem(fallbackKey(name), JSON.stringify(records)); }
export function storageMode() { return fallbackMode ? "localStorage (fallback)" : "IndexedDB"; }

function requestResult(request) {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error("Falha no IndexedDB."));
  });
}
function transactionDone(tx) {
  return new Promise((resolve, reject) => {
    tx.oncomplete = resolve;
    tx.onerror = () => reject(tx.error || new Error("Falha na transação."));
    tx.onabort = () => reject(tx.error || new Error("Transação cancelada."));
  });
}
export async function openDatabase() {
  if (!("indexedDB" in window)) { fallbackMode = true; return null; }
  if (!dbPromise) dbPromise = new Promise((resolve, reject) => {
    const request = indexedDB.open(CONFIG.DB_NAME, CONFIG.DB_VERSION);
    request.onupgradeneeded = () => {
      const db = request.result;
      for (const name of STORE_NAMES) {
        if (!db.objectStoreNames.contains(name)) {
          const store = db.createObjectStore(name, { keyPath: "id" });
          if (name === "events" || name === "threats") store.createIndex("investigationId", "investigationId", { unique: false });
          if (name === "users") store.createIndex("email", "email", { unique: true });
          if (name === "users") store.createIndex("username", "username", { unique: true });
        }
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  }).catch(() => { fallbackMode = true; return null; });
  return dbPromise;
}
export async function dbPut(storeName, value) {
  const db = await openDatabase();
  if (!db) { const rows = fallbackRead(storeName); const i = rows.findIndex(r => r.id === value.id); if (i >= 0) rows[i] = value; else rows.push(value); fallbackWrite(storeName, rows); return value; }
  const tx = db.transaction(storeName, "readwrite");
  tx.objectStore(storeName).put(value);
  await transactionDone(tx);
  return value;
}
export async function dbGet(storeName, id) {
  const db = await openDatabase();
  if (!db) return fallbackRead(storeName).find(r => r.id === id) || undefined;
  return requestResult(db.transaction(storeName, "readonly").objectStore(storeName).get(id));
}
export async function dbAll(storeName) {
  const db = await openDatabase();
  if (!db) return fallbackRead(storeName);
  return requestResult(db.transaction(storeName, "readonly").objectStore(storeName).getAll());
}
export async function dbDelete(storeName, id) {
  const db = await openDatabase();
  if (!db) { fallbackWrite(storeName, fallbackRead(storeName).filter(r => r.id !== id)); return; }
  const tx = db.transaction(storeName, "readwrite");
  tx.objectStore(storeName).delete(id);
  await transactionDone(tx);
}
export async function dbClearAll() {
  const db = await openDatabase();
  if (!db) { for (const name of STORE_NAMES) localStorage.removeItem(fallbackKey(name)); return; }
  const tx = db.transaction(STORE_NAMES, "readwrite");
  for (const name of STORE_NAMES) tx.objectStore(name).clear();
  await transactionDone(tx);
}
export async function audit(action, details = {}) {
  const record = { id: crypto.randomUUID(), action, details, at: new Date().toISOString() };
  record.hash = await sha256(JSON.stringify(record));
  return dbPut("audit_logs", record);
}
export async function sha256(value) {
  const bytes = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, "0")).join("");
}
export async function exportBackup() {
  const backup = { product: "SENTINEL AI – DIGITAL FORENSICS", version: CONFIG.DB_VERSION, exportedAt: new Date().toISOString(), stores: {} };
  for (const name of STORE_NAMES) backup.stores[name] = await dbAll(name);
  return backup;
}
export async function importBackup(data) {
  if (!data || data.product !== "SENTINEL AI – DIGITAL FORENSICS" || !data.stores) throw new Error("Arquivo de backup incompatível.");
  for (const name of STORE_NAMES) {
    if (!Array.isArray(data.stores[name])) throw new Error(`Estrutura inválida: ${name}.`);
  }
  for (const name of STORE_NAMES) for (const record of data.stores[name]) {
    if (!record || typeof record.id !== "string") throw new Error(`Registro inválido em ${name}.`);
  }
  const db = await openDatabase();
  if (!db) { for (const name of STORE_NAMES) fallbackWrite(name, data.stores[name]); await audit("BACKUP_IMPORTADO", { exportedAt: data.exportedAt }); return; }
  const tx = db.transaction(STORE_NAMES, "readwrite");
  for (const name of STORE_NAMES) {
    const store = tx.objectStore(name);
    for (const record of data.stores[name]) store.put(record);
  }
  await transactionDone(tx);
  await audit("BACKUP_IMPORTADO", { exportedAt: data.exportedAt });
}
export async function storageSummary() {
  const counts = {};
  for (const name of STORE_NAMES) counts[name] = (await dbAll(name)).length;
  return counts;
}
