import { dbAll, dbPut, audit } from "./storage.js";

const SESSION_KEY = "sentinel.session.v1";
const encoder = new TextEncoder();
function randomSalt() {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return [...bytes].map(v => v.toString(16).padStart(2, "0")).join("");
}
async function derive(password, salt) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: encoder.encode(salt), iterations: 210000, hash: "SHA-256" }, key, 256);
  return [...new Uint8Array(bits)].map(v => v.toString(16).padStart(2, "0")).join("");
}
function validPassword(password) {
  return password.length >= 10 && /[A-Za-z]/.test(password) && /\d/.test(password);
}
export async function register({ username, email, password }) {
  username = username.trim().toLowerCase();
  email = email.trim().toLowerCase();
  if (!/^[a-z0-9._-]{3,24}$/.test(username)) throw new Error("Nome de usuário inválido.");
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new Error("Informe um e-mail válido.");
  if (!validPassword(password)) throw new Error("A senha precisa ter 10 caracteres, letras e números.");
  const users = await dbAll("users");
  if (users.some(u => u.username === username || u.email === email)) throw new Error("E-mail ou nome de usuário já cadastrado.");
  const salt = randomSalt();
  const user = { id: crypto.randomUUID(), username, email, salt, passwordHash: await derive(password, salt), createdAt: new Date().toISOString(), provider: "local" };
  await dbPut("users", user);
  await audit("USUARIO_CADASTRADO", { userId: user.id, username });
  return createSession(user);
}
export async function login(identity, password) {
  const normalized = identity.trim().toLowerCase();
  const users = await dbAll("users");
  const user = users.find(u => u.email === normalized || u.username === normalized);
  if (!user || user.passwordHash !== await derive(password, user.salt)) throw new Error("Credenciais inválidas.");
  await audit("LOGIN_LOCAL", { userId: user.id });
  return createSession(user);
}
function createSession(user) {
  const session = { id: user.id, username: user.username, email: user.email, provider: user.provider, createdAt: new Date().toISOString() };
  localStorage.setItem(SESSION_KEY, JSON.stringify(session));
  return session;
}
export function currentSession() {
  try { return JSON.parse(localStorage.getItem(SESSION_KEY) || "null"); } catch { return null; }
}
export async function logout() {
  const session = currentSession();
  localStorage.removeItem(SESSION_KEY);
  if (session) await audit("LOGOUT", { userId: session.id });
}
export async function googleCredentialLogin(response) {
  if (!response?.credential) throw new Error("Credencial Google ausente.");
  // A validação criptográfica do ID token deve ocorrer no backend em produção.
  // O cliente apenas identifica a presença de uma resposta GIS; não confia nela como prova de identidade.
  throw new Error("Google GIS recebeu uma credencial, mas a validação segura exige backend. Configure a rota de verificação antes de habilitar login real.");
}
export async function simulatedGoogleLogin() {
  const users = await dbAll("users");
  let user = users.find(u => u.provider === "google-demo");
  if (!user) {
    user = { id: crypto.randomUUID(), username: "google-demo", email: "demonstracao.google@local.invalid", provider: "google-demo", createdAt: new Date().toISOString() };
    await dbPut("users", user);
  }
  await audit("LOGIN_GOOGLE_SIMULADO", { userId: user.id });
  return createSession(user);
}
