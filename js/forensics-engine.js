import { CONFIG } from "./config.js";
import { RULE_WEIGHTS, severityFor, scoreInvestigation } from "./risk-engine.js";

const minute = 60000;
const eventTime = e => e.timestamp ? new Date(e.timestamp).getTime() : NaN;
function makeThreat(type, title, score, events, reason, recommendation) {
  return { id: crypto.randomUUID(), type, title, score: Math.min(100, score), severity: severityFor(Math.min(100, score)), eventIds: events.map(e => e.id), firstSeen: events.map(e => e.timestamp).filter(Boolean).sort()[0] || null, entities: [...new Set(events.flatMap(e => [e.actor, e.ip, e.host].filter(Boolean)))], reason, recommendation };
}
export function analyzeEvents(events) {
  const sorted = [...events].sort((a, b) => (eventTime(a) || 0) - (eventTime(b) || 0));
  const threats = [];
  const failed = sorted.filter(e => /fail|denied|invalid|failure/.test(`${e.status} ${e.eventType}`));
  const groups = new Map();
  for (const e of failed) {
    const key = `${e.actor}|${e.ip}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(e);
  }
  for (const group of groups.values()) {
    for (let i = 0; i < group.length; i++) {
      const window = group.filter(e => Math.abs(eventTime(e) - eventTime(group[i])) <= CONFIG.BRUTE_FORCE_WINDOW_MIN * minute);
      if (window.length >= CONFIG.BRUTE_FORCE_THRESHOLD) {
        threats.push(makeThreat("BRUTE_FORCE", "Possível força bruta / tentativas repetidas", RULE_WEIGHTS.bruteForce + Math.min(30, window.length * 3), window, `${window.length} tentativas malsucedidas em até ${CONFIG.BRUTE_FORCE_WINDOW_MIN} minutos para a mesma combinação de usuário e origem.`, "Validar a origem, revisar autenticações correlatas e aplicar controles de acesso conforme o procedimento de resposta."));
        break;
      }
    }
  }
  const unknown = sorted.filter(e => e.actor && !CONFIG.KNOWN_USERS.includes(e.actor.toLowerCase()) && e.actor.toLowerCase() !== "desconhecido" && /login|auth|account|user|session/.test(e.eventType));
  if (unknown.length) threats.push(makeThreat("UNKNOWN_ACCOUNT", "Conta não reconhecida nos registros de referência", RULE_WEIGHTS.unknownAccount + Math.min(25, unknown.length * 5), unknown, `${new Set(unknown.map(e => e.actor)).size} identidade(s) não constam na lista local de referência. A lista é configurável e não representa inventário corporativo autoritativo.`, "Conferir diretório corporativo, proprietário da conta, origem e justificativa operacional."));
  const destructive = sorted.filter(e => /delete|remove|unlink|truncate|overwrite|modify|write|rename/.test(e.eventType) && e.target);
  if (destructive.length) threats.push(makeThreat("FILE_ACTIVITY", "Alteração ou remoção de arquivos", RULE_WEIGHTS.fileDestructive + Math.min(35, destructive.length * 4), destructive, `${destructive.length} operação(ões) de alteração ou remoção de arquivos foram encontradas. O log, isoladamente, não comprova perda ou exfiltração.`, "Preservar cópias originais, comparar hashes e metadados com backups e validar autorização da operação."));
  const offHours = sorted.filter(e => {
    if (!e.timestamp) return false;
    const hour = new Date(e.timestamp).getHours();
    return hour < CONFIG.BUSINESS_HOURS[0] || hour >= CONFIG.BUSINESS_HOURS[1];
  });
  if (offHours.length >= 2) threats.push(makeThreat("OFF_HOURS", "Atividade fora do horário de referência", RULE_WEIGHTS.offHours + Math.min(25, offHours.length * 2), offHours, `${offHours.length} eventos ocorreram fora da janela local de referência (${CONFIG.BUSINESS_HOURS[0]}h–${CONFIG.BUSINESS_HOURS[1]}h).`, "Comparar com escala, tarefas agendadas, fusos dos equipamentos e janela de manutenção."));
  const hostsByActor = new Map();
  for (const e of sorted) if (e.actor && e.host) {
    if (!hostsByActor.has(e.actor)) hostsByActor.set(e.actor, new Set());
    hostsByActor.get(e.actor).add(e.host);
  }
  const lateralActors = [...hostsByActor].filter(([, hosts]) => hosts.size >= 3).map(([actor]) => actor);
  if (lateralActors.length) {
    const related = sorted.filter(e => lateralActors.includes(e.actor) && e.host);
    threats.push(makeThreat("HOST_SPREAD", "Atividade distribuída entre múltiplos hosts", RULE_WEIGHTS.lateralMovement, related, `Ator(es) associado(s) a três ou mais hosts: ${lateralActors.join(", ")}. Isso pode ser atividade administrativa legítima.`, "Correlacionar com inventário, ferramenta de gestão remota, tickets e autenticações dos hosts."));
  }
  const invalid = sorted.filter(e => !e.parseValid || !e.timestamp || eventTime(e) > Date.now() + 5 * minute);
  if (invalid.length) threats.push(makeThreat("TIMESTAMP_INTEGRITY", "Inconsistência de timestamp ou registro", RULE_WEIGHTS.timestampIntegrity + Math.min(25, invalid.length * 4), invalid, `${invalid.length} evento(s) possuem data inválida, ausente ou mais de cinco minutos no futuro.`, "Verificar relógio dos sistemas, timezone, parser e integridade dos arquivos de origem."));
  const sessions = new Map();
  for (const e of sorted) {
    const key = `${e.actor}|${e.host}`;
    if (/logout|session_end/.test(e.eventType)) {
      if (!sessions.has(key)) sessions.set(key, []);
      sessions.get(key).push(e);
    }
  }
  const orphan = sorted.filter(e => /logout|session_end/.test(e.eventType) && !sorted.some(x => x.actor === e.actor && x.host === e.host && /login|session_start/.test(x.eventType) && eventTime(x) <= eventTime(e)));
  if (orphan.length) threats.push(makeThreat("SESSION_GAP", "Encerramento sem abertura de sessão correspondente", RULE_WEIGHTS.sessionInconsistency, orphan, `${orphan.length} encerramento(s) não possuem abertura anterior correspondente no conjunto importado.`, "Obter logs complementares de autenticação e validar retenção e cobertura do coletor."));
  const risk = scoreInvestigation(threats);
  const hours = new Map();
  for (const e of sorted) if (e.timestamp) {
    const h = `${new Date(e.timestamp).getHours().toString().padStart(2, "0")}:00`;
    hours.set(h, (hours.get(h) || 0) + 1);
  }
  const peak = [...hours].sort((a, b) => b[1] - a[1])[0] || null;
  const stats = {
    total: sorted.length, threats: threats.length,
    unknownUsers: new Set(unknown.map(e => e.actor)).size,
    suspiciousEntities: new Set(threats.flatMap(t => t.entities)).size,
    affectedFiles: new Set(destructive.map(e => e.target)).size,
    bySeverity: Object.fromEntries(["CRÍTICO", "ALTO", "MÉDIO", "BAIXO", "INFORMATIVO"].map(s => [s, threats.filter(t => t.severity === s).length])),
    peakHour: peak ? `${peak[0]} (${peak[1]} eventos)` : "—",
    byType: Object.fromEntries([...new Set(sorted.map(e => e.eventType))].map(type => [type, sorted.filter(e => e.eventType === type).length]))
  };
  const eventRisk = sorted.map(e => {
    const linked = threats.filter(t => t.eventIds.includes(e.id));
    const max = linked.reduce((v, t) => Math.max(v, t.score), 0);
    return { ...e, severity: severityFor(max), riskScore: max };
  });
  return { events: eventRisk, threats, risk, stats, analyzedAt: new Date().toISOString() };
}
