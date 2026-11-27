export const SEVERITY = Object.freeze({ CRITICO: "CRÍTICO", ALTO: "ALTO", MEDIO: "MÉDIO", BAIXO: "BAIXO", INFO: "INFORMATIVO" });
export function severityFor(score) {
  if (score >= 85) return SEVERITY.CRITICO;
  if (score >= 65) return SEVERITY.ALTO;
  if (score >= 40) return SEVERITY.MEDIO;
  if (score >= 15) return SEVERITY.BAIXO;
  return SEVERITY.INFO;
}
export function scoreInvestigation(threats) {
  if (!threats.length) return { score: 0, level: SEVERITY.INFO, explanation: "Nenhum achado correlacionado." };
  // Combinação limitada: o maior achado pesa mais; achados adicionais agregam risco com retorno decrescente.
  const weights = threats.map(t => t.score).sort((a, b) => b - a);
  const score = Math.min(100, Math.round(weights[0] + weights.slice(1).reduce((sum, v, i) => sum + v * Math.pow(0.45, i + 1), 0) * 0.35));
  return { score, level: severityFor(score), explanation: "Maior achado + contribuição decrescente dos achados adicionais; limite de 100." };
}
export const RULE_WEIGHTS = Object.freeze({
  bruteForce: 35, suspiciousSuccess: 25, unknownAccount: 20,
  fileDestructive: 45, lateralMovement: 25, offHours: 12,
  timestampIntegrity: 20, sessionInconsistency: 18
});
