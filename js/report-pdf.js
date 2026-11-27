export function exportPdf(investigation, result, analyst) {
  const lines = [
    "SENTINEL AI – DIGITAL FORENSICS",
    "RELATÓRIO DE TRIAGEM FORENSE DIGITAL",
    "",
    `Caso: ${investigation.id}`,
    `Analista: ${analyst?.username || "Não identificado"}`,
    `Criado em: ${new Date(investigation.createdAt).toLocaleString("pt-BR")}`,
    `Analisado em: ${new Date(result.analyzedAt).toLocaleString("pt-BR")}`,
    "",
    "1. RESUMO EXECUTIVO",
    `Eventos analisados: ${result.stats.total}`,
    `Achados correlacionados: ${result.stats.threats}`,
    `Score geral: ${result.risk.score}/100 — ${result.risk.level}`,
    `Justificativa: ${result.risk.explanation}`,
    `Entidades suspeitas: ${result.stats.suspiciousEntities}`,
    `Arquivos afetados: ${result.stats.affectedFiles}`,
    `Pico de atividade: ${result.stats.peakHour}`,
    "",
    "2. ACHADOS E RECOMENDAÇÕES",
    ...(result.threats.length ? result.threats.flatMap((t, i) => [
      `${i + 1}. [${t.severity} | ${t.score}/100] ${t.title}`,
      `Evidência: ${t.reason}`,
      `Entidades: ${t.entities.join(", ") || "Não identificadas"}`,
      `Primeira ocorrência: ${t.firstSeen ? new Date(t.firstSeen).toLocaleString("pt-BR") : "Sem timestamp válido"}`,
      `Recomendação: ${t.recommendation}`, ""
    ]) : ["Nenhum achado correlacionado."]),
    "3. CRONOLOGIA CRÍTICA",
    ...result.events.filter(e => e.riskScore >= 40).slice(0, 80).map(e => `${e.timestamp || "SEM DATA"} | ${e.severity} | ${e.eventType} | ${e.actor} | ${e.ip} | ${e.target}`),
    "",
    "4. LIMITAÇÕES",
    "Este documento registra resultados de triagem automatizada sobre os dados fornecidos. Não constitui prova isolada de autoria, comprometimento, exfiltração ou causa raiz. Validar fontes, timezone, integridade e cadeia de custódia."
  ];
  const content = lines.join("\n");
  // jsPDF é opcional; fallback usa impressão do navegador com destino PDF.
  if (window.jspdf?.jsPDF) {
    const doc = new window.jspdf.jsPDF({ unit: "mm", format: "a4" });
    const wrapped = doc.splitTextToSize(content, 180);
    let y = 15;
    for (const line of wrapped) {
      if (y > 280) { doc.addPage(); y = 15; }
      doc.text(line, 15, y);
      y += 5;
    }
    doc.save(`sentinel-${investigation.id}.pdf`);
  } else {
    const win = window.open("", "_blank");
    if (!win) throw new Error("Pop-up bloqueado. Permita pop-ups para gerar o relatório.");
    win.document.write(`<html lang="pt-BR"><head><title>Relatório SENTINEL</title><style>body{font:12px Arial;color:#111;margin:25mm;white-space:pre-wrap}h1{font-size:18px}</style></head><body><h1>SENTINEL AI – DIGITAL FORENSICS</h1><pre>${escapeHtml(content)}</pre><script>window.onload=()=>window.print()<\/script></body></html>`);
    win.document.close();
  }
}
function escapeHtml(value) {
  return value.replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
