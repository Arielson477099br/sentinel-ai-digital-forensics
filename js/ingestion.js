const DATE_RE = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}/;
function parseDate(value) {
  if (!value) return null;
  const normalized = String(value).trim().replace(" ", "T");
  const ms = Date.parse(normalized);
  return Number.isFinite(ms) ? new Date(ms).toISOString() : null;
}
function parseKeyValue(line) {
  const out = {};
  const re = /([\w.-]+)=("[^"]*"|'[^']*'|[^\s,]+)/g;
  let match;
  while ((match = re.exec(line))) out[match[1].toLowerCase()] = match[2].replace(/^["']|["']$/g, "");
  return out;
}
function normalize(row, rawLine, index) {
  const get = (...keys) => {
    for (const key of keys) if (row[key] !== undefined && row[key] !== "") return row[key];
    return "";
  };
  const timestampRaw = get("timestamp", "time", "datetime", "date", "@timestamp");
  const timestamp = parseDate(timestampRaw);
  const eventType = String(get("event_type", "event", "action", "type", "operation") || "unknown").toLowerCase();
  const status = String(get("status", "result", "outcome") || "").toLowerCase();
  return {
    id: crypto.randomUUID(), index, timestamp, timestampRaw: String(timestampRaw || ""),
    actor: String(get("actor", "user", "username", "account", "subject") || "desconhecido"),
    ip: String(get("ip", "source_ip", "src_ip", "remote_addr", "client_ip") || ""),
    host: String(get("host", "hostname", "computer", "device") || ""),
    eventType, status,
    target: String(get("target", "file", "path", "resource", "object") || ""),
    rawLine, fields: row, parseValid: Boolean(timestamp)
  };
}
function parseCsv(text) {
  const lines = text.split(/\r?\n/).filter(line => line.trim());
  if (lines.length < 2) return [];
  const headers = lines.shift().split(",").map(h => h.trim().toLowerCase().replace(/^"|"$/g, ""));
  return lines.map(line => {
    const values = line.match(/("(?:[^"]|"")*"|[^,]*)(,|$)/g) || [];
    const cells = values.map(v => v.replace(/,$/, "").replace(/^"|"$/g, "").replace(/""/g, '"'));
    return Object.fromEntries(headers.map((h, i) => [h, cells[i] ?? ""]));
  });
}
export function parseText(text, filename = "texto-colado") {
  const trimmed = text.trim();
  if (!trimmed) return [];
  let rows = [];
  if (filename.toLowerCase().endsWith(".json") || trimmed.startsWith("[") || trimmed.startsWith("{")) {
    const parsed = JSON.parse(trimmed);
    rows = Array.isArray(parsed) ? parsed : (Array.isArray(parsed.events) ? parsed.events : [parsed]);
  } else if (filename.toLowerCase().endsWith(".csv") || (trimmed.split(/\r?\n/)[0] || "").includes(",")) {
    rows = parseCsv(trimmed);
  } else {
    rows = trimmed.split(/\r?\n/).filter(Boolean).map(line => {
      const kv = parseKeyValue(line);
      if (!Object.keys(kv).length) {
        const dateMatch = line.match(/\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?/);
        return { timestamp: dateMatch?.[0] || "", event: "unparsed", raw: line };
      }
      if (!kv.timestamp && DATE_RE.test(line)) kv.timestamp = line.match(DATE_RE)[0];
      return kv;
    });
  }
  return rows.map((row, i) => normalize(row || {}, typeof row === "string" ? row : JSON.stringify(row), i));
}
export async function parseFiles(fileList) {
  const output = [];
  for (const file of fileList) {
    if (file.size > 5 * 1024 * 1024) throw new Error(`${file.name}: limite de 5 MB excedido.`);
    const text = await file.text();
    output.push(...parseText(text, file.name));
  }
  return output;
}
