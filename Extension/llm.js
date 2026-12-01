// Conexión con Ollama (en tu propio ordenador).
import { ORDEN } from "./scanner.js";

export const OLLAMA_HOST = "http://localhost:11434";
const CHUNK_LINES = 150;

const SYSTEM =
  "Eres un auditor de seguridad de código. Analiza el código que se te da (cada línea empieza con su número) " +
  "y busca vulnerabilidades reales: inyección SQL o de comandos, uso de funciones inseguras (eval, exec, pickle, " +
  "shell=True), hashes débiles para contraseñas (md5, sha1), falta de validación de entrada, TLS desactivado, CORS " +
  "abierto, permisos excesivos de base de datos y errores que revelan información interna. Los valores sensibles ya " +
  "vienen sustituidos por <SECRETO_OCULTO>: no los repitas ni los vuelvas a reportar. No inventes problemas: si no " +
  "hay ninguno, devuelve una lista vacía. Responde SOLO con JSON con este formato: " +
  '{"hallazgos":[{"linea":número o null,"tipo":"texto corto","gravedad":"alta|media|baja",' +
  '"descripcion":"qué pasa y por qué es un riesgo","solucion":"cómo corregirlo"}]}';

export async function listModels(host = OLLAMA_HOST) {
  const r = await fetch(host + "/api/tags");
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return ((await r.json()).models || []).map((m) => m.name);
}

async function chat(host, model, user, timeoutMs = 300000) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    const r = await fetch(host + "/api/chat", {
      method: "POST", signal: ctl.signal, headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ model, stream: false, format: "json", options: { temperature: 0 },
        messages: [{ role: "system", content: SYSTEM }, { role: "user", content: user }] }),
    });
    if (!r.ok) throw new Error(`Ollama respondió HTTP ${r.status}`);
    return (await r.json()).message.content;
  } finally { clearTimeout(t); }
}

export function parseFindings(text) {
  let data;
  try { data = JSON.parse(text); } catch {
    const m = text.match(/\{[\s\S]*\}/);
    if (!m) return null;
    try { data = JSON.parse(m[0]); } catch { return null; }
  }
  const items = Array.isArray(data) ? data : data && data.hallazgos;
  return Array.isArray(items) ? items.filter((i) => i && typeof i === "object") : null;
}

function normGravedad(g) {
  const k = String(g || "").toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "");
  return { critica: "crítico", critico: "crítico", alta: "alta", high: "alta", media: "media", medium: "media",
    baja: "baja", low: "baja" }[k] || "media";
}
const SECRET_WORDS = /contrase|password|credencial|secreto|clave|token|api.?key/i;

export async function llmReview(host, model, lines, secrets, name) {
  const redacted = [...lines];
  for (const s of secrets) redacted[s.linea - 1] = redacted[s.linea - 1].split(s.valor).join("<SECRETO_OCULTO>");
  const numbered = redacted.map((l, i) => `${i + 1}: ${l}`);
  const secretLines = new Set(secrets.map((s) => s.linea));
  const out = [];
  for (let i = 0; i < numbered.length; i += CHUNK_LINES) {
    const raw = await chat(host, model, `Fichero: ${name}\n\n${numbered.slice(i, i + CHUNK_LINES).join("\n")}`);
    const items = parseFindings(raw);
    if (items === null) {
      out.push({ linea: null, tipo: "Respuesta del modelo sin formato", gravedad: "baja", fuente: "IA", valor: null,
        descripcion: raw.trim().slice(0, 400), solucion: "Revisar a mano." });
      continue;
    }
    for (const it of items) {
      const linea = Number.isInteger(it.linea) ? it.linea : null;
      if (secretLines.has(linea) && SECRET_WORDS.test(`${it.tipo || ""} ${it.descripcion || ""}`)) continue;
      out.push({ linea, tipo: String(it.tipo || "Posible vulnerabilidad"), gravedad: normGravedad(it.gravedad),
        fuente: "IA", valor: null, descripcion: String(it.descripcion || ""), solucion: String(it.solucion || "") });
    }
  }
  return out;
}
export { ORDEN };
