import { IGNORED_DIRS, CODE_EXT, MAX_FILE_BYTES, mask, baseName, extOf } from "./scanner.js";
import { listModels, OLLAMA_HOST } from "./llm.js";
import { analyzeText } from "./analyzer.js";

const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const SEV = { "crítico": "critico", alta: "alta", media: "media", baja: "baja" };
let results = [], busy = false;

// --- Ollama -----------------------------------------------------------------------------
async function loadModels() {
  const sel = $("#model"), info = $("#ollama"), ai = $("#useai");
  sel.innerHTML = "";
  try {
    const models = await listModels();
    if (!models.length) throw new Error("sin modelos");
    for (const m of models) sel.add(new Option(m, m));
    sel.disabled = false; ai.disabled = false;
    info.textContent = `Ollama conectado (${OLLAMA_HOST})`;
  } catch (e) {
    sel.disabled = true; ai.checked = false; ai.disabled = true;
    const msg = String(e.message || e);
    info.textContent = msg.includes("403")
      ? "Ollama rechaza la extensión (403). Arranca Ollama con OLLAMA_ORIGINS=chrome-extension://* y pulsa Actualizar."
      : "No se encuentra Ollama (¿está en marcha?). Solo se usarán las reglas de secretos.";
  }
}

// --- Lectura de ficheros y carpetas arrastrados ---------------------------------------------
const wanted = (p) => {
  const n = baseName(p).toLowerCase();
  if (p.split(/[\\/]/).some((s) => IGNORED_DIRS.includes(s))) return false;
  return n.startsWith(".env") || n === "dockerfile" || n === ".gitignore" || CODE_EXT.includes(extOf(n));
};
async function walk(entry, out) {
  if (entry.isFile) {
    const file = await new Promise((res, rej) => entry.file(res, rej));
    out.push({ file, path: entry.fullPath.replace(/^\//, "") });
  } else if (entry.isDirectory && !IGNORED_DIRS.includes(entry.name)) {
    const reader = entry.createReader();
    let batch;
    do {
      batch = await new Promise((res, rej) => reader.readEntries(res, rej));
      for (const e of batch) await walk(e, out);
    } while (batch.length);
  }
}
async function collect(entries) {
  const out = [];
  for (const e of entries) await walk(e, out);
  return out;
}

// --- Análisis -----------------------------------------------------------------------------
const status = (t) => ($("#status").textContent = t);

async function analyzeAll(list) {
  if (busy) return;
  list = list.filter((x) => wanted(x.path));
  if (!list.length) { status("No hay ficheros de código reconocibles."); return; }
  busy = true; results = []; render();
  let ignoreOk = false;
  for (const x of list) {
    if (baseName(x.path).toLowerCase() === ".gitignore") {
      const t = await x.file.text();
      if (t.split(/\r?\n/).some((l) => [".env", ".env*", "*.env"].includes(l.trim().replace(/\/$/, "")))) ignoreOk = true;
    }
  }
  const model = $("#useai").checked && $("#model").value ? $("#model").value : null;
  let i = 0;
  for (const x of list) {
    i++;
    if (baseName(x.path).toLowerCase() === ".gitignore") continue;
    status(`Analizando ${i}/${list.length}: ${x.path}`);
    let findings;
    if (x.file.size > MAX_FILE_BYTES) {
      findings = [{ linea: null, tipo: "Fichero omitido", gravedad: "baja", fuente: "reglas", valor: null,
        descripcion: "Es demasiado grande para analizarlo.", solucion: "Revisarlo por partes." }];
    } else {
      findings = await analyzeText(x.path, await x.file.text(), model, ignoreOk ? true : null);
    }
    results.push({ name: x.path, findings });
    render();
  }
  status(`Terminado: ${list.length} fichero(s) revisados${model ? ` con ${model}` : " (solo reglas)"}.`);
  busy = false;
}

// --- Resultados ---------------------------------------------------------------------------
function render() {
  const counts = { "crítico": 0, alta: 0, media: 0, baja: 0 };
  let clean = 0;
  for (const r of results) {
    if (!r.findings.length) clean++;
    for (const f of r.findings) counts[f.gravedad] = (counts[f.gravedad] || 0) + 1;
  }
  $("#summary").innerHTML = results.length
    ? Object.entries(counts).map(([k, v]) => `<span class="chip"><span class="sev ${SEV[k]}">${k}</span>${v}</span>`).join("") +
      `<span class="chip">${clean} sin hallazgos</span>` : "";
  $("#res").innerHTML = results.filter((r) => r.findings.length).map((r) =>
    `<div class="file"><h3>${esc(r.name)}</h3>` + r.findings.map((f) => `<div class="f">
      <span class="sev ${SEV[f.gravedad] || "media"}">${esc(f.gravedad)}</span><strong>${esc(f.tipo)}</strong>
      <span class="tag">${f.linea ? "línea " + f.linea : "fichero"}</span><span class="tag">${esc(f.fuente)}</span>
      ${f.valor ? `<p>Valor detectado: <code>${esc(mask(f.valor))}</code></p>` : ""}
      ${f.descripcion ? `<p>${esc(f.descripcion)}</p>` : ""}
      ${f.solucion ? `<p class="muted"><strong>Qué hacer:</strong> ${esc(f.solucion)}</p>` : ""}</div>`).join("") + "</div>").join("");
  $("#actions").classList.toggle("hidden", !results.length);
}

function markdown() {
  const all = results.flatMap((r) => r.findings);
  let md = `# Informe del agente de seguridad\n\nHallazgos: ${all.length} (críticos: ${all.filter((f) => f.gravedad === "crítico").length})\n`;
  for (const r of results.filter((r) => r.findings.length)) {
    md += `\n## ${r.name}\n\n`;
    for (const f of r.findings) {
      md += `- **[${f.gravedad.toUpperCase()}]** ${f.tipo} (${f.linea ? "línea " + f.linea : "fichero"}, ${f.fuente})\n`;
      if (f.valor) md += `  - Valor detectado: \`${mask(f.valor)}\`\n`;
      if (f.descripcion) md += `  - ${f.descripcion}\n`;
      if (f.solucion) md += `  - Qué hacer: ${f.solucion}\n`;
    }
  }
  return md;
}

// --- Eventos ------------------------------------------------------------------------------
const zone = $("#zone");
for (const ev of ["dragover", "drop"]) window.addEventListener(ev, (e) => e.preventDefault()); // no abrir el fichero soltado
zone.addEventListener("dragover", () => zone.classList.add("over"));
zone.addEventListener("dragleave", () => zone.classList.remove("over"));
zone.addEventListener("drop", (e) => {
  zone.classList.remove("over");
  // Hay que leer los elementos arrastrados antes de cualquier "await".
  const entries = [...e.dataTransfer.items].map((i) => i.webkitGetAsEntry && i.webkitGetAsEntry()).filter(Boolean);
  collect(entries).then(analyzeAll).catch((err) => status("Error al leer lo arrastrado: " + err.message));
});
$("#bfiles").onclick = () => $("#pick").click();
$("#bdir").onclick = () => $("#pickdir").click();
for (const id of ["#pick", "#pickdir"]) {
  $(id).addEventListener("change", (e) => {
    analyzeAll([...e.target.files].map((f) => ({ file: f, path: f.webkitRelativePath || f.name })));
    e.target.value = "";
  });
}
$("#reload").onclick = loadModels;
$("#clear").onclick = () => { results = []; render(); status(""); };
$("#download").onclick = () => {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([markdown()], { type: "text/markdown" }));
  a.download = "informe_seguridad.md";
  a.click();
  URL.revokeObjectURL(a.href);
};
loadModels();
