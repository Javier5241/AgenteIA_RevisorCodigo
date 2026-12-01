import { scanSecrets, isEnvFile, extOf, baseName, CONFIG_EXT, ORDEN } from "./scanner.js";
import { llmReview, OLLAMA_HOST } from "./llm.js";

// envIgnored: true/false si se sabe si el .env está en .gitignore; null si no se puede comprobar.
export async function analyzeText(name, text, model, envIgnored = null, host = OLLAMA_HOST) {
  if (isEnvFile(name)) {
    if (envIgnored) return [];
    const base = { linea: null, fuente: "reglas", valor: null };
    if (envIgnored === null) {
      return [{ ...base, tipo: "Fichero .env: comprobar el .gitignore", gravedad: "media",
        descripcion: "Es un fichero de secretos y no se ha podido comprobar si el .gitignore lo excluye. Si se sube al repositorio, las credenciales quedan expuestas.",
        solucion: "Comprobar que .env está en el .gitignore (arrastra también el .gitignore para que se compruebe) y subir solo un .env.example." }];
    }
    return [{ ...base, tipo: "Fichero .env sin proteger", gravedad: "crítico",
      descripcion: "Es un fichero de secretos y no aparece en el .gitignore: podría subirse al repositorio.",
      solucion: "Añadir .env al .gitignore antes del primer commit y subir solo un .env.example." }];
  }
  if (text.includes("\0")) return [];
  const lines = text.split(/\r?\n/);
  const isConfig = CONFIG_EXT.includes(extOf(name)) || baseName(name).toLowerCase().startsWith(".env");
  const findings = scanSecrets(lines, isConfig);
  if (model) {
    try {
      findings.push(...(await llmReview(host, model, lines, findings, name)));
    } catch (e) {
      findings.push({ linea: null, tipo: "Fallo al consultar Ollama", gravedad: "baja", fuente: "IA", valor: null,
        descripcion: String(e.message || e), solucion: "Comprobar que Ollama está en marcha." });
    }
  }
  return findings.sort((a, b) => (ORDEN[a.gravedad] ?? 9) - (ORDEN[b.gravedad] ?? 9) || (a.linea || 0) - (b.linea || 0));
}
