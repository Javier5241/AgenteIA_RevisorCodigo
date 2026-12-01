// Escáner de secretos con reglas fijas (no depende de la IA).
export const IGNORED_DIRS = [".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".idea", ".vscode"];
export const CODE_EXT = [".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".php", ".rb", ".go", ".cs", ".c", ".cpp", ".sql",
  ".sh", ".ps1", ".yml", ".yaml", ".json", ".xml", ".ini", ".cfg", ".conf", ".toml", ".properties"];
export const CONFIG_EXT = [".yml", ".yaml", ".json", ".xml", ".ini", ".cfg", ".conf", ".toml", ".properties"];
export const MAX_FILE_BYTES = 300000;
export const ORDEN = { "crítico": 0, "alta": 1, "media": 2, "baja": 3 };

const FIXED = [
  ["Clave privada en el código", /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/],
  ["Clave de acceso de AWS", /\bAKIA[0-9A-Z]{16}\b/],
  ["Token de GitHub", /\bgh[pousr]_[A-Za-z0-9]{36,}\b/],
  ["Token de Slack", /\bxox[baprs]-[A-Za-z0-9-]{10,}/],
  ["Clave de API (formato sk-)", /\bsk-[A-Za-z0-9]{20,}\b/],
];
const URL_CRED = /\b[a-z][a-z0-9+.-]*:\/\/([^\s:/@'"]+):([^\s@'"]+)@[^\s'"]+/i;
const NAME_ASSIGN_SRC =
  "\\b([\\w.-]*(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|credential)[\\w.-]*)" +
  "[\"']?\\s*[:=]\\s*(?:\"([^\"\\n]*)\"|'([^'\\n]*)'|([^\\s\"'#;,)]+))";
const ENV_LOOKUPS = ["os.environ", "getenv(", "process.env", "System.getenv", "ENV[", "environ.get"];
const PLACEHOLDERS = new Set(["", "changeme", "change_me", "password", "contraseña", "secret", "token", "xxx", "xxxx",
  "example", "dummy", "todo", "none", "null", "true", "false", "bearer", "your_password"]);

export const baseName = (p) => p.split(/[\\/]/).pop();
export function extOf(name) {
  const n = baseName(name).toLowerCase();
  const i = n.lastIndexOf(".");
  return i > 0 ? n.slice(i) : "";
}
export function isEnvFile(name) {
  const n = baseName(name).toLowerCase();
  return n.startsWith(".env") && !/\.(example|sample|template)$/.test(n);
}
export function isPlaceholder(v) {
  v = v.trim();
  const low = v.toLowerCase();
  if (v.length < 4 || PLACEHOLDERS.has(low)) return true;
  if (["${", "{{", "<", ">", "%(", "$("].some((m) => v.includes(m))) return true;
  if (/^[*xX._-]+$/.test(v)) return true;
  return ["your_", "your-", "tu_", "example"].some((p) => low.startsWith(p));
}
export const mask = (v) => (v.length > 4 ? `${v.slice(0, 2)}… (${v.length} caracteres)` : "****");

export function scanSecrets(lines, isConfig) {
  const found = [], seen = new Set();
  const add = (n, tipo, valor, desc) => {
    const k = n + "|" + tipo;
    if (seen.has(k)) return;
    seen.add(k);
    found.push({
      linea: n, tipo, gravedad: "crítico", valor, fuente: "reglas", descripcion: desc,
      solucion: "Quitarlo del código, leerlo de una variable de entorno o un gestor de secretos, rotar la " +
        "credencial (se considera comprometida) y limpiar el historial de Git.",
    });
  };
  lines.forEach((line, idx) => {
    const n = idx + 1;
    for (const [nombre, rx] of FIXED) {
      const m = rx.exec(line);
      if (m) add(n, nombre, m[0], `${nombre} escrito directamente en el fichero.`);
    }
    const u = URL_CRED.exec(line);
    if (u && !isPlaceholder(u[2])) add(n, "Usuario y contraseña dentro de una URL", u[2], "La URL de conexión incluye la contraseña en claro.");
    if (ENV_LOOKUPS.some((k) => line.includes(k))) return;
    for (const m of line.matchAll(new RegExp(NAME_ASSIGN_SRC, "gi"))) {
      let valor = m[2] !== undefined ? m[2] : m[3];
      if (valor === undefined) {
        if (!isConfig) continue; // valor sin comillas: solo en ficheros de configuración
        valor = m[4];
      }
      if (isPlaceholder(valor)) continue;
      add(n, `Secreto escrito en el código (${m[1]})`, valor,
        `La variable «${m[1]}» tiene un valor fijo que cualquiera con acceso al repositorio puede leer.`);
    }
  });
  return found;
}
