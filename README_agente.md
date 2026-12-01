# Agente de seguridad (Ollama)

Extensión de Chrome (página en una pestaña) para revisar ficheros de código y detectar credenciales escritas en el código y otras vulnerabilidades, con ayuda de un modelo de IA local. Todo funciona en local con Ollama: ni el código ni los resultados salen del equipo, y los secretos encontrados se ocultan antes de enviar nada al modelo.

## Cómo funciona

1. **Reglas fijas:** arrastras ficheros o carpetas y un escáner con expresiones regulares busca contraseñas, claves de API, tokens, URLs con usuario y contraseña y claves privadas. No depende del modelo, y no marca lo que está bien hecho (`os.environ`, `getenv`, valores de ejemplo como `changeme`). También avisa si hay un `.env` que no está en el `.gitignore`.
2. **IA (opcional):** el código, con los secretos sustituidos por `<SECRETO_OCULTO>`, se divide en trozos de 150 líneas y se pasa al modelo de Ollama, que busca el resto de fallos (inyección SQL o de comandos, hashes débiles, `eval`, `pickle`...) y devuelve un JSON con línea, gravedad y solución. Los resultados se ordenan por gravedad y se pueden descargar en Markdown.

## Requisitos

- Windows con [Ollama](https://ollama.com) instalado y en ejecución (opcional: sin él solo se aplican las reglas de secretos)
- Google Chrome 111 o superior, o Edge (por la regla `modifyHeaders` de la API declarativeNetRequest)

## Comandos

Descargar un modelo (el de chat puede ser cualquiera que ya uses; los modelos de código, como `qwen2.5-coder`, suelen dar mejores resultados):

```
ollama pull qwen2.5-coder
```

Comprobar que Ollama responde y qué modelos hay:

```
ollama list
curl http://localhost:11434/api/tags
```

Probar el endpoint de chat (el mismo que usa la extensión; cambia `llama3.2` por un modelo de tu lista):

```
curl http://localhost:11434/api/chat -d "{\"model\":\"llama3.2\",\"stream\":false,\"messages\":[{\"role\":\"user\",\"content\":\"Hola\"}]}"
```

Solo si Ollama rechaza la extensión con error 403 (CORS). Después, reinicia Ollama desde la bandeja del sistema:

```
setx OLLAMA_ORIGINS "chrome-extension://*"
```

## Instalación

1. Abre `chrome://extensions` y activa el **Modo desarrollador**.
2. Pulsa **Cargar descomprimida** y elige la carpeta de la extensión (la que contiene `manifest.json`).
3. Pulsa el icono de la extensión para abrir el agente, y arrastra ficheros o carpetas a la zona punteada. Para comprobar un `.env`, arrastra también el `.gitignore` del proyecto.
4. Tras cualquier cambio en los archivos, pulsa **Recargar** en la tarjeta de la extensión.

## Archivos

| Archivo | Función |
|---|---|
| `manifest.json` | Configuración y permisos (Manifest V3) |
| `rules.json` | Regla que cambia la cabecera `Origin` por la del propio Ollama para que acepte las peticiones |
| `background.js` | Abre la página del agente en una pestaña al pulsar el icono |
| `app.html/js` | Interfaz: zona de arrastrar y soltar, lectura de ficheros y carpetas, resultados e informe |
| `scanner.js` | Reglas de detección de secretos |
| `llm.js` | Conexión con Ollama y revisión con IA |
| `analyzer.js` | Combina reglas e IA y comprueba el `.env` |
| `icon16/48/128.png` | Iconos |

## Probarla

El repositorio incluye ficheros con fallos a propósito (valores inventados): `pruebas/prueba_tienda.py` y `pruebas/config_prueba.ini`. Arrástralos a la extensión: el primero debe dar 8 hallazgos críticos de reglas y, con IA, otros 5 fallos más. Para probar el aviso del `.env`, copia `env.prueba` y `gitignore.prueba` fuera del repositorio y renómbralos a `.env` y `.gitignore`.

## Limitaciones

- Las reglas buscan patrones: no detectan secretos con un nombre poco revelador ni cadenas sin formato conocido.
- Los modelos pequeños pueden dar falsos positivos o respuestas mal formadas; lo más fiable son los hallazgos marcados como «reglas».
- Solo se leen ficheros de texto de hasta 300 KB con extensiones de código o configuración; se ignoran carpetas como `.git` y `node_modules`, y no se leen PDF ni binarios.
- Un secreto que ya se subió a Git sigue en el historial aunque lo borres: hay que rotar la credencial.
