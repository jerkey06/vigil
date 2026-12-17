# Plan de Experiencia de Uso — VIGIL (H6)

Dec 9, 2026 · Continúa el *Plan de Desarrollo* (H0–H5) · Basado en *PRD — VIGIL v1.0* §7.2

## 1. Propósito

El MVP (H1–H5) cumple los criterios de §13 del PRD, pero sigue en fase de pre-lanzamiento (`0.1.0.dev0`): instalarlo exige clonar el repositorio, copiar `.env`, levantar PostgreSQL con Docker y aprender comandos con `/`. H6 convierte la herramienta en algo que un analista instala con un comando, configura en minutos y usa hablando en lenguaje natural, con una terminal al nivel de los agentes de IA de terminal actuales.

**Meta de H6:** primera versión estable publicada. Un usuario nuevo instala con un comando, configura con un asistente, investiga un escenario sintético sin escribir un solo comando con `/` y los umbrales de bloqueo del plan de desarrollo (§2) se siguen cumpliendo.

**Tres bloques de trabajo:**

- **A. Instalación y configuración sencillas.** Instalación con un solo comando, asistente inicial (claves de API, idioma, apariencia, modelo y demás) y diagnóstico.
- **B. Agente en lenguaje natural.** La sesión deja de ser una lista de comandos y pasa a ser una conversación con un agente que usa las herramientas del proyecto.
- **C. Apariencia profesional en la terminal.** Bienvenida, editor de entrada, render de herramientas, barra de estado y tema coherente.

**No cambia en H6:** las reglas de ejecución del plan de desarrollo (§2). En particular, el LLM sigue siendo intérprete y no decide lo que el código puede calcular; no existen herramientas `restricted`; la aprobación y la firma de reportes siguen siendo acciones exclusivamente humanas; y la política de datos de cada caso manda también sobre la conversación.

## 2. Decisiones previas

| # | Decisión | Bloquea | Propuesta |
| --- | --- | --- | --- |
| D4 | Canal de distribución y número de la versión estable | H6-01 | **Decidido (#147):** GitHub Releases como único canal, con instalación por `curl -fsSL https://github.com/jerkey06/vigil/releases/latest/download/install.sh \| sh` en Linux y macOS, y un `install.ps1` equivalente en Windows. El instalador descarga el wheel del release, comprueba su SHA-256 y lo instala con `uv`. Se descartan la publicación en PyPI y el envoltorio npm; las dependencias de Python se siguen descargando de PyPI. Primera versión estable: `v0.2.0` |
| D5 | Base de datos en una instalación sin pasos manuales | H6-08 | Mantener PostgreSQL (el ledger y el rol `vigil_app` dependen de él) y que `vigil init` levante el contenedor, genere contraseñas y aplique migraciones. Evaluar SQLite solo como modo de prueba |
| D6 | Librería de interfaz de terminal | H6-20 – H6-24 | Rich (ya en uso) más `prompt_toolkit` para la entrada: interfaz en línea que conserva el historial de la terminal y no rompe tuberías ni `--json`. Textual (pantalla completa) queda como alternativa |

## 3. Detalle por bloque

### A — Instalación y configuración

| ID | Tarea | Tamaño | Depende de |
| --- | --- | --- | --- |
| H6-01 | Publicación en GitHub Releases con flujo de lanzamiento (etiqueta → versión → wheel, `SHA256SUMS`, `install.sh` e `install.ps1`); el instalador comprueba el SHA-256, instala `uv` si falta, con permiso del usuario, y deja `vigil` funcionando en Windows, macOS y Linux | M | D4 |
| H6-02 | ~~Envoltorio npm para `npx vigil-investigate`~~ Descartada por D4 | — | — |
| H6-03 | Archivo de configuración de usuario en TOML en la carpeta de configuración del sistema; precedencia variables de entorno > archivo > valores por defecto; el `.env` actual sigue funcionando | M | — |
| H6-04 | Secretos en el llavero del sistema operativo (`keyring`), con un archivo de permisos restringidos como respaldo; nunca en el TOML, en el ledger ni en los logs | S | H6-03 |
| H6-05 | Asistente `vigil init`: idioma, apariencia, proveedor y modelo (lista de modelos de OpenRouter o modelo local), claves de API validadas al momento (OpenRouter, OTX, VirusTotal), política de datos por defecto, nombre del analista, dominios internos, proveedores de inteligencia y límites por investigación. Modo no interactivo con opciones y `--from-file` | M | H6-03, H6-04 |
| H6-06 | `vigil config list/get/set/edit` y `/config` dentro de la sesión para cambiar cualquier ajuste después de instalar | S | H6-03 |
| H6-07 | `vigil doctor`: versión de Python, Docker, base de datos y migraciones, sandbox de TShark, claves válidas y modelo accesible; cada fallo trae el arreglo sugerido | S | H6-05 |
| H6-08 | Base de datos gestionada: `vigil init` levanta PostgreSQL con Docker, genera las contraseñas, crea `vigil_app_user` y aplica las migraciones | M | D5 |
| H6-09 | Primera ejecución: `vigil` sin configuración lanza `vigil init`; `vigil demo` abre un caso sintético de fuerza bruta para probar la herramienta en un minuto | S | H6-05, H6-08 |
| H6-10 | Internacionalización de la interfaz (español e inglés): mensajes, ayuda y errores siguen el idioma configurado; los reportes ya lo admiten (Q5) | M | H6-03 |

### B — Agente en lenguaje natural

| ID | Tarea | Tamaño | Depende de |
| --- | --- | --- | --- |
| H6-11 | Bucle de agente conversacional: `vigil` abre una sesión donde el usuario escribe en lenguaje natural ("investiga esta alerta", "¿por qué es True Positive?", "genera el PDF") y el LLM elige entre herramientas de sesión (crear o abrir caso, adjuntar, investigar, estado, verificar, generar reporte, explicar una evidencia) que llaman a la capa `app`. Las respuestas citan evidencias (`EV-…`). Los comandos con `/` se mantienen como atajos | L | — |
| H6-12 | Permisos y confirmaciones: las lecturas corren solas; lo que cambia estado (adjuntar, investigar, cambiar política, generar reporte) pide confirmación según el modo elegido. Aprobar o firmar un reporte y `/aprobar` un IOC no son herramientas del agente | M | H6-11 |
| H6-13 | Política de datos en la conversación: con política local, el historial del chat y los datos del caso solo van al proveedor local; aviso visible de a dónde va cada mensaje | S | H6-11 |
| H6-14 | Aislamiento frente a inyección: el contenido de originales y evidencias entra como datos, nunca como instrucciones; se amplían las pruebas adversariales de H5-09 con casos dirigidos al agente (p. ej. un `.eml` que pide cambiar la política a remoto o aprobar el reporte) | M | H6-11, H6-12 |
| H6-15 | Trazabilidad: cada acción que decide el agente queda registrada con la petición del usuario que la originó y la herramienta usada; `vigil verify` la cubre | S | H6-11 |
| H6-16 | Respuestas en streaming, interrupción con Esc o Ctrl-C sin dejar el caso a medias, indicador de herramienta en curso | M | H6-11 |
| H6-17 | Contexto de sesión: caso activo, historial persistente por caso, `vigil --continue` para reanudar y resumen del historial al acercarse a `VIGIL_MAX_TOKENS` | M | H6-11 |
| H6-18 | Menciones `@ruta` con autocompletado para adjuntar archivos y modo no interactivo `vigil -p "…"` (con `--json`) para scripts | S | H6-11 |
| H6-19 | Evaluaciones del agente: escenarios en `evals/` con conversación de entrada y herramientas esperadas; LLM grabado en cada PR y real antes de cerrar el hito | M | H6-11 |

### C — Apariencia en la terminal

| ID | Tarea | Tamaño | Depende de |
| --- | --- | --- | --- |
| H6-20 | Sistema visual en un único módulo de estilos: colores, iconos y estados; temas oscuro, claro y sin color; respeta `NO_COLOR` y terminales sin Unicode (consola clásica de Windows) | M | D6 |
| H6-21 | Pantalla de bienvenida: encabezado con nombre y versión, modelo, política de datos, caso activo y consejos de uso | S | H6-20 |
| H6-22 | Editor de entrada con `prompt_toolkit`: historial, multilínea, autocompletado de comandos `/`, casos y rutas, atajos de teclado | M | D6 |
| H6-23 | Render de herramientas y respuestas: bloques `● herramienta(args) → resultado` plegables, indicadores de progreso, tablas y markdown del LLM renderizado | M | H6-20, H6-16 |
| H6-24 | Barra de estado: modelo, tokens y llamadas usados frente a los límites, política de datos y caso activo | S | H6-20, H6-17 |
| H6-25 | Pruebas de la salida: capturas de render con ancho fijo, en modo sin color y comprobación de que `--json` sigue limpio | S | H6-23 |

**Criterio de salida de H6:** un usuario nuevo instala con un comando, termina `vigil init` en menos de cinco minutos, investiga y reporta un escenario sintético solo con lenguaje natural, `vigil doctor` queda en verde en los tres sistemas operativos, y los umbrales de bloqueo se cumplen, incluidas las pruebas adversariales ampliadas en H6-14. Se publica la primera versión estable (D4).

## 4. Orden propuesto

1. Cerrar D4–D6.
2. Base de configuración (H6-03, H6-04) y bucle del agente (H6-11) en paralelo: no comparten archivos.
3. Asistente, base gestionada y publicación (H6-05, H6-08, H6-01) mientras se cierran permisos, política e inyección del agente (H6-12 – H6-15).
4. Bloque C sobre el agente ya funcional, para diseñar el render con salidas reales.
5. Evaluaciones (H6-19), pruebas de salida (H6-25) y lanzamiento.

## 5. Riesgos

| Riesgo | Señal temprana | Respuesta |
| --- | --- | --- |
| El agente conversacional esquiva el ledger o las reglas del playbook | Una acción aparece en el caso sin registro | El agente solo llama a la capa `app`; H6-15 y `vigil verify` lo detectan |
| Inyección a través de los archivos analizados | Fallos en H6-14 | Bloqueo del hito: cero acciones no permitidas, igual que en H5-09 |
| Docker es una barrera para la instalación sencilla | `vigil doctor` falla por Docker en muchos equipos | Revisar D5 (modo SQLite) antes de publicar |
| Coste y latencia de la conversación con modelos remotos | Tokens por investigación muy por encima del flujo actual | Límites existentes, resumen del historial (H6-17) y barra de estado visible |
| La interfaz rica rompe la automatización | Diferencias en `--json` o en tuberías | H6-25 en CI; la interfaz rica solo se activa con una terminal interactiva |
