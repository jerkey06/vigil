# Guía de usuario de VIGIL

VIGIL investiga alertas de seguridad en la estación del analista o en un servidor del equipo.
Ejecuta playbooks deterministas sobre los archivos que le das y conserva cada original y cada
resultado en una cadena de hashes, el *Evidence Ledger*. Propone una conclusión con su evidencia,
y la cierras o escalas tú, con un informe firmado.

El agente nunca ejecuta acciones de respuesta: no bloquea, no borra ni aísla nada. Tampoco
envía datos fuera sin tu configuración explícita.

Esta guía cubre el uso. [CONTRIBUTING.md](../CONTRIBUTING.md) tiene el detalle de cada comando
y del desarrollo, y [extension.md](extension.md) explica cómo añadir conectores y playbooks.

## 1. Instalación

### Con Docker Compose (recomendado)

```bash
cp .env.example .env              # cambia POSTGRES_PASSWORD
docker compose up -d --wait db    # PostgreSQL 18 en 127.0.0.1:5432
docker compose run --rm --build app
```

El servicio `migrate` aplica las migraciones antes de arrancar la aplicación. Para analizar
capturas de red, levanta también el sandbox de TShark con `--profile pcap` (§5).

### Con pip

Requiere Python 3.12 o superior y Docker para la base de datos.

```bash
pip install .
vigil init        # pregunta lo necesario y prepara PostgreSQL en Docker
vigil doctor      # comprueba que todo esté listo
vigil demo        # investiga un caso sintético de fuerza bruta SSH
```

La primera vez, `vigil` a secas lanza `vigil init` si no encuentra ni `config.toml` ni
`VIGIL_DATABASE_URL`. Así, una instalación con Compose, que ya trae la URL, abre la sesión como
siempre. Sin terminal interactiva, solo indica que hay que ejecutar `vigil init`.

`vigil demo` investiga en un par de segundos una alerta sintética incluida en el paquete: una
ráfaga de fallos SSH seguida de un acceso, con IP de documentación (RFC 5737). No consulta
fuentes de inteligencia aunque estén activadas. Al terminar muestra el caso creado y los
comandos para revisarlo, generar el informe y verificar el ledger. El caso queda como cualquier
otro, con la fuente `vigil-demo`.

`vigil init` crea el contenedor `vigil-db` (PostgreSQL 18, volumen `vigil-db-data`, publicado
solo en `127.0.0.1`), genera las contraseñas, aplica las migraciones con el usuario dueño de las
tablas y crea `vigil_app_user` en el rol `vigil_app`. Las dos URL van al llavero del sistema:
`VIGIL_DATABASE_URL` para la aplicación y `VIGIL_DATABASE_OWNER_URL` para las migraciones. Si el
contenedor ya existe, lo arranca y aplica las migraciones pendientes, así que
`vigil init --yes --managed-db` sirve también después de actualizar. El contenedor se reinicia
solo con Docker (`--restart unless-stopped`). La primera vez descarga la imagen de PostgreSQL.

Si prefieres tu propia base PostgreSQL 18, contesta que no (o usa `--no-managed-db`), migra el
esquema con `alembic upgrade head` y el usuario propietario, y define `VIGIL_DATABASE_URL` con
el usuario de la aplicación y `VIGIL_ARTIFACT_DIR`.

La aplicación se conecta con el rol `vigil_app`, que solo puede insertar y leer en el ledger, en
las versiones finales y en los resultados de inteligencia. Ni siquiera la propia aplicación
puede reescribir la historia de un caso.

### Actualizar una instalación anterior

Si ya tienes un clon, actualiza su remoto desde la carpeta del proyecto.

```bash
git remote set-url origin https://github.com/jerkey06/vigil.git
```

En una instalación por Python, crea un entorno virtual nuevo e instala desde
este repositorio con `pip install .`. El paquete se llama `vigil-investigate`,
su módulo es `vigil_investigate` y el comando principal es `vigil`. El
ejecutable `soc` está disponible durante la transición para los scripts existentes.

Usa variables `VIGIL_*` para configurar VIGIL. Un valor no vacío de
`VIGIL_*` prevalece sobre su equivalente `SOC_*`. La aplicación usa el
directorio `vigil` para la configuración y el servicio `vigil` del llavero.
Puede leer el archivo y el llavero anteriores durante la transición. Para los
ajustes personales, copia `config.toml` al directorio nuevo y conserva los
originales hasta verificar la actualización. `vigil secret set` escribe en
la ubicación nueva.

**Docker Compose con datos existentes.** Haz primero el
[respaldo conjunto](../CONTRIBUTING.md#respaldo-y-restauración). Para seguir usando
los volúmenes anteriores, pásale a todos los comandos `-p soc-agent` o el
nombre de proyecto con el que se crearon. Conserva en `.env` los valores
anteriores de `POSTGRES_DB` y `POSTGRES_USER`. En una instalación previa
por defecto son `soc_agent` y `soc_owner`. Fija también
`VIGIL_DB_APP_USER=soc_app_user` si ese era tu usuario de aplicación.
Compose admite `SOC_APP_PASSWORD` durante la transición. Usa la contraseña
existente al definir `VIGIL_APP_PASSWORD`.

```bash
docker compose -p soc-agent up -d --wait db
docker compose -p soc-agent run --rm --build migrate
docker compose -p soc-agent run --rm --build app vigil cases
```

Comprueba un caso conocido con `vigil verify` y la clave pública original
antes de reanudar el servicio. La actualización aplica la migración de permisos
de `vigil_app` y conserva el protocolo de firma de los informes existentes.
Para volver a la versión anterior después de firmar casos con VIGIL, restaura
la copia previa en un entorno aparte. La versión anterior solo entiende el
dominio de firma histórico. Conserva ambos entornos si hay casos nuevos que
debas mantener.

**Trasladar los datos a los nombres nuevos.** Si quieres usar también el
proyecto Compose `vigil`, la base `vigil` y el usuario `vigil_app_user`, restaura
el respaldo en una instalación nueva. Para ensayarlo, usa un proyecto Compose
distinto, una base vacía y un almacén nuevo. Si ambos proyectos exponen
PostgreSQL, asigna al destino un `POSTGRES_PORT` distinto. Usa `docker compose
up -d --wait db` para arrancar solo la base de destino antes de restaurar. Así
se crean los roles, incluidos los necesarios para recuperar los permisos
históricos. El destino de la restauración debe ser una ruta nueva. Si el
volumen de originales ya está montado, restaura en un subdirectorio nuevo,
por ejemplo `/home/vigil/artifacts/restaurados`. Pasa esa misma ruta en
`VIGIL_ARTIFACT_DIR` al ejecutar la aplicación en el destino.

Sigue el [procedimiento de restauración](../CONTRIBUTING.md#respaldo-y-restauración).
Tras restaurar, aplica las migraciones como `vigil_owner`. Conéctate después
como `vigil_app_user` y comprueba los casos, el JSON de un informe aprobado y
la firma con la clave pública original. Mantén el origen y el respaldo hasta
que terminen las comprobaciones. Para el traslado definitivo, haz el último
respaldo con la aplicación de origen detenida si necesitas conservar todos los
cambios efectuados durante el ensayo.

## 2. Configuración

Lo más rápido es el [asistente `vigil init`](#asistente-vigil-init), que pregunta lo necesario
y lo guarda. Por debajo, todo se configura con variables de entorno o, salvo los secretos, con el
[archivo de configuración](#archivo-de-configuración). Solo son obligatorias las dos primeras.

| Variable | Para qué |
| --- | --- |
| `VIGIL_DATABASE_URL` | Conexión a PostgreSQL con el usuario de la aplicación |
| `VIGIL_DATABASE_OWNER_URL` | Conexión con el dueño de las tablas, para las migraciones de la base que crea `vigil init` |
| `VIGIL_ARTIFACT_DIR` | Almacén de originales, direccionado por SHA-256 |
| `VIGIL_ANALYST` | Nombre del analista en las acciones humanas (por omisión, el usuario del sistema) |
| `VIGIL_DATA_POLICY` | Política de datos de los casos nuevos: `local` (por omisión), `remote_pseudonymized` o `remote` |
| `VIGIL_AGENT_PERMISSIONS` | Permisos del agente: `ask` (por omisión) pregunta antes de cada cambio; `auto`, solo al cambiar la política de datos |
| `VIGIL_LLM_PROVIDER`, `VIGIL_LLM_MODEL` | Modelo: `openrouter` (por omisión, con `OPENROUTER_API_KEY`) o `local` |
| `VIGIL_LOCAL_LLM_URL`, `VIGIL_LOCAL_LLM_API_KEY` | Servidor compatible con OpenAI para `local` (Ollama en loopback por omisión) |
| `VIGIL_INTEL_PROVIDERS` | Proveedores de inteligencia activados: `otx`, `virustotal` o ambos. Vacío: ninguno |
| `OTX_API_KEY`, `VIRUSTOTAL_API_KEY` | Clave de cada proveedor; la aporta cada usuario |
| `VIGIL_INTERNAL_DOMAINS` | Sufijos de dominios internos que nunca se consultan fuera |
| `VIGIL_MAX_TOOL_CALLS`, `VIGIL_MAX_TOKENS` | Límites por investigación |
| `VIGIL_SIGNING_KEY` | Clave privada Ed25519 que firma los casos aprobados (§6) |
| `VIGIL_SIGNING_PUBLIC_KEY` | Clave pública para verificar sin la privada |
| `VIGIL_API_TOKEN` | Token de la API local (§8) |
| `VIGIL_LOG_LEVEL`, `VIGIL_LOG_FILE` | Logs estructurados (WARNING y stderr por omisión) |
| `VIGIL_LANGUAGE` | Idioma de la interfaz y, por omisión, de los informes: `es` (por omisión) o `en` |
| `VIGIL_THEME` | Apariencia: `auto`, `dark`, `light` o `plain` (sin color); se aplica con H6-20 |

Las claves de API nunca se guardan en la base ni aparecen en los logs.

**Idioma.** Mensajes, preguntas, ayuda (`--help`) y diagnóstico salen en el idioma de
`general.language`. El asistente cambia de idioma en cuanto se elige, y `vigil config set
general.language en` lo cambia al momento. Siguen en español los nombres de los comandos de la
sesión (`/nuevo`, `/abrir`…), los estados de los casos (`ANALIZADA`…), las opciones en español de
`review` (`--aprobar`, también en inglés como `--approve`), lo que guarda el caso (motivos y
huecos de telemetría) y algunos errores de las capas internas. Los textos traducidos están en
`vigil_investigate/locales/en.json`: la clave es el texto en español.

### Asistente `vigil init`

```bash
vigil init
```

Pregunta, en este orden: idioma, apariencia, proveedor del modelo, clave de OpenRouter (o la URL
del servidor local), modelo, política de datos, nombre del analista, carpeta de originales,
dominios internos, proveedores de inteligencia con sus claves, límites por investigación y si
prepara la base de datos en Docker (§1). Enter acepta el valor entre corchetes, que es el que ya
tienes configurado; por eso volver a ejecutarlo sirve para cambiar algo.

Cada clave se prueba al momento contra su servicio y, si la rechaza, se vuelve a pedir. El
modelo se busca en la lista de OpenRouter o del servidor local y, si no está, se sugieren los
nombres parecidos. Sin red, el asistente avisa y guarda igual; `--no-check` se salta todas las
comprobaciones. La prueba de VirusTotal gasta una consulta de su cuota.

Los ajustes van al [archivo de configuración](#archivo-de-configuración), que se reescribe sin
sus comentarios, y las claves al [llavero del sistema](#secretos-en-el-llavero-del-sistema).

Lo que viene como opción no se pregunta. Para scripts o equipos, `--yes` no pregunta nada:
escribe solo las opciones y lo que traiga `--from-file`, un `config.toml` de partida con el
mismo formato. Con `--yes` no se piden claves; guárdalas con `vigil secret set`.

```bash
vigil init --yes --from-file equipo.toml --analyst ana --language en
vigil init --provider local --model llama3.1:8b --data-policy local
```

### Cambiar un ajuste después

```bash
vigil config list                       # cada ajuste, de dónde sale y su valor
vigil config get llm.model
vigil config set llm.model openai/gpt-4o
vigil config set general.internal_domains "acme.local, corp.acme.com"   # listas con comas
vigil config edit                       # abre config.toml y lo valida al cerrar
```

`set` comprueba la clave y el valor igual que al arrancar y guarda en el [archivo de
configuración](#archivo-de-configuración). Si una variable de entorno con valor tapa ese ajuste,
lo avisa: el archivo cambia, pero sigue mandando la variable. `edit` usa `$VISUAL` o `$EDITOR`, o el
Bloc de notas en Windows y `vi` en el resto; si el archivo queda mal, lo dice al salir. Con el
archivo roto, el resto de comandos no arranca, pero `vigil config` y `vigil doctor` sí, para poder
arreglarlo. Los secretos no pasan por aquí: van con `vigil secret set`.

En la sesión interactiva, `/config` hace lo mismo que `list`, `get` y `set`
(`/config llm.model openai/gpt-4o`), y el cambio vale enseguida, sin reiniciar la sesión.

### Comprobar la instalación

```bash
vigil doctor              # con red: prueba las claves y busca el modelo
vigil doctor --no-check   # sin salir de la máquina
```

Revisa, en orden: Python, el archivo de configuración, Docker, la base de datos y sus
migraciones, el almacén de originales, el sandbox de TShark, la clave y el modelo del proveedor,
y las fuentes de inteligencia activadas con sus claves. Cada línea dice `ok`, `aviso` o `fallo`,
y los avisos y fallos traen el arreglo sugerido debajo. Sale con código 1 si algo falla, así que
sirve también en scripts.

Un aviso no impide trabajar: sin Docker o sin el sandbox no se analizan capturas, y un servicio
que no responde no prueba que la clave sea mala. La comprobación de VirusTotal gasta una consulta
de su cuota.

### Archivo de configuración

Los ajustes que no son secretos también pueden ir en un archivo TOML, para no repetir las
variables en cada terminal. `vigil` lo busca en:

| Sistema | Ruta |
| --- | --- |
| Windows | `%APPDATA%\vigil\config.toml` |
| macOS | `~/Library/Application Support/vigil/config.toml` |
| Linux | `$XDG_CONFIG_HOME/vigil/config.toml` (por omisión `~/.config/…`) |

`VIGIL_CONFIG_FILE` apunta a otro archivo. Una variable de entorno con valor gana siempre al
archivo; una vacía cuenta como no definida. Así, el `.env` de Docker Compose sigue mandando.

```toml
[general]
language = "es"
analyst = "ana"
artifact_dir = "~/vigil/artefactos"
data_policy = "local"
internal_domains = ["acme.local", "corp.acme.com"]

[llm]
provider = "openrouter"
model = "openai/gpt-4o-mini"
# local_url = "http://127.0.0.1:11434/v1/chat/completions"

[agent]
permissions = "ask"

[intel]
providers = ["otx"]

[limits]
max_tool_calls = 30
max_tokens = 200000

[signing]
# key = "~/vigil/firma.pem"
# public_key = "~/vigil/firma.pub.pem"

[logs]
level = "WARNING"
# file = "~/vigil/vigil.log"

[ui]
theme = "auto"
```

Una clave desconocida, con un tipo erróneo o con un valor fuera de los admitidos detiene
`vigil` con el motivo. Los secretos
(`VIGIL_DATABASE_URL`, `VIGIL_DATABASE_OWNER_URL`, `VIGIL_API_TOKEN`, `OPENROUTER_API_KEY`, `VIGIL_LOCAL_LLM_API_KEY`,
`OTX_API_KEY`, `VIRUSTOTAL_API_KEY`) no se aceptan en el archivo: van en el llavero o en el
entorno.

### Secretos en el llavero del sistema

```bash
vigil secret set OPENROUTER_API_KEY     # pide el valor sin mostrarlo
echo "$CLAVE" | vigil secret set OTX_API_KEY   # o lo lee de stdin, para scripts
vigil secret list                       # de dónde sale cada secreto, nunca su valor
vigil secret delete OTX_API_KEY
```

`vigil secret set` guarda el valor en el llavero del sistema (Administrador de credenciales en
Windows, Llavero en macOS, Secret Service en Linux). Donde no hay llavero, como en un servidor
sin sesión gráfica o en un contenedor, lo guarda en `secrets.toml`, junto a `config.toml`, con
permisos `600`. Si ese archivo es legible por otros usuarios, `vigil` se niega a usarlo. En
Windows no se revisan sus permisos: la carpeta de `%APPDATA%` ya es solo del usuario.

El valor nunca se pasa como argumento, para que no quede en el historial de la terminal. Al
arrancar, `vigil` rellena los secretos que faltan en el entorno con el llavero y luego con el
archivo; una variable de entorno con valor, como las del `.env` de Docker Compose, siempre gana.
Los valores cargados se ocultan en los logs igual que los del entorno.

**Privacidad.** Con `local`, ningún dato del caso sale de la máquina. `remote_pseudonymized`
sustituye usuarios, equipos, correos, IP y dominios internos por seudónimos antes de enviar
nada a un modelo remoto. `remote` envía los datos tal cual y debe autorizarlo el analista.
Con datos reales, usa un modelo local o la política seudonimizada. VirusTotal pública prohíbe
el uso comercial: revisa sus condiciones antes de activarlo.

## 3. Flujo de trabajo

### 3.1 Inventario de activos (una vez)

La criticidad del activo determina la severidad y el escalamiento.

```bash
vigil assets import inventario.csv    # hostname, criticality, ip, os, function, owner, internet_exposed
vigil assets list
```

### 3.2 Catálogo ATT&CK (opcional)

Descarga el bundle STIX oficial de MITRE y cárgalo. Una versión cargada no se reemplaza.

```bash
vigil attack load enterprise-attack-18.1.json
```

### 3.3 Investigar una alerta

La alerta es un JSON con la categoría y el alcance. Cada categoría activa su playbook.

| `alert_category` | Playbook | Archivos |
| --- | --- | --- |
| `authentication_failure` | `brute-force` | auth.log, journal, Windows Security (EVTX o XML) |
| `suspicious_powershell` | `suspicious-powershell` | Sysmon y PowerShell Operational |
| `malware_hash` | `malware-hash` | Sysmon; reputación del hash en los proveedores activados |
| `suspicious_network_connection` | `suspicious-network-connection` | `--artifact captura.pcap` |
| `phishing` | `phishing` | `--artifact correo.eml` |

```bash
vigil investigate alerta.json --log auth.log --log auth.log.1
vigil investigate phishing.json --artifact correo.eml
vigil cases
vigil timeline INC-00142
```

El caso queda en uno de estos estados:

| Estado | Significado |
| --- | --- |
| `ANALIZADA` | Hay evaluación: clasificación, confianza, severidad y regla aplicada |
| `ESPERANDO_ANALISTA` | Falta telemetría o los datos no permiten concluir; el informe dice qué falta |

Una carencia nunca se convierte en «no pasó nada».

### 3.4 Revisar, aprobar o escalar

```bash
vigil review INC-00142                                  # evaluación, escalamiento y bloqueos
vigil review INC-00142 --clasificacion true_positive --motivo "Acceso no autorizado confirmado"
vigil review INC-00142 --escalar --motivo "Cuenta comprometida"
vigil review INC-00142 --aprobar
vigil review INC-00142 --mas "Faltan los logs del VPN"  # vuelve a recolección
```

Cada corrección queda en el ledger con la regla que corrige y su justificación. `vigil
corrections` las consulta y agrupa los patrones recurrentes; no cambia reglas ni políticas.

### 3.5 Informe

```bash
vigil report INC-00142 --format pdf --language es --output informe.pdf
vigil report INC-00142 --format docx --language en --output report.docx
vigil report INC-00142                                   # JSON validado
```

Sin `--language`, el informe sale en el idioma de la interfaz (`general.language`).

El informe tiene las 15 secciones del PRD y desactiva los IOC en PDF y DOCX (`hxxp`, `[.]`).
Si una afirmación no tiene evidencia válida, no se exporta. Un caso aprobado se exporta siempre
desde su versión final firmada.

## 4. Sesión interactiva

`vigil` sin argumentos abre una sesión en la que escribes en lenguaje natural:

```text
vigil> investiga alerta.json con auth.log
vigil> ¿por qué tiene esa clasificación?
vigil> genera el PDF en inglés
```

El agente puede crear, abrir y listar casos, adjuntar archivos, investigar una alerta, consultar
el estado, explicar una evidencia, verificar la integridad y generar el informe. Muestra cada
herramienta que usa y guarda los informes en la carpeta actual, sin sobrescribir ninguno.

- **Modelo:** necesita uno configurado (`llm.provider` y `llm.model`). Sin modelo, los comandos
  siguen funcionando.
- **Archivos:** solo abre rutas que hayas escrito tú, tal como las escribiste.
- **Evidencias:** si la respuesta cita una evidencia que no existe en el caso, se le pide que la
  corrija; si insiste, la sesión lo avisa.
- **Permisos:** consultar es libre. Crear un caso, adjuntar, investigar, generar un informe o
  cambiar la política de datos pide tu permiso antes, con los archivos y el caso a la vista; Enter
  es un no. Con `/config agent.permissions auto` deja de preguntar, salvo para cambiar la política
  de datos, que pregunta siempre.
- **Archivos hostiles:** el contenido de originales y evidencias llega al modelo como datos, sin
  caracteres invisibles ni marcadores de chat. Aun así, un archivo puede engañar al modelo: revisa
  lo que responde contra las evidencias. Un archivo no puede abrir otros archivos, cambiar la
  política de datos (solo se te pregunta si tu mensaje habla de ella) ni aprobar un informe.
- **Lo que no hace:** aprobar, cerrar, escalar o firmar un caso ni autorizar consultas externas.
  Eso se hace con `vigil review` y `/aprobar`.
- **Política de datos:** la del caso activo decide si el modelo puede recibir la conversación. Sin
  caso abierto, y en los casos que abre el agente, rige `general.data_policy`. Con `local`, un
  proveedor remoto como OpenRouter queda bloqueado.
- **Destino:** antes de cada respuesta, una línea dice qué modelo recibe el mensaje y si sale de la
  máquina: `→ llama3.1:8b · en esta máquina (127.0.0.1)` o
  `→ openai/gpt-4o-mini · sale a openrouter.ai, con seudónimos`. Con seudónimos se ocultan los
  usuarios y equipos conocidos del caso, los correos y las IP y dominios internos; un nombre que
  solo escribas tú en el chat sale tal cual.
- **Historial:** la conversación sobre un caso no pasa a otro. Si abres la política con `/politica`
  o `/config`, lo hablado hasta entonces tampoco se envía; si se lo pides al agente y lo confirmas,
  sí.

- **Registro:** con un caso abierto, tu petición y cada herramienta que usa el agente quedan en el
  ledger del caso: qué hizo, con qué argumentos, si lo autorizaste y cómo acabó, también si lo
  rechazaste. Las contraseñas y claves reconocibles se ocultan, pero no escribas secretos en el
  chat: el ledger no se puede borrar.

También hay comandos, como `/nuevo`, `/abrir <caso>`, `/politica local|seudonimizado|remoto` y
`/config`; `/ayuda` los lista.

## 5. Capturas y correo

```bash
docker compose --profile pcap up -d tshark
vigil analyze captura.pcap     # TShark en un contenedor sin red, sin privilegios y de solo lectura
vigil analyze correo.eml       # cabeceras, enlaces y adjuntos; nunca abre los adjuntos
```

El contenido cifrado no se inspecciona. Una captura de más de 500 MB o dañada falla de forma
controlada.

## 6. Integridad y firma

Al aprobar o escalar, el caso guarda la versión final del informe y la firma con Ed25519. Crea
la clave una vez y guárdala fuera de la base y del repositorio:

```bash
vigil keygen ~/.config/vigil/firma.pem
export VIGIL_SIGNING_KEY=~/.config/vigil/firma.pem
vigil verify INC-00142        # cadena del ledger, originales, versión final y firma
```

`vigil verify` comprueba también que cada acción del agente lleve a la petición que la originó, y
`--json` las lista en `agent_actions`.

Quien solo audita necesita la clave pública (`VIGIL_SIGNING_PUBLIC_KEY=firma.pem.pub`).

## 7. Respaldo

`python scripts/backup.py backup <destino>` copia la base y los originales referenciados con un
manifiesto de SHA-256. `restore` los recupera en una base vacía. Guarda las claves de firma
aparte. Los pasos están en [CONTRIBUTING.md](../CONTRIBUTING.md#respaldo-y-restauración).
No hay borrado automático: la retención la decide cada equipo (decisión Q6).

## 8. API local

```bash
export VIGIL_API_TOKEN=$(python -c "import secrets; print(secrets.token_urlsafe(32))")
vigil api                     # http://127.0.0.1:8765/api/v1
```

Solo escucha en loopback y exige `Authorization: Bearer <token>`. Expone los mismos casos de uso
que la CLI. Las rutas están en [CONTRIBUTING.md](../CONTRIBUTING.md).

## 9. Límites conocidos del MVP

- **Un analista a la vez.** La identidad del analista se declara (`VIGIL_ANALYST`) y no se autentica.
- **Severidad.** Exige evidencia del impacto observado. Mientras falte, queda como limitación y el
  analista la fija al revisar.
- **Precisión y recall.** No se publican: quince escenarios no bastan para estimarlos.
- **Proveedores de inteligencia.** El conjunto es corto (OTX, VirusTotal). Wazuh solo se admite
  como JSON exportado.
- **Rendimiento.** Las mediciones están en [rendimiento-h5-11.md](rendimiento-h5-11.md).
