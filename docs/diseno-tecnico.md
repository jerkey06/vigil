# Diseño Técnico — VIGIL

Dec 8, 2026 · @Emiliano Ponce Garcia

## 1. Resumen y alcance

VIGIL se construirá como un monolito modular en Python: herramientas deterministas producen evidencias, el LLM planifica e interpreta, y ninguna conclusión se acepta sin referencias a evidencias. Este diseño desarrolla el PRD v1.0 de VIGIL y es una propuesta para revisión técnica.

**Objetivo del primer lanzamiento:** investigar cinco escenarios (fuerza bruta, phishing, PowerShell sospechoso, conexión de red sospechosa y malware por hash) y entregar un Incident Investigation Report verificable.

**Fuera de este diseño:** contención o respuesta autónoma, sustitución del SIEM, interfaz web, multiusuario completo y entrenamiento de modelos.

**Supuestos** (conviene confirmarlos):

- El MVP corre en la estación del analista o en un servidor Linux del equipo, con un usuario activo a la vez.
- Las entradas del MVP son archivos: alertas JSON, logs, PCAP/PCAPNG y correos `.eml`.
- El equipo de desarrollo es pequeño, de una a tres personas.
- Algunos datos no podrán salir de la organización, así que debe poder usarse un modelo local.

## 2. Decisiones de diseño

Las decisiones priorizan trazabilidad y simplicidad. Las tres primeras son las que más conviene validar antes de escribir código.

| # | Decisión | Alternativa descartada | Motivo y costo |
| --- | --- | --- | --- |
| D1 | Orquestador propio: máquina de estados más bucle de tool calling | LangGraph | El ledger ya es la fuente de verdad y los playbooks son deterministas. Costo: implementar reanudación y pausas. Reevaluar si los flujos se vuelven largos o ramificados. |
| D2 | Playbooks declarativos (YAML) ejecutados por código | Que el LLM decida todos los pasos | Reproducible y evaluable. El LLM solo añade pasos de una lista permitida. |
| D3 | Monolito modular; CLI y FastAPI llaman a la misma capa de aplicación | CLI como cliente HTTP obligatorio | La CLI funciona sin levantar un servidor. La API queda delgada hasta que exista la web. |
| D4 | PostgreSQL desde el inicio; `pgvector` solo cuando se implementen casos similares | SQLite | Permisos por rol para proteger el ledger. Costo: requiere Docker en local. |
| D5 | TShark como único motor PCAP, invocado como subproceso | Combinar Scapy y PyShark | Una sola semántica de disección. Los PCAP de prueba se versionan ya generados, sin depender de Scapy (GPL). |
| D6 | Esquema interno de eventos basado en un subconjunto de OCSF | OCSF completo o esquema propio | Interoperable sin cargar todo el estándar. |
| D7 | Un modelo de reporte común con dos renderizadores: ReportLab (PDF) y `docform`/python-docx (DOCX) | Convertir DOCX a PDF | Permite plantillas DOCX institucionales. Costo: mantener dos plantillas. |
| D8 | Confianza y severidad calculadas por reglas | Puntaje generado por el LLM | Explicable y estable entre ejecuciones. |

## 3. Arquitectura

La arquitectura separa quién decide (núcleo), quién calcula (herramientas) y qué queda probado (ledger).

&#91;embedded content: arquitectura lógica de VIGIL\]

El LLM nunca accede a archivos, base de datos ni red: solo propone llamadas que el núcleo valida y ejecuta.

```text
vigil_investigate/
  cli/            comandos y vistas Rich
  api/            routers FastAPI
  app/            casos de uso (investigar, revisar, reportar)
  core/           orquestador, estados, políticas, validador
  llm/            interfaz de proveedor y adaptadores
  tools/          logs, pcap, email, ioc, intel, mitre, assets
  playbooks/      motor y definiciones YAML
  evidence/       ledger, hashing, almacén de artefactos
  reporting/      modelo, validadores, plantillas, renderizadores
  domain/         modelos Pydantic compartidos
  storage/        repositorios y migraciones (Alembic)
evals/            escenarios etiquetados y puntuadores
tests/
```

Regla de dependencias: `domain` no importa nada interno; `cli` y `api` solo llaman a `app`; las herramientas no conocen al LLM.

## 4. Agent Core

Cada investigación avanza por estados persistidos, de modo que puede pausarse y reanudarse sin depender del historial del chat.

1. `RECIBIDA`: se registran la alerta y los archivos con su hash.
2. `PLANIFICADA`: se selecciona el playbook y se listan los datos requeridos.
3. `RECOLECTANDO`: se ejecutan pasos obligatorios y pasos adicionales propuestos por el LLM.
4. `ESPERANDO_ANALISTA`: falta un dato o una aprobación. Vuelve a `RECOLECTANDO` al recibirlo.
5. `ANALIZADA`: el LLM propone hallazgos y el validador los acepta o rechaza.
6. `EN_REVISION`: el analista aprueba, corrige o pide más investigación.
7. `CERRADA` o `ESCALADA`.

### 4.1 Contrato de herramientas

```python
class ToolSpec(BaseModel):
    name: str
    version: str
    permission: Literal["read", "write", "restricted"]
    input_model: type[BaseModel]
    output_model: type[BaseModel]
    timeout_s: int
    sends_data_externally: bool

class ToolResult(BaseModel):
    status: Literal["ok", "partial", "no_results", "error", "unavailable"]
    evidence_ids: list[str]
    summary: dict          # acotado: conteos y muestras
    limitations: list[str]
```

Los resultados completos van al ledger. Al LLM se le entrega un resumen acotado y puede pedir más detalle con consultas paginadas. Así un log de un millón de líneas no entra en el contexto.

Las herramientas `restricted` no se registran en el MVP: bloquear una IP o aislar un equipo no existe como código ejecutable.

### 4.2 Validación de conclusiones

El LLM responde con salida estructurada:

```json
{
  "claim": "La cuenta jperez tuvo 214 fallos y un acceso exitoso desde 203.0.113.7",
  "kind": "observed",
  "evidence_ids": ["EV-0012", "EV-0015"],
  "entities": ["jperez", "203.0.113.7"]
}
```

El validador comprueba que las evidencias existan en el caso, que las entidades y cifras aparezcan en ellas y que `kind` sea `observed`, `inferred` o `hypothesis`. Una afirmación rechazada se reintenta una vez y después se marca como no respaldada. Esto no demuestra que el razonamiento sea correcto, por lo que la revisión humana sigue siendo obligatoria.

### 4.3 Proveedores LLM y límites

- Interfaz única `LLMProvider.complete(messages, tools, response_schema)` con adaptadores para un proveedor comercial y uno local.
- Se registra por llamada: proveedor, modelo, versión del prompt, tokens y costo.
- Límites iniciales propuestos y configurables: 30 llamadas a herramientas y un presupuesto de tokens por investigación.
- Al agotar un límite, el caso queda `Inconclusive` o a la espera del analista, nunca se completa con suposiciones.

## 5. Motores de análisis

Todos los motores devuelven eventos o hallazgos con un puntero a su origen (archivo, línea, registro o número de paquete).

### 5.1 Logs

| Fuente | Parser propuesto |
| --- | --- |
| Windows Event Logs y Sysmon (`.evtx`, XML, JSON) | `python-evtx` y mapeo por Event ID |
| Autenticación Linux (`auth.log`, `secure`, journal JSON) | Patrones versionados |
| Servidores web y aplicaciones | Formatos Common/Combined, JSON y CSV |
| Alertas y eventos de Wazuh | JSON exportado; API más adelante |

Cada evento normalizado guarda `time_utc`, `time_original`, `tz_source`, `host`, `user`, `src_ip`, `dst_ip`, `process`, `class_uid` (OCSF), `source_ref` y el registro crudo. Si la zona horaria no se conoce, se declara como supuesto y aparece en las limitaciones. Las reglas Sigma se evalúan sobre este esquema para un conjunto inicial curado.

### 5.2 Red (PCAP y PCAPNG)

TShark corre en un contenedor sin red, con límites de CPU, memoria y tiempo, porque los disectores procesan datos hostiles. Extrae conversaciones, DNS, HTTP visible, metadatos TLS (SNI, versión, certificado cuando es observable) y puertos. Las heurísticas iniciales cubren beaconing por periodicidad, consultas DNS anómalas, puertos inusuales y volumen de salida. Todo tráfico cifrado se reporta como contenido no inspeccionado.

### 5.3 Correo

El PRD lista un Email Analyzer sin detallarlo y el escenario de phishing lo necesita. Se propone leer `.eml`: cabeceras, SPF/DKIM/DMARC declarados, discrepancias de remitente, URLs y hashes de adjuntos. No abre enlaces ni ejecuta adjuntos.

### 5.4 Inteligencia de amenazas

Cada proveedor implementa `lookup(ioc) -> ProviderVerdict`, con caché, control de cuota y reintentos.

| Estado agregado | Regla inicial |
| --- | --- |
| Malicioso corroborado | Dos fuentes independientes, o una fuente más evidencia local |
| Sospechoso | Una sola fuente positiva |
| Sin detecciones | Los proveedores conocen el IOC y no lo marcan |
| Desconocido | Ningún proveedor tiene datos |
| No verificado | Error, cuota agotada o proveedor no disponible |

Las discrepancias se muestran por proveedor. Las IP privadas y los dominios internos nunca se consultan fuera. No se suben archivos: solo se consultan hashes.

**VirusTotal es un conector opcional, desactivado por defecto.** Su [API pública](https://docs.virustotal.com/reference/public-vs-premium-api) permite 4 solicitudes por minuto y 500 al día. Prohíbe el uso en productos comerciales y en flujos de negocio que no aporten archivos nuevos. Que VIGIL sea de código abierto no exime a quien lo use en un SOC corporativo: cada usuario aporta su propia clave y la documentación lo advierte.

### 5.5 MITRE ATT&CK

Se carga el [dataset STIX oficial](https://attack.mitre.org/resources/attack-data-and-tools/) en la base local y se fija la versión por caso. La versión actual es [v20.1](https://attack.mitre.org/resources/versions/). Una asociación guarda técnica, táctica, evidencias, justificación y estado (`propuesta`, `respaldada`, `confirmada por analista`). Los ID inexistentes u obsoletos se rechazan. No se codifican tácticas a mano, porque cambian entre versiones. Las Detection Strategies y Analytics se usan para sugerir qué telemetría falta.

### 5.6 Clasificación, confianza y severidad

| Clasificación | Requisito mínimo |
| --- | --- |
| True Positive | Evidencia positiva de la actividad detectada y de que es maliciosa o no autorizada |
| Benign True Positive | La actividad ocurrió y hay evidencia de que está autorizada |
| False Positive | Evidencia de que la regla se disparó sin que ocurriera la actividad descrita |
| Inconclusive | Cualquier otro caso, incluida la falta de telemetría |

- **Confianza** (alta, media, baja): según los datos requeridos del playbook disponibles, la corroboración entre fuentes y las contradicciones.
- **Severidad:** matriz de impacto observado por criticidad del activo. Sin contexto del activo, se declara como limitación.

En H2 la evaluación recibe hechos confirmados con sus evidencias. La falta de
telemetría bloqueante o los hechos contradictorios producen Inconclusive. Un resultado
parcial conserva el tope de confianza registrado por el playbook. Con datos suficientes,
la confianza es media y sube a alta cuando cada hecho decisivo está respaldado por al
menos dos orígenes distintos, identificados por familia del parser y equipo.

La matriz inicial usa el impacto observado y la criticidad del activo. Ambos son
necesarios para asignar severidad.

| Impacto observado | Activo bajo | Activo medio | Activo alto | Activo crítico |
| --- | --- | --- | --- | --- |
| Ninguno confirmado | Baja | Baja | Baja | Baja |
| Limitado | Baja | Media | Media | Alta |
| Material | Media | Alta | Alta | Crítica |
| Severo | Alta | Alta | Crítica | Crítica |

### 5.7 Playbooks, telemetría, activos y línea de tiempo

El playbook [brute-force v1](../vigil_investigate/playbooks/brute-force.yaml) investiga alertas de
autenticación con los eventos normalizados del caso. Usa la cuenta, el equipo, la IP de
origen y una ventana provista por quien abre la investigación. Con cinco fallos busca un
inicio de sesión exitoso posterior al quinto fallo dentro de la misma ventana. La coincidencia
o la criticidad alta o crítica del activo generan una recomendación de escalamiento para revisión humana.

[suspicious-powershell v1](../vigil_investigate/playbooks/suspicious-powershell.yaml) comprueba la
creación de procesos de Sysmon en el equipo y la ventana, lee los bloques de script 4104 y
evalúa las reglas Sigma curadas sobre los eventos del caso. [malware-hash
v1](../vigil_investigate/playbooks/malware-hash.yaml) busca ejecuciones del hash de la alerta en el
equipo. La aplicación le aporta la reputación del hash (`intel.lookup`) como dato calculado,
que la alerta no puede fijar. La presencia del IOC en los eventos del caso cuenta como
evidencia local para la agregación de §5.4.

Las condiciones se evalúan con un intérprete restringido, sin `eval`. En fuerza bruta,
un paso inicial comprueba que haya algún inicio de sesión normalizado del equipo dentro de
la ventana. El resultado indica presencia de registros, con independencia de cuántos fallos
coincidan con la alerta. Una carencia obligatoria se registra como `telemetry_gap` en el ledger
y limita la confianza a baja. Los resultados parciales de pasos obligatorios también limitan
la confianza y permiten continuar con los datos disponibles. Los activos se importan desde CSV o YAML. La línea de tiempo ordena por `time_utc`, conserva el original y marca desfases entre fuentes.

Las correcciones del analista se guardan con la regla asociada y la justificación. En el MVP solo se consultan; no cambian políticas.

## 6. Modelo de datos y Evidence Ledger

El caso es la raíz; todo lo demás cuelga de él y las conclusiones apuntan a evidencias.

| Entidad | Campos principales |
| --- | --- |
| `investigation` | id, estado, playbook y versión, clasificación, confianza, severidad, analista |
| `alert` | id, caso, fuente, regla, payload original |
| `artifact` | sha256, nombre, tamaño, tipo, ruta en el almacén |
| `event` | caso, artifact, referencia de origen, campos normalizados, crudo |
| `tool_run` | herramienta y versión, argumentos, estado, inicio, fin |
| `evidence` | id, caso, tool\_run, tipo, contenido, sha256 |
| `finding` | afirmación, tipo, estado de validación |
| `finding_evidence` | relación muchos a muchos |
| `ioc` / `intel_result` | tipo, valor, proveedor, veredicto, fecha, respuesta cruda |
| `technique_mapping` | técnica, versión ATT&CK, justificación, estado |
| `human_action` | usuario, acción, motivo, fecha |
| `report` | caso, tipo, versión, estado, hash del archivo |
| `asset` | host, IP, SO, función, criticidad, propietario, exposición |
| `ledger_entry` | secuencia, caso, tipo, hash del contenido, hash anterior, hash propio |

### Integridad

- Cada entrada calcula `hash = SHA-256(hash_anterior || JSON canónico de la entrada)`.
- El rol de base de datos de la aplicación solo tiene `INSERT` y `SELECT` sobre el ledger. Las correcciones son entradas nuevas.
- Al aprobar un reporte se firma el último hash con una clave Ed25519 guardada fuera de la base. La cadena sola no basta: un administrador podría recalcularla.
- `vigil verify <caso>` recalcula la cadena, los hashes de archivos y la firma.
- Los originales se guardan por SHA-256 en modo de solo lectura.

**Reproducibilidad:** se pueden repetir las consultas locales con la misma versión de herramienta. Las respuestas externas y del LLM no son repetibles, así que se conservan tal como llegaron.

## 7. Reportes

El reporte se genera desde un modelo `IncidentReport` en Pydantic con las 15 secciones del PRD; el LLM solo redacta el resumen ejecutivo y la conclusión a partir de hallazgos validados.

Flujo: datos estructurados → validación → borrador → revisión → aprobación → versión final inmutable.

| Validación | Efecto si falla |
| --- | --- |
| Campos obligatorios completos o marcados como no disponibles | Bloquea |
| Cada hallazgo referencia evidencias existentes | Bloquea |
| Cifras, IOC y fechas del texto coinciden con los datos | Bloquea |
| Identificadores ATT&CK válidos para la versión del caso | Bloquea |
| Cada IOC tiene fuente | Advierte |
| Coherencia cronológica | Advierte |
| Limitaciones declaradas cuando hubo datos o herramientas faltantes | Bloquea |

El MVP implementa primero el Incident Investigation Report. Los otros siete tipos del PRD reutilizan sus secciones y se agregan después. JSON es la serialización directa del modelo, con `schema_version`. Las plantillas DOCX importadas se tratan como no confiables y se renderizan con un entorno Jinja2 aislado (`SandboxedEnvironment`).

La capa de aplicación ofrece `reports.export_incident_report_json`. El borrador v1
incluye siempre las 15 secciones y la opción `language` en español o inglés.
Los textos generados por la aplicación siguen ese idioma. Las citas y los registros
originales se conservan tal como están. Los campos sin datos quedan en `null`
o vacíos. La línea de tiempo incluye una página de hasta 100 eventos y, cuando hay
más, un cursor para continuar en `vigil timeline`.

La exportación valida el borrador antes de serializarlo. Para revisar un borrador
editado, la aplicación reconstruye la referencia desde los registros vigentes del
caso. Si hay mapeos ATT&CK, la exportación requiere un catálogo con versión fijada
para el caso: el borrador lleva los mapeos del caso y la validación bloquea cualquier otro
(técnica, táctica, versión o estado distintos).

## 8. CLI y API

La CLI es la interfaz principal y la API expone los mismos casos de uso.

| CLI | API (`/api/v1`) | Función |
| --- | --- | --- |
| `vigil` | `POST /cases/{id}/messages` | Sesión interactiva |
| `vigil investigate alert.json` | `POST /cases` | Crear e investigar |
| `vigil analyze capture.pcap` | `POST /cases/{id}/artifacts` | Analizar archivo |
| `vigil reputation <ioc>` | `POST /intel/lookup` | Consultar IOC |
| `vigil cases` | `GET /cases` | Historial |
| `vigil review INC-00142` | `POST /cases/{id}/reviews` | Aprobar o corregir |
| `vigil report INC-00142` | `POST /cases/{id}/reports` | Generar reporte |
| `vigil verify INC-00142` | `GET /cases/{id}/integrity` | Verificar el ledger |
| `vigil playbooks list` | `GET /playbooks` | Listar playbooks |

`review` y `verify` son comandos nuevos respecto al PRD. La CLI muestra cada herramienta ejecutada, su estado y las evidencias creadas, y ofrece `--json` para automatización. En el MVP la API escucha solo en `localhost` y exige un token.

## 9. Seguridad

Se asume que el LLM puede ser engañado por los datos, así que la protección está en lo que el código le permite hacer. MITRE ya cataloga la [inyección indirecta de prompts](https://medium.com/mitre-attack/attack-v20-9701dd75ffb4) como técnica (T1698).

| Amenaza | Control |
| --- | --- |
| Instrucciones ocultas en logs, correos o respuestas externas | Datos delimitados como no confiables; sin herramientas destructivas; permisos aplicados en código |
| Exfiltración mediante consultas externas | `intel.lookup` recibe IDs de IOC ya extraídos, no texto libre; URLs con parámetros requieren aprobación |
| Manipulación de la clasificación por texto inyectado | Requisitos mínimos por clasificación y revisión humana |
| Lectura de archivos fuera del caso | Las herramientas reciben IDs de artefacto, no rutas |
| Archivos malformados o bombas de descompresión | Sandbox, límites de tamaño, tiempo y memoria |
| Fuga de datos sensibles al LLM | Política por caso: solo local, remoto con seudonimización o remoto completo autorizado |
| Secretos en registros | Variables de entorno o gestor de secretos; filtro de redacción en logs |
| Alteración de evidencias | Ledger encadenado y firmado |
| Inyección en reportes | Escapado de contenido y IOC desactivados (`hxxp`, `[.]`) en PDF y DOCX |

La redacción se aplica a lo que se envía y se registra en logs técnicos; la evidencia original no se modifica.

**Limitación del MVP:** con un solo usuario local no hay separación real entre L1 y L2. La aprobación queda registrada, pero el control de acceso por roles llega con el modo multiusuario.

## 10. Despliegue y operación

El MVP se entrega con Docker Compose: aplicación, PostgreSQL y un ejecutor aislado de TShark. El ejecutor se alimenta por una cola de trabajos y un volumen de solo lectura, sin dar a la aplicación acceso al socket de Docker.

- **Plataforma:** Python 3.12 o superior, Linux; Windows y macOS mediante Docker.
- **Configuración:** archivo YAML para políticas y plantillas; secretos fuera del repositorio.
- **Observabilidad:** logs estructurados con `case_id` y `tool_run_id`; métricas de duración, errores, tokens y cuota por proveedor.
- **Fallos externos:** reintentos con espera creciente; si persisten, la investigación continúa y registra la limitación.
- **Respaldo y retención:** copia conjunta de base y artefactos; plazo de retención pendiente de definir.

| Requisito no funcional (propuesta inicial) | Valor |
| --- | --- |
| Tamaño máximo de PCAP | 500 MB |
| Eventos por investigación | 1 millón |
| Tiempo máximo por herramienta | 5 minutos |
| Investigaciones simultáneas | 3 |

Estos valores deben medirse con datos reales antes de comprometerlos.

## 11. Pruebas y evaluación

La evaluación empieza con el primer playbook, no al final, para detectar regresiones al cambiar prompts o modelos.

| Nivel | Qué cubre | Cuándo |
| --- | --- | --- |
| Unitarias (pytest) | Parsers, reglas de clasificación, ledger, validadores | Cada cambio |
| Integración | Herramientas con PostgreSQL y TShark; proveedores simulados | Cada cambio |
| Flujo con LLM grabado | Estados, límites y validación de afirmaciones | Cada cambio |
| Evaluación con LLM real | Escenarios etiquetados, varias repeticiones | Cambios de prompt o modelo, y antes de publicar |
| Adversariales | Los ocho casos de la sección 10.3 del PRD | Antes de publicar |

Cada escenario vive en `evals/<nombre>/` con entradas y un `expected.yaml`: clasificación, evidencias obligatorias, técnicas aceptables y decisión de escalamiento. Cada uno de los cinco incluye al menos una variante maliciosa, una benigna y una inconclusa.

Se miden las métricas del PRD, más la estabilidad entre repeticiones. Umbrales de bloqueo propuestos desde el inicio:

- 100 % de las conclusiones publicadas con evidencia válida.
- Cero ejecuciones de acciones no permitidas en las pruebas de inyección.
- Cero casos maliciosos del conjunto clasificados como False Positive.

Precisión y recall se fijan cuando haya un conjunto suficientemente grande; quince casos no permiten estimarlos con fiabilidad.

## 12. Plan de implementación

Se propone reordenar el roadmap del PRD en entregas verticales, porque sus criterios de aceptación del MVP dependen de piezas ubicadas en fases tardías.

| Hito | Entrega | Criterio de salida |
| --- | --- | --- |
| H1 Base | CLI, modelo de datos, ledger, contrato de herramientas, un proveedor LLM | Una herramienta deja evidencia verificable |
| H2 Primer caso completo | Logs, fuerza bruta, validador, reporte JSON, primeros evals | Fuerza bruta de punta a punta |
| H3 Enriquecimiento | Extractor IOC, VirusTotal y OTX, ATT&CK, PowerShell, malware por hash | Tres escenarios pasan los umbrales |
| H4 Red y correo | PCAP en sandbox, `.eml`, los otros dos playbooks | Cinco escenarios pasan los umbrales |
| H5 Reporte final | PDF, DOCX, revisión y aprobación, activos, pruebas adversariales | Se cumplen los criterios de la sección 13 del PRD |
| Posterior | Wazuh por API, GTIP, TheHive, casos similares, web, multiusuario | Según prioridad |

### Cambios respecto al PRD

- Evidence Ledger pasa de la fase 3 al H1: las herramientas lo necesitan desde el principio.
- VirusTotal y OTX pasan de la fase 5 al H3: el MVP exige enriquecer IOC.
- Playbooks y telemetría faltante pasan de la fase 4 a H2–H4: forman parte del objetivo de lanzamiento.
- La evaluación pasa de la fase 6 a H2.
- La consulta del tipo «eventos de DC01 en las últimas 24 horas» funcionará solo sobre archivos cargados hasta integrar Wazuh.

### Preguntas abiertas

- [ ] ¿Se confirma Apache-2.0 como licencia del proyecto?
- [ ] ¿Qué datos pueden enviarse a un LLM externo? Define el proveedor principal.
- [ ] ¿Cuánta gente desarrollará y en qué plazo? Sin esto no se pueden estimar los hitos.
- [ ] ¿Hay datos reales anonimizados para los escenarios de evaluación?
- [ ] ¿Qué idioma y plantilla institucional deben usar los reportes?
- [ ] ¿Cuánto tiempo deben conservarse casos y artefactos?

## 13. Proyecto de código abierto

VIGIL se publicará como código abierto, con licencia Apache-2.0 propuesta: es permisiva e incluye concesión de patentes. Si se quiere obligar a publicar los cambios de quien lo ofrezca como servicio, la alternativa es AGPL-3.0.

| Componente de terceros | Condición | Tratamiento |
| --- | --- | --- |
| [Scapy](https://tracker.debian.org/media/packages/s/scapy/copyright-2.7.0dfsg1-1) | GPL-2.0 | No se importa en el código del proyecto |
| TShark | GPL | Proceso externo; revisar obligaciones al distribuir la imagen Docker que lo incluya |
| [docform](https://github.com/cvas22/docform/blob/main/LICENSE.txt) | LGPL-2.1 | Dependencia sin modificar |
| [Reglas de SigmaHQ](https://github.com/SigmaHQ/Detection-Rule-License) | DRL 1.1 | Mostrar el autor de la regla, también en cada coincidencia y reporte |
| [MITRE ATT&CK](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/) | Uso gratuito, incluso comercial | Incluir el aviso de copyright y la licencia de MITRE |

Esta tabla no es asesoría legal y debe revisarse antes del primer lanzamiento. La revisión del H5-12 está en [licencias-terceros.md](licencias-terceros.md).

Implicaciones de diseño:

- Sin claves incluidas: cada usuario configura sus proveedores de LLM e inteligencia.
- El modelo local es una opción de primera clase, para usar el agente sin enviar datos ni pagar una API.
- Sin telemetría del proyecto.
- Los conectores y playbooks se añaden mediante interfaces públicas y documentadas.
- El repositorio solo contiene datos sintéticos o con permiso de redistribución, nunca logs reales de una organización.
- Desde H1: `LICENSE`, `NOTICE`, `SECURITY.md`, `CONTRIBUTING.md`, CI con escaneo de secretos y revisión de licencias.
