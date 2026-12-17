# Revisión de licencias de terceros

Revisión del H5-12, hecha el 9 de diciembre de 2026 sobre `main`. VIGIL se publica con
licencia Apache-2.0, y su [NOTICE](../NOTICE) reúne los avisos que exige el código de terceros.

> Esta revisión no es asesoría legal. Debe repetirse antes de cada lanzamiento y cada vez que
> cambie una dependencia de ejecución.

## 1. Política

La CI rechaza las dependencias de ejecución GPL o AGPL, directas o transitivas, con
[`scripts/check_licenses.py`](../scripts/check_licenses.py). LGPL se admite solo como
dependencia sin modificar, importada dinámicamente desde su paquete. Las dependencias del grupo
`dev`, como pytest, ruff, httpx y certifi (MPL-2.0), no se distribuyen con el producto.

## 2. Dependencias de Python en ejecución

Árbol resuelto desde `[project.dependencies]` con las versiones instaladas en la CI:

| Licencia | Paquetes |
| --- | --- |
| MIT, MIT-0, MIT-CMU | alembic, annotated-doc, annotated-types, anyio, cffi, charset-normalizer, fastapi, h11, mako, markdown-it-py, mdurl, pillow, pydantic, pydantic-core, python-docx, pyyaml, rich, sqlalchemy, typer, typing-inspection |
| BSD-2/3-Clause | click, colorama, idna, jinja2, lxml, markupsafe, pycparser, pygments, reportlab, starlette, uvicorn |
| Apache-2.0 | opentelemetry-api, python-evtx, python-multipart, tzdata; cryptography (Apache-2.0 o BSD-3-Clause) |
| ISC, PSF-2.0, dominio público | shellingham, typing-extensions, hexdump |
| **LGPL-2.1-only** | **docform** |
| **LGPL-3.0-only** | **psycopg** (y `psycopg-binary` si se instala) |

### docform (LGPL-2.1)

- **Origen:** continuación de docxtpl (python-docx-template), con la misma licencia.
- **Uso:** genera el informe DOCX a partir de la plantilla institucional. No se modifica ni se
  copia código suyo: se importa desde su paquete.
- **Obligaciones al redistribuir:**
  - conservar su aviso de licencia;
  - permitir que el usuario la reemplace por otra versión, lo que ya ocurre porque `pip` la
    instala como paquete aparte;
  - si algún día se modificara, publicar esos cambios bajo LGPL.

### psycopg (LGPL-3.0)

- **Uso:** el mismo patrón, como driver de PostgreSQL detrás de SQLAlchemy.
- **`psycopg-binary`:** incluye `libpq` (licencia PostgreSQL, permisiva) y OpenSSL (Apache-2.0).
- **Obligaciones:** las mismas que con docform. Si se distribuyera un ejecutable congelado
  (PyInstaller o similar), habría que conservar la posibilidad de sustituir la biblioteca.

## 3. TShark en la imagen del sandbox (GPL-2.0-or-later)

- **Cómo entra:** [`docker/tshark.Dockerfile`](../docker/tshark.Dockerfile) instala `tshark` desde
  los paquetes de Debian.
- **Por qué no contamina el código:** VIGIL nunca enlaza ni importa Wireshark.
  - El worker lo ejecuta como proceso aparte, en otro contenedor sin red.
  - El intercambio es por archivos (cola `pcap/inbox` y `pcap/outbox`).
  - El código del proyecto sigue siendo Apache-2.0.
- **Si se publica la imagen construida** (un registro de contenedores, por ejemplo), quien la
  distribuya debe:
  - ofrecer el código fuente correspondiente de TShark, Wireshark y sus bibliotecas GPL, en la
    versión exacta de la imagen. Basta con publicar junto a la imagen la referencia a los paquetes
    fuente de Debian (`apt-get source wireshark` con la misma versión) o una copia de ellos;
  - conservar los avisos de copyright de `/usr/share/doc/*/copyright`, que la imagen ya incluye.
- **Hoy:** el repositorio solo publica el `Dockerfile` y cada usuario construye la imagen, así que
  no hay distribución de binarios GPL.
- **Antes de publicar una imagen:** añadir esa oferta de fuentes.

La imagen principal (`Dockerfile`) no incluye TShark ni otros binarios GPL añadidos por el
proyecto. La imagen base `python:3.12-slim` trae paquetes de Debian con sus propias licencias,
como cualquier imagen basada en Debian.

## 4. Reglas de SigmaHQ (DRL 1.1)

- **Qué incluye el paquete:** siete reglas en
  [`vigil_investigate/tools/sigma/rules/`](../vigil_investigate/tools/sigma/rules/). Cada una conserva su `id`,
  su `author` y su `license`. El texto de la licencia está en `LICENSE-DRL-1.1.md`.
- **Atribución a los autores:** la DRL 1.1 exige mencionarlos en cada coincidencia que se muestre.
  `sigma.evaluate` devuelve el autor, el enlace a la regla y la licencia con cada coincidencia, y
  todo queda en el ledger. El NOTICE nombra la procedencia.
- **Falta:** el informe exportado todavía no muestra el autor junto a la coincidencia (§7).
- **Motor propio:** el evaluador es propio, porque el motor pySigma de referencia se distribuye
  bajo LGPL-2.1 y no hace falta.
- **Una regla nueva** debe conservar sus campos de autor y licencia; la prueba
  `tests/test_sigma.py` lo comprueba.

## 5. MITRE ATT&CK

- **Qué incluye el repositorio:** ningún bundle de ATT&CK. Cada usuario descarga el bundle STIX
  oficial y lo carga con `vigil attack load`; el catálogo queda en su base.
- **Qué publican los informes:** los ID, los nombres de técnicas y tácticas, y la versión de
  ATT&CK usada.
- **Condiciones de uso de MITRE:** permiten usar, reproducir y distribuir ATT&CK con el aviso de
  copyright y su licencia. Ese aviso se añadió al NOTICE.
- **Marcas:** el nombre «ATT&CK» se usa solo para identificar el marco, no como marca del
  producto.

## 6. Servicios externos

Las condiciones de servicios no son licencias de software, pero limitan el uso:

| Servicio | Condición relevante |
| --- | --- |
| VirusTotal (API pública) | Prohíbe el uso comercial y en productos; requiere una licencia premium para ese uso |
| AlienVault OTX | Requiere cuenta y clave propia; revisar sus términos para uso comercial |
| OpenRouter y proveedores de LLM | Cada usuario acepta los términos del proveedor; solo datos sintéticos en desarrollo (decisión del proyecto) |

VIGIL no incluye claves ni cuentas: cada usuario configura las suyas.

## 7. Pendiente antes de un lanzamiento

- [ ] Repetir la tabla de la §2 con `python scripts/check_licenses.py` y las versiones fijadas.
- [ ] Mostrar el autor y la licencia de cada regla Sigma con su coincidencia en el informe exportado (§4).
- [ ] Si se publica una imagen con TShark, añadir la oferta de código fuente (§3).
- [ ] Revisión por una persona con formación legal.
