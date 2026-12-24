"""Punto de entrada de `vigil` y sus comandos para el analista.

Todo texto que viene de archivos o herramientas se imprime con markup=False: un nombre de
archivo como "[bold]…" no debe cambiar la salida.
"""

import getpass
import json as jsonlib
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Annotated, Literal

import typer
from rich.table import Table
from rich.text import Text

from vigil_investigate import __version__, i18n, observability
from vigil_investigate.app import (
    agent,
    captures,
    cases,
    config,
    database,
    emails,
    investigations,
    keychain,
    models,
    reports,
    workspace,
)
from vigil_investigate.app import assets as assets_uc
from vigil_investigate.app import attack as attack_app_uc
from vigil_investigate.app import corrections as corrections_app
from vigil_investigate.app import demo as demo_app
from vigil_investigate.app import doctor as doctor_app
from vigil_investigate.app import intel as intel_app
from vigil_investigate.app import review as review_app
from vigil_investigate.app import (
    setup as setup_app,
)
from vigil_investigate.app import timeline as timeline_app
from vigil_investigate.app import verify as verify_app
from vigil_investigate.branding import DESCRIPTOR, NAME, TAGLINE
from vigil_investigate.cli import theme
from vigil_investigate.cli.activity import Activity
from vigil_investigate.domain.models import Classification, Confidence, DataPolicy, Severity
from vigil_investigate.i18n import N_, tr
from vigil_investigate.settings import get_env


class _Group(typer.core.TyperGroup):
    """Grupo raíz que traduce la ayuda antes de leer los argumentos: --help no llega al arranque."""

    def main(self, *args, **kwargs):
        i18n.set_language(config.language())
        pending: list = [self]
        while pending:  # la ayuda se escribe en español; tr() la pasa al idioma de la interfaz
            cmd = pending.pop()
            cmd.help = cmd.help and tr(cmd.help)
            cmd.short_help = cmd.short_help and tr(cmd.short_help)
            for param in cmd.params:
                if getattr(param, "help", None):
                    param.help = tr(param.help)
            pending.extend(getattr(cmd, "commands", {}).values())
        return super().main(*args, **kwargs)


app = typer.Typer(
    cls=_Group,
    add_completion=False,
    help=f"{NAME} · {DESCRIPTOR}\n\n{TAGLINE}\n\nSin comando abre la sesión interactiva.",
)
playbooks_app = typer.Typer(help="Procedimientos de investigación disponibles.")
app.add_typer(playbooks_app, name="playbooks")
attack_app = typer.Typer(help="Catálogo MITRE ATT&CK versionado.")
app.add_typer(attack_app, name="attack")
assets_app = typer.Typer(help="Inventario de activos: criticidad para la severidad (CSV o YAML).")
app.add_typer(assets_app, name="assets")
secret_app = typer.Typer(help="Claves de API y otros secretos en el llavero del sistema.")
app.add_typer(secret_app, name="secret")
config_app = typer.Typer(help="Ajustes de config.toml: ver, cambiar o editar tras instalar.")
app.add_typer(config_app, name="config")
console = theme.VigilConsole()

ERRORS = (LookupError, RuntimeError, ValueError, OSError)
# Controles (salvo salto de línea y tabulador) y marcas de dirección del texto.
_UNSAFE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")

HELP = N_("""Escribe en lenguaje natural (p. ej. "investiga alerta.json con auth.log") o usa un comando:
  /nuevo            crea un caso y lo deja abierto
  /abrir <caso>     abre un caso existente
  /adjuntar <ruta>  añade y describe un original; analiza cabeceras y MIME si es correo
  /estado           estado, originales, herramientas ejecutadas y evidencias
  /politica [local|seudonimizado|remoto]
                    muestra o cambia a qué proveedores LLM pueden ir los datos
  /aprobar <IOC-…>  aprueba consultar fuera una URL con parámetros (intel.lookup)
  /verificar        verifica el ledger y los originales del caso
  /config [clave [valor]]
                    muestra los ajustes, uno solo, o lo cambia (p. ej. llm.model)
  /casos            lista los casos recientes
  /ayuda            esta ayuda
  /salir            termina (también Ctrl-D)""")


_POLICY_NAMES = {
    DataPolicy.LOCAL: N_("solo local"),
    DataPolicy.REMOTE_PSEUDONYMIZED: N_("remoto con seudonimización"),
    DataPolicy.REMOTE: N_("remoto"),
}
_POLICY_ARGS = {
    "local": DataPolicy.LOCAL,
    "seudonimizado": DataPolicy.REMOTE_PSEUDONYMIZED,
    "remote_pseudonymized": DataPolicy.REMOTE_PSEUDONYMIZED,
    "remoto": DataPolicy.REMOTE,
    "remote": DataPolicy.REMOTE,
}


def _analyst() -> str:
    # shortcut: identidad declarada (VIGIL_ANALYST o el usuario del sistema), no autenticada;
    # la API con token (H5-10) tendrá que verificarla.
    return get_env("VIGIL_ANALYST") or getpass.getuser()


def _fail(e: Exception) -> None:
    console.print(Text.assemble((tr("Error:"), "error"), f" {e}"))


def _show_version(value: bool) -> None:
    if value:
        typer.echo(f"vigil {__version__}")
        raise typer.Exit()


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    # is_eager: responde antes de leer la configuración, aunque esté rota.
    _version: Annotated[
        bool,
        typer.Option(
            "--version", callback=_show_version, is_eager=True, help="Muestra la versión y sale"
        ),
    ] = False,
    resume: Annotated[
        bool,
        typer.Option("--continue", "-c", help="Reanuda la última conversación en su caso"),
    ] = False,
) -> None:
    """Carga la configuración e inicia la sesión interactiva por defecto."""
    # Orden: el archivo antes que nada lea el entorno; el llavero antes de observability,
    # para que los logs también oculten los secretos.
    for step in (config.load, keychain.load, observability.configure):
        try:
            step()
        except (ValueError, OSError) as e:
            # config y doctor tienen que poder arrancar con el archivo roto: son el arreglo.
            if ctx.invoked_subcommand not in ("config", "doctor"):
                _fail(e)
                raise typer.Exit(2) from None
            if ctx.invoked_subcommand == "config":
                _warn(str(e))
    i18n.set_language(get_env("VIGIL_LANGUAGE"))
    console.apply(get_env("VIGIL_THEME"))
    if resume and ctx.invoked_subcommand is not None:
        _fail(ValueError(tr("--continue abre la sesión: no se combina con un comando")))
        raise typer.Exit(2)
    if ctx.invoked_subcommand is None:
        if _first_run():
            if not _interactive():
                _fail(RuntimeError(tr("{name} no está configurado: ejecuta vigil init", name=NAME)))
                raise typer.Exit(2)
            console.print(
                tr("Primera vez con {name}: vamos a configurarlo.", name=NAME), markup=False
            )
            init()
            return
        session(resume)


def _interactive() -> bool:
    return sys.stdin.isatty()


def _first_run() -> bool:
    """Sin config.toml y sin base: ni vigil init ni Compose (que da VIGIL_DATABASE_URL)."""
    return not config.config_path().is_file() and not get_env("VIGIL_DATABASE_URL")


# --- Sesión interactiva ---


class Session:
    def __init__(self, ws: workspace.Workspace) -> None:
        self.ws = ws
        self.agent = agent.Agent(ws, _analyst())

    @property
    def case_id(self) -> str | None:
        return self.agent.case_id

    @case_id.setter
    def case_id(self, value: str | None) -> None:
        self.agent.case_id = value

    def handle(self, line: str) -> bool:
        """Ejecuta una línea. Devuelve False para terminar."""
        command, _, arg = line.strip().partition(" ")
        arg = arg.strip().strip("\"'")
        if not command:
            return True
        if not command.startswith("/"):
            try:
                self.talk(line.strip())
            except ERRORS as e:
                _fail(e)
            return True
        if command == "/salir":
            return False
        handler = {
            "/nuevo": self.new_case,
            "/abrir": self.open_case,
            "/adjuntar": self.attach,
            "/estado": self.status,
            "/politica": self.policy,
            "/aprobar": self.approve,
            "/verificar": self.verify,
            "/casos": self.recent,
            "/config": self.config,
            "/ayuda": lambda _: console.print(tr(HELP), markup=False, highlight=False),
        }.get(command)
        if handler is None:
            console.print(
                tr("Comando desconocido: {command} (/ayuda)", command=command), markup=False
            )
            return True
        try:
            handler(arg)
        except ERRORS as e:
            _fail(e)
        return True

    def resume(self) -> None:
        case_id = self.agent.resume()
        if case_id is None:
            console.print(tr("No hay ninguna conversación que reanudar."), markup=False)
            return
        console.print(tr("Caso activo: {case_id}", case_id=case_id), style="muted", markup=False)
        last = self.agent.last_exchange()
        if last is None:
            console.print(
                tr("La conversación guardada no puede salir con la política actual del caso."),
                style="warn",
                markup=False,
            )
            return
        console.print(_plain(f"vigil> {last[0]}"), style="muted", highlight=False)
        console.print(_plain(last[1]), highlight=False)

    def talk(self, text: str) -> None:
        self.agent.analyst = _analyst()  # /config puede haberlo cambiado
        before = self.case_id
        try:
            with Activity(console, _plain) as activity:

                def confirm(question: str) -> bool:
                    with activity.paused():
                        return _confirm(question)

                def finished(name: str, error: str | None) -> None:
                    _show_agent_tool(name, error)
                    activity.thinking()

                reply = self.agent.ask(
                    text,
                    finished,
                    confirm,
                    _show_destination,
                    activity.tool,
                    activity.text if console.is_terminal else None,
                )
        finally:
            if self.case_id != before:
                console.print(
                    tr("Caso activo: {case_id}", case_id=self.case_id), style="muted", markup=False
                )
        if reply.text or not reply.interrupted:
            console.print(_plain(reply.text or tr("(sin texto)")), highlight=False)
        if reply.interrupted:
            console.print(
                tr("Interrumpido. Lo que ya había terminado se conserva."),
                style="warn",
                markup=False,
            )
        if reply.unknown_citations:
            console.print(
                tr(
                    "⚠ La respuesta cita evidencias que no existen en el caso: {ids}",
                    ids=", ".join(reply.unknown_citations),
                ),
                style="warn",
                markup=False,
            )

    def _case(self) -> str:
        if self.case_id is None:
            raise LookupError(tr("No hay un caso abierto: usa /nuevo o /abrir <caso>"))
        return self.case_id

    def new_case(self, _: str) -> None:
        with self.ws.transaction() as conn:
            case = cases.open_case(conn, _analyst())
        self.case_id = case.id
        console.print(
            tr(
                "Caso [bold]{case_id}[/bold] creado ({case_state}, política de datos: {policy}).",
                case_id=case.id,
                case_state=case.state,
                policy=tr(_POLICY_NAMES[case.data_policy]),
            )
        )

    def open_case(self, arg: str) -> None:
        if not arg:
            raise ValueError(tr("Uso: /abrir <caso>"))
        with self.ws.transaction() as conn:
            st = cases.case_status(conn, arg)
        self.case_id = st.case.id
        console.print(
            tr(
                "Caso {case_id} abierto ({case_state}).",
                case_id=st.case.id,
                case_state=st.case.state,
            ),
            markup=False,
        )

    def attach(self, arg: str) -> None:
        if not arg:
            raise ValueError(tr("Uso: /adjuntar <ruta>"))
        case_id = self._case()
        with self.ws.transaction() as conn:
            item, results = cases.attach(conn, self.ws.store, case_id, Path(arg).expanduser())
        console.print(
            tr(
                "Original {item_id}: {item_name} ({size_bytes} bytes)",
                item_id=item.id,
                item_name=item.name,
                size_bytes=item.size_bytes,
            ),
            markup=False,
        )
        console.print(f"sha256 {item.sha256}", highlight=False)
        for name, result in results.items():
            _show_tool(name, result)

    def status(self, _: str) -> None:
        case_id = self._case()
        with self.ws.transaction() as conn:
            st = cases.case_status(conn, case_id)
        console.print(
            tr(
                "[bold]{case_id}[/bold] — {case_state} · política de datos: {policy}",
                case_id=st.case.id,
                case_state=st.case.state,
                policy=tr(_POLICY_NAMES[st.case.data_policy]),
            ),
            highlight=False,
        )
        if st.reason:
            console.print(tr("  motivo: {reason}", reason=st.reason), markup=False)
        for a in st.artifacts:
            console.print(
                tr(
                    "  original {a_id}: {a_name} ({size_bytes} bytes)",
                    a_id=a.id,
                    a_name=a.name,
                    size_bytes=a.size_bytes,
                ),
                markup=False,
            )
        for r in st.tool_runs:
            evs = ", ".join(r.evidence_ids) or tr("sin evidencias")
            console.print(f"  {r.id} {r.tool_name}: {r.status} → {evs}", markup=False)

    def policy(self, arg: str) -> None:
        case_id = self._case()
        if not arg:
            with self.ws.transaction() as conn:
                st = cases.case_status(conn, case_id)
            name = tr(_POLICY_NAMES[st.case.data_policy])
            console.print(
                tr("Política de datos de {case_id}: {name}", case_id=case_id, name=name),
                markup=False,
            )
            return
        target = _POLICY_ARGS.get(arg.lower())
        if target is None:
            raise ValueError(tr("Uso: /politica [local|seudonimizado|remoto]"))
        with self.ws.transaction() as conn:
            case = cases.set_data_policy(conn, case_id, target, _analyst())
        console.print(
            tr(
                "Política de datos de {case_id}: {policy}",
                case_id=case.id,
                policy=tr(_POLICY_NAMES[target]),
            ),
            markup=False,
        )
        if target is DataPolicy.REMOTE:
            console.print(
                tr("Los datos del caso pueden ir a proveedores remotos: solo datos sintéticos.")
            )
        elif target is DataPolicy.REMOTE_PSEUDONYMIZED:
            console.print(
                tr(
                    "Usuarios, equipos, correos, IP internas y dominios internos salen con "
                    "seudónimo; el resto del texto sale tal cual: solo datos sintéticos."
                )
            )

    def approve(self, arg: str) -> None:
        if not arg:
            raise ValueError(tr("Uso: /aprobar <IOC-…>"))
        case_id = self._case()
        with self.ws.transaction() as conn:
            value = cases.approve_intel_lookup(conn, case_id, arg.strip(), _analyst())
        console.print(
            tr("Aprobada la consulta externa de {ioc}: {value}", ioc=arg.strip(), value=value),
            markup=False,
        )

    def verify(self, _: str) -> None:
        case_id = self._case()
        with self.ws.transaction() as conn:
            report = verify_app.verify_case(conn, self.ws.store, case_id)
        _show_report(report)

    def recent(self, _: str) -> None:
        with self.ws.transaction() as conn:
            items = cases.list_cases(conn)
        _show_cases(items)

    def config(self, arg: str) -> None:
        key, _, value = arg.partition(" ")
        if not key:
            _show_config()
        elif not value:
            _show_config_value(key)
        else:
            _set_config(key, value.strip().strip("\"'"))


def session(resume: bool = False) -> None:
    try:
        ws = workspace.Workspace.from_env()
    except ERRORS as e:
        _fail(e)
        raise typer.Exit(2) from None
    s = Session(ws)
    console.print(tr("{name} — sesión interactiva. /ayuda lista los comandos.", name=NAME))
    console.print(TAGLINE, style="muted", markup=False)
    try:
        if resume:
            try:
                s.resume()
            except ERRORS as e:
                _fail(e)
        while True:
            try:
                line = console.input("[accent]vigil>[/accent] ")
            except (EOFError, KeyboardInterrupt):
                console.print()
                break
            try:
                if not s.handle(line):
                    break
            except KeyboardInterrupt:  # un comando con /: su transacción se deshizo
                console.print(tr("Interrumpido."), style="warn", markup=False)
    finally:
        ws.close()


def _plain(text: str) -> Text:
    """Texto del modelo o de un archivo: sin markup, secuencias de terminal ni giros bidi."""
    return Text(_UNSAFE.sub("", text))


def _confirm(question: str) -> bool:
    """Permiso para una acción del agente. Enter, Ctrl-C o el fin de la entrada son un no."""
    console.print(_plain(f"? {question}"), style="warn")
    try:
        answer = console.input(tr("  ¿Lo autorizas? (s/N) "), markup=False)
    except (EOFError, KeyboardInterrupt):
        console.print()
        return False
    return answer.strip().lower() in ("s", "si", "sí", "y", "yes")


def _show_destination(to: agent.Destination) -> None:
    host = to.host or "?"
    if not to.remote:
        where = tr("en esta máquina ({host})", host=host)
    elif to.pseudonymized:
        where = tr("sale a {host}, con seudónimos", host=host)
    else:
        where = tr("sale a {host}, sin seudónimos", host=host)
    console.print(
        _plain(f"{theme.ARROW} {to.model} · {where}"), style="warn" if to.remote else "muted"
    )


def _show_agent_tool(name: str, error: str | None) -> None:
    # El nombre lo propone el modelo y el error puede incluir datos de un archivo.
    status = tr("error: {error}", error=error) if error else "ok"
    line = f"{theme.BULLET} {name} {theme.ARROW} {status}"
    console.print(_plain(line), style="error" if error else "ok")


def _show_tool(name: str, r) -> None:
    style = "ok" if r.status == "ok" else "warn" if r.tool_run_id else "error"
    run = r.tool_run_id or tr("rechazada")
    console.print(
        f"[{style}]{theme.BULLET}[/{style}] {name} {theme.ARROW} {r.status} ({run})",
        highlight=False,
    )
    for key, value in r.summary.items():
        console.print(f"    {key}: {value}", markup=False)
    for ev in r.evidence_ids:
        console.print(tr("    evidencia {ev}", ev=ev), markup=False)
    for lim in r.limitations:
        console.print(f"    {theme.WARN} {lim}", markup=False)


def _show_report(report: verify_app.VerifyReport) -> None:
    if report.ok:
        console.print(
            f"[ok]{theme.OK}[/ok]",
            tr(
                "{case_id}: íntegro ({ledger_entries} entradas del ledger, {artifacts} artefactos)",
                case_id=report.case_id,
                ledger_entries=report.ledger_entries,
                artifacts=report.artifacts,
            ),
            highlight=False,
        )
        if report.signed_by:
            console.print(
                tr("  versión final firmada con {signed_by}", signed_by=report.signed_by),
                markup=False,
            )
        if report.agent_actions:
            console.print(
                tr(
                    "  {n} acciones del agente, todas con la petición que las originó",
                    n=len(report.agent_actions),
                ),
                markup=False,
                highlight=False,
            )
    else:
        console.print(
            f"[error]{theme.FAIL}[/error]",
            tr(
                "{case_id}: {problems} problema(s)",
                case_id=report.case_id,
                problems=len(report.problems),
            ),
        )
        for p in report.problems:
            console.print(f"  - {p}", markup=False)


def _show_cases(items: list) -> None:
    if not items:
        console.print(tr("No hay casos."))
        return
    table = Table(tr("Caso"), tr("Estado"), tr("Analista"), tr("Creado"), tr("Actualizado"))
    for c in items:
        table.add_row(
            c.id,
            c.state.value,
            Text(c.analyst or "—"),  # viene del entorno: sin markup
            f"{c.created_at:%Y-%m-%d %H:%M}",
            f"{c.updated_at:%Y-%m-%d %H:%M}",
        )
    console.print(table)


# --- Comandos ---


@app.command("cases")
def cases_cmd(
    limit: Annotated[int, typer.Option(min=1, help="Número máximo de casos")] = 50,
    json: Annotated[bool, typer.Option("--json", help="Salida JSON para automatización")] = False,
) -> None:
    """Lista los casos, del más reciente al más antiguo."""
    try:
        ws = workspace.Workspace.from_env()
        try:
            with ws.transaction() as conn:
                items = cases.list_cases(conn, limit)
        finally:
            ws.close()
    except ERRORS as e:
        _fail(e)
        raise typer.Exit(2) from None
    if json:
        typer.echo("[" + ",".join(c.model_dump_json() for c in items) + "]")
    else:
        _show_cases(items)


@app.command()
def verify(
    case_id: Annotated[str, typer.Argument(help="ID del caso, p. ej. INC-00142")],
    json: Annotated[bool, typer.Option("--json", help="Salida JSON para automatización")] = False,
) -> None:
    """Verifica la cadena del ledger y los hashes de los originales del caso."""
    try:
        report = verify_app.verify(case_id)
    except ERRORS as e:
        _fail(e)
        raise typer.Exit(2) from None

    if json:
        typer.echo(report.model_dump_json(indent=2))
    else:
        _show_report(report)
    raise typer.Exit(0 if report.ok else 1)


_CAPTURE_ERRORS = {
    "invalid_capture": N_("Captura inválida o truncada. Se esperaba PCAP o PCAPNG."),
    "too_large": N_("La captura supera el límite de 500 MB."),
    "packet_limit": N_("La captura supera el límite de un millón de paquetes."),
    "output_limit": N_("La salida del análisis supera el límite."),
    "timeout": N_("TShark agotó el tiempo de procesamiento."),
    "failed": N_("El ejecutor aislado no pudo completar el análisis."),
}

_FINDING_NAMES = {
    "beaconing": N_("Actividad periódica"),
    "anomalous_dns": N_("Consulta DNS anómala"),
    "unusual_port": N_("Puerto de destino inusual"),
    "outbound_volume": N_("Volumen de salida"),
}


def _analyze_email(path: Path, json: bool) -> None:
    try:
        result = emails.analyze(path)
    except ERRORS as e:
        typer.echo(tr("Error al analizar el correo. {e}", e=e), err=True)
        raise typer.Exit(2) from None

    data = result.data
    if json:
        typer.echo(
            jsonlib.dumps(
                {
                    "status": result.status,
                    "analysis": data.model_dump(mode="json") if data is not None else None,
                    "limitations": result.limitations,
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    if data is None:
        if not json:
            for line in result.limitations:
                typer.echo(line, err=True)
        raise typer.Exit(1)
    if json:
        return

    console.print(
        tr(
            "Correo · {headers} cabeceras · {urls} URLs · {attachments} adjuntos",
            headers=len(data.headers),
            urls=len(data.urls),
            attachments=len(data.attachments),
        ),
        markup=False,
    )
    console.print(tr("Autenticación declarada, sin verificación."), markup=False)
    for claim in data.authentication_claims:
        console.print(f"{claim.method.upper()} {claim.result} · {claim.source_ref}", markup=False)
    for item in data.sender_mismatches:
        refs = ", ".join(item.source_refs)
        console.print(
            tr(
                "Dominios distintos · {from_domain} → {compared_domain} · {refs}",
                from_domain=item.from_domain,
                compared_domain=item.compared_domain,
                refs=refs,
            ),
            markup=False,
        )
    for line in data.limitations:
        console.print(line, markup=False)


@app.command()
def analyze(
    path: Annotated[
        Path, typer.Argument(help="Ruta de una captura PCAP, PCAPNG o correo .eml", dir_okay=False)
    ],
    json: Annotated[bool, typer.Option("--json", help="Análisis completo en JSON")] = False,
) -> None:
    """Analiza un correo local o una captura con TShark aislado."""
    if path.suffix.casefold() == ".eml":
        _analyze_email(path, json)
        return

    try:
        result = captures.analyze(path)
    except ERRORS as e:
        typer.echo(tr("Error al analizar la captura. {e}", e=e), err=True)
        raise typer.Exit(2) from None

    if json:
        typer.echo(jsonlib.dumps(result.document(), ensure_ascii=False, indent=2))

    analysis = result.analysis
    if analysis is None:
        if not json:
            typer.echo(tr(_CAPTURE_ERRORS[result.status]), err=True)
        raise typer.Exit(1)
    if json:
        return

    console.print(
        tr(
            "{packets} paquetes · {conversations} conversaciones · "
            "{dns} DNS · {http} HTTP · {tls} TLS",
            packets=result.packets,
            conversations=len(analysis.conversations),
            dns=len(analysis.dns),
            http=len(analysis.http),
            tls=len(analysis.tls),
        ),
        markup=False,
    )
    console.print(tr("Contenido cifrado no inspeccionado."), markup=False)
    if analysis.limited:
        console.print(tr("Se alcanzaron límites en ") + ", ".join(analysis.limited), markup=False)
    if not analysis.findings:
        console.print(tr("Sin indicios en el tráfico observado."), markup=False)
        return

    table = Table(tr("Indicio"), tr("Detalle"), tr("Tramas"))
    for item in analysis.findings:
        if item.kind == "anomalous_dns":
            detail = item.query_name
        else:
            detail = f"{item.source_ip} → {item.destination_ip}"
            if item.kind in ("beaconing", "unusual_port"):
                detail += f" · {item.transport.upper()}/{item.destination_port}"
            if item.kind == "beaconing":
                detail += tr(" · cada {period_ms} ms", period_ms=item.period_ms)
            if item.kind == "outbound_volume":
                detail += f" · {item.bytes_out} bytes"
        table.add_row(
            tr(_FINDING_NAMES[item.kind]), Text(detail), ", ".join(map(str, item.packets))
        )
    console.print(table)


@app.command()
def investigate(
    alert_path: Annotated[
        Path, typer.Argument(help="Alerta JSON", exists=True, dir_okay=False, readable=True)
    ],
    log: Annotated[
        list[Path] | None,
        typer.Option(
            "--log",
            help="Log Linux, Windows (.evtx o .xml), web Common/Combined, "
            "aplicaciones JSON/CSV o Wazuh JSON. Se puede repetir.",
            exists=True,
            dir_okay=False,
            readable=True,
        ),
    ] = None,
    artifact: Annotated[
        Path | None,
        typer.Option(
            "--artifact",
            help="Captura PCAP/PCAPNG o correo .eml del caso.",
            exists=True,
            dir_okay=False,
            readable=True,
        ),
    ] = None,
    json: Annotated[bool, typer.Option("--json", help="Salida JSON para automatización")] = False,
) -> None:
    """Crea un caso local y ejecuta el playbook de la alerta con los archivos indicados."""
    try:
        ws = workspace.Workspace.from_env()
        try:
            with ws.transaction() as conn:
                result = investigations.investigate_alert(
                    conn, ws.store, alert_path, log or (), _analyst(), artifact_path=artifact
                )
        finally:
            ws.close()
    except ERRORS as e:
        typer.echo(tr("Error al investigar la alerta. {e}", e=e), err=True)
        raise typer.Exit(2) from None

    if json:
        typer.echo(result.model_dump_json(indent=2))
        return
    _show_investigation(result)


def _show_investigation(result) -> None:
    case = result.case
    console.print(
        tr("Caso {case_id} · {case_state}", case_id=case.id, case_state=case.state), markup=False
    )
    if case.classification is not None:
        console.print(
            tr("Clasificación {classification}", classification=case.classification), markup=False
        )
    for run in result.tool_runs:
        refs = ", ".join(run.evidence_ids) or tr("sin evidencias")
        console.print(f"{run.tool_name} · {run.status} · {refs}", markup=False)
    for gap in result.telemetry_gaps:
        fields = f" ({', '.join(gap.fields)})" if gap.fields else ""
        console.print(f"{gap.message}{fields}", markup=False)
    for reason in result.escalation_reasons:
        console.print(tr("Escalamiento recomendado · {reason}", reason=reason), markup=False)


@app.command()
def report(
    case_id: Annotated[str, typer.Argument(help="ID del caso")],
    report_format: Annotated[
        Literal["json", "pdf", "docx"], typer.Option("--format", help="Formato del informe")
    ] = "json",
    language: Annotated[
        Literal["es", "en"] | None,
        typer.Option("--language", help="Idioma del informe; por omisión, el de la interfaz"),
    ] = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Ruta de salida", dir_okay=False)
    ] = None,
    template: Annotated[
        Path | None, typer.Option("--template", help="Plantilla institucional DOCX", dir_okay=False)
    ] = None,
) -> None:
    """Valida y exporta el borrador del informe."""
    language = language or ("en" if i18n.language() == "en" else "es")
    try:
        if template is not None:
            if report_format != "docx":
                raise ValueError(tr("--template requiere --format docx"))
            if (
                output is not None
                and output.expanduser().resolve() == template.expanduser().resolve()
            ):
                raise ValueError(tr("La salida debe ser distinta de la plantilla DOCX"))
        ws = workspace.Workspace.from_env()
        try:
            with ws.transaction() as conn:
                if report_format == "docx":
                    data = reports.export_incident_report_docx(
                        conn, case_id, language=language, template=template
                    )
                elif report_format == "pdf":
                    data = reports.export_incident_report_pdf(conn, case_id, language=language)
                else:
                    data = reports.export_incident_report_json(conn, case_id, language=language)
        finally:
            ws.close()
        if output is not None:
            target = output.expanduser()
            with TemporaryDirectory(dir=target.parent) as directory:
                staged = Path(directory) / "report"
                staged.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
                staged.replace(target)
        else:
            typer.echo(data, nl=False)
    except ERRORS as e:
        typer.echo(tr("Error al exportar el informe. {e}", e=e), err=True)
        raise typer.Exit(2) from None


@attack_app.command("load")
def attack_load(
    path: Annotated[
        Path, typer.Argument(help="Bundle STIX oficial, p. ej. enterprise-attack-20.1.json")
    ],
    version: Annotated[
        str | None, typer.Option(help="Versión, solo si el bundle no la declara")
    ] = None,
) -> None:
    """Carga un catálogo ATT&CK. Una versión cargada no se reemplaza."""
    try:
        ws = workspace.Workspace.from_env()
        try:
            with ws.transaction() as conn:
                catalog, new = attack_app_uc.load_catalog(conn, path.expanduser(), version)
        finally:
            ws.close()
    except ERRORS as e:
        _fail(e)
        raise typer.Exit(2) from None
    retired = sum(t.deprecated or t.revoked for t in catalog.techniques)
    state = tr("cargado") if new else tr("ya estaba cargado")
    console.print(
        tr(
            "{catalog_name} {version} {state}: {techniques} técnicas "
            "({retired} obsoletas o revocadas), {tactics} tácticas.",
            catalog_name=catalog.name,
            version=catalog.version,
            state=state,
            techniques=len(catalog.techniques),
            retired=retired,
            tactics=len(catalog.tactics),
        ),
        markup=False,
    )
    console.print(f"sha256 {catalog.sha256}", highlight=False)


@attack_app.command("list")
def attack_list() -> None:
    """Versiones de ATT&CK cargadas; los casos nuevos fijan la más reciente."""
    try:
        ws = workspace.Workspace.from_env()
        try:
            with ws.transaction() as conn:
                loaded = attack_app_uc.versions(conn)
        finally:
            ws.close()
    except ERRORS as e:
        _fail(e)
        raise typer.Exit(2) from None
    console.print(
        ", ".join(loaded) if loaded else tr("No hay catálogos cargados: usa vigil attack load")
    )


@assets_app.command("import")
def assets_import(
    path: Annotated[Path, typer.Argument(help="Inventario .csv, .yaml o .yml", dir_okay=False)],
) -> None:
    """Importa o actualiza activos por nombre de equipo. Los casos anteriores no cambian."""
    try:
        ws = workspace.Workspace.from_env()
        try:
            with ws.transaction() as conn:
                new, updated = assets_uc.import_inventory(conn, path)
        finally:
            ws.close()
    except ERRORS as e:
        _fail(e)
        raise typer.Exit(2) from None
    console.print(
        tr(
            "Inventario importado: {new} activos nuevos, {updated} actualizados.",
            new=new,
            updated=updated,
        )
    )


@assets_app.command("list")
def assets_list(
    json: Annotated[bool, typer.Option("--json", help="Salida JSON para automatización")] = False,
) -> None:
    """Lista el inventario de activos."""
    try:
        ws = workspace.Workspace.from_env()
        try:
            with ws.transaction() as conn:
                items = assets_uc.list_assets(conn)
        finally:
            ws.close()
    except ERRORS as e:
        _fail(e)
        raise typer.Exit(2) from None
    if json:
        typer.echo("[" + ",".join(a.model_dump_json() for a in items) + "]")
        return
    if not items:
        console.print(tr("No hay activos: usa vigil assets import <archivo>"))
        return
    table = Table(
        tr("Equipo"), tr("Criticidad"), tr("IP"), tr("Función"), tr("Propietario"), tr("Expuesto")
    )
    for a in items:
        table.add_row(
            Text(a.hostname),  # viene de un archivo: sin markup
            a.criticality.value,
            str(a.ip or "—"),
            Text(a.function or "—"),
            Text(a.owner or "—"),
            tr("sí") if a.internet_exposed else tr("no"),
        )
    console.print(table)


@attack_app.command("telemetry")
def attack_telemetry(
    case_id: Annotated[str, typer.Argument(help="ID del caso")],
    json: Annotated[bool, typer.Option("--json", help="Salida JSON para automatización")] = False,
) -> None:
    """Sugiere la telemetría que falta para detectar las técnicas mapeadas en el caso."""
    try:
        ws = workspace.Workspace.from_env()
        try:
            with ws.transaction() as conn:
                suggestions, limitations = attack_app_uc.missing_telemetry(conn, case_id)
        finally:
            ws.close()
    except ERRORS as e:
        _fail(e)
        raise typer.Exit(2) from None
    if json:
        data = {"suggestions": [s.model_dump() for s in suggestions], "limitations": limitations}
        typer.echo(jsonlib.dumps(data, indent=2, ensure_ascii=False))
        return
    if not suggestions and not limitations:
        console.print(
            tr("Sin sugerencias: no hay técnicas mapeadas o su telemetría ya está en el caso.")
        )
    if suggestions:
        table = Table(
            tr("Técnica"), tr("Data component"), tr("Fuentes de registro"), tr("Plataformas")
        )
        for s in suggestions:
            table.add_row(
                s.technique_id,
                Text(s.data_component),
                Text("\n".join(s.log_sources)),
                Text(", ".join(s.platforms) or "—"),
            )
        console.print(table)
    for line in limitations:
        console.print(line, markup=False)


@playbooks_app.command("list")
def playbooks_list(
    json: Annotated[bool, typer.Option("--json", help="Salida JSON para automatización")] = False,
) -> None:
    """Lista los playbooks incluidos con su versión."""
    installed = investigations.list_playbooks()
    if json:
        typer.echo(jsonlib.dumps([{"id": name, "version": version} for name, version in installed]))
        return
    for name, version in installed:
        typer.echo(f"{name} · v{version}")


@app.command()
def timeline(
    case_id: Annotated[str, typer.Argument(help="ID del caso")],
    limit: Annotated[int, typer.Option(min=1, max=100, help="Eventos por página")] = 50,
    cursor: Annotated[
        str | None, typer.Option(help="Objeto JSON next_cursor de la página anterior")
    ] = None,
    json: Annotated[bool, typer.Option("--json", help="Salida JSON para automatización")] = False,
) -> None:
    """Muestra los eventos del caso por hora UTC y conserva la hora de cada fuente."""
    try:
        ws = workspace.Workspace.from_env()
        try:
            with ws.transaction() as conn:
                page = timeline_app.case_timeline(conn, case_id, limit=limit, cursor=cursor)
        finally:
            ws.close()
    except ERRORS as e:
        _fail(e)
        raise typer.Exit(2) from None

    if json:
        typer.echo(page.model_dump_json(indent=2))
        return
    if not page.events:
        console.print(tr("No hay eventos en esta página del caso."))
        return

    table = Table(
        tr("Hora UTC"),
        tr("Hora original"),
        tr("Zona"),
        tr("Equipo"),
        tr("Usuario"),
        tr("Resultado"),
        tr("Origen"),
    )
    for item in page.events:
        table.add_row(
            item.time_utc.isoformat(),
            Text(item.time_original),
            item.tz_source.value,
            Text(item.host or "—"),
            Text(item.user or "—"),
            tr(_EVENT_STATUS.get(item.status_id, "—")),
            Text(f"{item.artifact_id} · {item.source_ref} ({item.parser})"),
        )
    console.print(table)
    if any(item.tz_source == "assumed" for item in page.events):
        console.print(tr("Zona desconocida en algunos registros. Se supuso UTC al normalizarlos."))
    for warning in page.warnings:
        console.print(tr("Advertencia · {detail}", detail=warning.detail), markup=False)
    if page.next_cursor is not None:
        console.print(tr("Cursor para la página siguiente"))
        console.print(page.next_cursor.model_dump_json(), markup=False)


_EVENT_STATUS = {0: N_("Desconocido"), 1: N_("Éxito"), 2: N_("Fallo"), 99: N_("Otro")}

_STATUS = {
    "corroborated": N_("malicioso corroborado"),
    "suspicious": N_("sospechoso (una sola fuente)"),
    "no_detections": N_("sin detecciones"),
    "unknown": N_("desconocido"),
    "unverified": N_("no verificado"),
}


@app.command()
def reputation(
    ioc: Annotated[str, typer.Argument(help="IP, dominio, URL, hash o correo (admite hxxp, [.])")],
    permitir_parametros: Annotated[
        bool,
        typer.Option(
            "--permitir-parametros", help="Aprueba enviar una URL con parámetros o fragmento"
        ),
    ] = False,
    json: Annotated[bool, typer.Option("--json", help="Salida JSON para automatización")] = False,
) -> None:
    """Consulta la reputación de un IOC en los proveedores de VIGIL_INTEL_PROVIDERS."""
    try:
        ws = workspace.Workspace.from_env()
        try:
            with ws.transaction() as conn:
                result = intel_app.check_reputation(conn, ioc, permitir_parametros)
        finally:
            ws.close()
    except ERRORS as e:
        _fail(e)
        raise typer.Exit(2) from None

    if json:
        typer.echo(result.model_dump_json(indent=2))
        return
    console.print(f"{result.ioc_kind} {result.ioc_value}", markup=False, highlight=False)
    table = Table(tr("Proveedor"), tr("Veredicto"), tr("Detecciones"), tr("Referencia"))
    for v in result.providers:
        hits = (
            "—" if v.detections is None else f"{v.detections}" + (f"/{v.total}" if v.total else "")
        )
        table.add_row(
            v.provider + (tr(" (caché)") if v.cached else ""),
            v.verdict.value,
            hits,
            Text(v.reference or v.error or "—"),
        )
    console.print(table)
    console.print(
        tr("Estado agregado: [bold]{status}[/bold]", status=tr(_STATUS[result.status])),
        highlight=False,
    )
    for line in (*result.discrepancies, *result.limitations):
        console.print(line, markup=False, highlight=False)


@app.command()
def api(
    host: Annotated[
        str, typer.Option(help="Solo loopback: 127.0.0.1, ::1 o localhost")
    ] = "127.0.0.1",
    port: Annotated[int, typer.Option(min=1, max=65535)] = 8765,
) -> None:
    """Levanta la API local (/api/v1) con token Bearer (VIGIL_API_TOKEN, 32 caracteres o más)."""
    from vigil_investigate.api import server  # FastAPI solo se importa si se usa

    try:
        server.check_loopback(host)
        console.print(
            tr("API en http://{host}:{port}/api/v1 (Ctrl+C para detener)", host=host, port=port),
            markup=False,
        )
        server.serve(host, port)
    except ERRORS as e:
        _fail(e)
        raise typer.Exit(2) from None


@app.command()
def llm(
    text: Annotated[str, typer.Argument(help="Mensaje para el modelo (solo datos sintéticos)")],
    model: Annotated[
        str | None, typer.Option(help="ID del modelo, p. ej. openai/gpt-4o-mini")
    ] = None,
    system: Annotated[str | None, typer.Option(help="Mensaje de sistema")] = None,
    json: Annotated[bool, typer.Option("--json", help="Salida JSON para automatización")] = False,
) -> None:
    """Prueba un modelo con un mensaje, fuera de cualquier caso. Usa VIGIL_LLM_MODEL por defecto."""
    try:
        response = models.try_model(text, model, system)
    except ERRORS as e:
        _fail(e)
        raise typer.Exit(2) from None
    if json:
        typer.echo(response.model_dump_json(indent=2))
        return
    console.print(response.content or tr("(sin texto)"), markup=False, highlight=False)
    u = response.usage
    cost = (
        tr("costo desconocido")
        if u.cost_micro is None
        else tr("{credits:.6f} créditos", credits=u.cost_micro / 1_000_000)
    )
    via = (
        tr(" vía {provider}", provider=response.upstream_provider)
        if response.upstream_provider
        else ""
    )
    # Text y no markup: el nombre del modelo y del proveedor vienen de la respuesta.
    console.print(
        Text(
            f"{response.provider}/{response.model}{via} · {u.input_tokens} + "
            f"{u.output_tokens} tokens · {cost}",
            style="muted",
        ),
        highlight=False,
    )


def _show_corrections(records: list[corrections_app.CorrectionRecord]) -> None:
    if not records:
        console.print(tr("No hay correcciones registradas."))
        return
    table = Table(
        tr("Caso"), tr("Fecha"), tr("Analista"), tr("Regla"), tr("Cambios"), tr("Justificación")
    )
    for r in records:
        changes = "\n".join(
            f"{field}: {c.before or '—'} → {c.after}" for field, c in r.changes.items()
        )
        table.add_row(
            r.case_id,
            f"{r.created_at:%Y-%m-%d %H:%M}",
            Text(r.analyst),  # texto del analista: sin markup
            Text(r.rule),
            Text(changes),
            Text(r.reason),
        )
    console.print(table)
    repeated = [p for p in corrections_app.patterns(records) if p.count > 1]
    if repeated:
        console.print(tr("Patrones recurrentes (solo consulta; no cambian reglas ni políticas):"))
        for p in repeated:
            console.print(
                f"  {p.count}× {p.rule} · {p.field}: {p.change.before or '—'} → "
                f"{p.change.after} ({', '.join(p.cases)})",
                markup=False,
            )


@app.command()
def corrections(
    rule: Annotated[str | None, typer.Option("--regla", "--rule", help="Solo esta regla")] = None,
    analyst: Annotated[
        str | None, typer.Option("--analista", "--analyst", help="Solo este analista")
    ] = None,
    case_id: Annotated[str | None, typer.Option("--caso", "--case", help="Solo este caso")] = None,
    limit: Annotated[int, typer.Option(min=1, help="Número máximo de correcciones")] = 200,
    json: Annotated[bool, typer.Option("--json", help="Salida JSON para automatización")] = False,
) -> None:
    """Consulta las correcciones de los analistas: regla corregida, cambios y justificación."""
    try:
        ws = workspace.Workspace.from_env()
        try:
            with ws.transaction() as conn:
                records = corrections_app.list_corrections(
                    conn, rule=rule, analyst=analyst, case_id=case_id, limit=limit
                )
        finally:
            ws.close()
    except ERRORS as e:
        _fail(e)
        raise typer.Exit(2) from None
    if json:
        typer.echo(
            '{"corrections":['
            + ",".join(r.model_dump_json() for r in records)
            + '],"patterns":['
            + ",".join(p.model_dump_json() for p in corrections_app.patterns(records))
            + "]}"
        )
    else:
        _show_corrections(records)


_REVIEW_STATE = {
    "CERRADA": N_("aprobado y cerrado"),
    "ESCALADA": N_("escalado"),
    "RECOLECTANDO": N_("devuelto a investigación"),
}


def _show_review(view: review_app.ReviewView) -> None:
    case, a = view.case, view.assessment
    console.print(
        tr("Caso {case_id} · {case_state}", case_id=case.id, case_state=case.state), markup=False
    )
    if a is None:
        console.print(tr("Sin evaluación registrada."))
    else:
        severity = a.severity or tr("sin severidad")
        console.print(
            tr(
                "Clasificación {classification} · confianza {confidence} · {severity}",
                classification=a.classification,
                confidence=a.confidence,
                severity=severity,
            ),
            markup=False,
        )
        console.print(tr("Regla {rule}: {reason}", rule=a.rule, reason=a.reason), markup=False)
        for item in a.limitations:
            console.print(tr("Limitación · {item}", item=item), markup=False)
    if view.corrections:
        console.print(tr("Correcciones del analista: {corrections}", corrections=view.corrections))
    for reason in view.escalation_reasons:
        console.print(tr("Escalamiento recomendado · {reason}", reason=reason), markup=False)
    for issue in view.report_issues:
        console.print(tr("Bloquea la aprobación · {issue}", issue=issue), markup=False)
    for warning in view.report_warnings:
        console.print(tr("Advertencia · {detail}", detail=warning.detail), markup=False)


@app.command()
def review(
    case_id: Annotated[str, typer.Argument(help="ID del caso")],
    approve: Annotated[
        bool, typer.Option("--aprobar", "--approve", help="Aprueba el informe y cierra el caso")
    ] = False,
    escalate: Annotated[
        bool,
        typer.Option("--escalar", "--escalate", help="Aprueba y escala el caso (con --motivo)"),
    ] = False,
    more: Annotated[
        str | None,
        typer.Option("--mas", "--more", help="Pide más investigación, con el motivo"),
    ] = None,
    classification: Annotated[
        Classification | None,
        typer.Option("--clasificacion", "--classification", help="Corrige la clasificación"),
    ] = None,
    confidence: Annotated[
        Confidence | None, typer.Option("--confianza", "--confidence", help="Corrige la confianza")
    ] = None,
    severity: Annotated[
        Severity | None, typer.Option("--severidad", "--severity", help="Corrige la severidad")
    ] = None,
    reason: Annotated[
        str | None,
        typer.Option("--motivo", "--reason", help="Justificación de la corrección o del escalado"),
    ] = None,
    json: Annotated[bool, typer.Option("--json", help="Salida JSON para automatización")] = False,
) -> None:
    """Revisa un caso analizado: corrige la evaluación, aprueba, escala o pide más investigación.

    Sin opciones solo muestra el resumen. Queda en human_action y en el ledger.
    """
    decisions = [
        d for d, on in (("approve", approve), ("escalate", escalate), ("more", more)) if on
    ]
    correcting = any(v is not None for v in (classification, confidence, severity))
    try:
        if len(decisions) > 1:
            raise ValueError(tr("Elige una sola decisión: --aprobar, --escalar o --mas"))
        correction = (
            review_app.Correction(
                classification=classification,
                confidence=confidence,
                severity=severity,
                reason=reason or "",
            )
            if correcting
            else None
        )
        ws = workspace.Workspace.from_env()
        try:
            with ws.transaction() as conn:
                if correction is not None:
                    review_app.correct_case(conn, case_id, _analyst(), correction)
                if decisions:
                    note = more if decisions[0] == "more" else reason
                    review_app.decide_case(conn, case_id, _analyst(), decisions[0], note)
                view = review_app.review_summary(conn, case_id)
        finally:
            ws.close()
    except ERRORS as e:
        typer.echo(tr("Error al revisar el caso. {e}", e=e), err=True)
        raise typer.Exit(2) from None

    if json:
        typer.echo(view.model_dump_json(indent=2))
        return
    if correction is not None:
        console.print(tr("Evaluación corregida."))
    if decisions:
        console.print(
            tr("Caso {state}.", state=tr(_REVIEW_STATE.get(view.case.state, view.case.state))),
            markup=False,
        )
    _show_review(view)


@app.command()
def keygen(
    path: Annotated[
        Path,
        typer.Argument(
            help="Ruta de la clave privada; la pública queda en <ruta>.pub", dir_okay=False
        ),
    ],
) -> None:
    """Crea la clave Ed25519 que firma los casos aprobados. Guárdala fuera de la base."""
    try:
        fingerprint = verify_app.generate_signing_key(path)
    except ERRORS as e:
        _fail(e)
        raise typer.Exit(2) from None
    console.print(
        tr("Clave de firma creada: {path} (pública: {path}.pub)", path=path), markup=False
    )
    console.print(tr("Huella {fingerprint}", fingerprint=fingerprint), markup=False)
    console.print(
        tr(
            "Para aprobar casos: VIGIL_SIGNING_KEY=<ruta>. Para verificarlos sin la privada: "
            "VIGIL_SIGNING_PUBLIC_KEY=<ruta>.pub"
        ),
        markup=False,
    )


_SECRET_NAME = typer.Argument(help="Variable, p. ej. OPENROUTER_API_KEY", show_default=False)


@secret_app.command("set")
def secret_set(name: Annotated[str, _SECRET_NAME]) -> None:
    """Guarda un secreto; el valor se pide sin mostrarlo o se lee de stdin, nunca como argumento."""
    try:
        keychain.check_name(name)
        # Con tubería (scripts), una línea de stdin: getpass lee la consola y se quedaría esperando.
        tty = sys.stdin.isatty()
        value = typer.prompt(name, hide_input=True) if tty else sys.stdin.readline().strip()
        where = keychain.store(name, value)
    except ERRORS as e:
        _fail(e)
        raise typer.Exit(2) from None
    console.print(tr("{name} guardado en el {where}.", name=name, where=where), markup=False)


@secret_app.command("delete")
def secret_delete(name: Annotated[str, _SECRET_NAME]) -> None:
    """Borra un secreto del llavero y del archivo de respaldo."""
    try:
        removed = keychain.remove(name)
    except ERRORS as e:
        _fail(e)
        raise typer.Exit(2) from None
    console.print(
        tr("{name} borrado del {removed}.", name=name, removed=tr(" y del ").join(map(tr, removed)))
        if removed
        else tr("{name} no estaba guardado.", name=name),
        markup=False,
    )


@secret_app.command("list")
def secret_list() -> None:
    """De dónde sale cada secreto (entorno, llavero o archivo), sin mostrar su valor."""
    for name, source in keychain.sources().items():
        console.print(f"{name:24} {tr(source)}", markup=False)


# --- Asistente de configuración (H6-05) ---


def _warn(message: str) -> None:
    console.print(Text.assemble((tr("Aviso:"), "warn"), f" {message}"))


def _split(text: str | None) -> list[str] | None:
    return None if text is None else [part.strip() for part in text.split(",") if part.strip()]


def _current(key: str, values: dict[str, object], default: object = None) -> object:
    """Valor de partida de una pregunta: lo ya elegido, el de la configuración o el defecto."""
    if key in values:
        return values[key]
    raw = get_env(config.KEYS[key])
    if not raw:
        return default
    if key in ("general.internal_domains", "intel.providers"):
        return _split(raw)
    if key.startswith("limits."):
        return int(raw) if raw.isdigit() else default
    return raw


def _ask_secret(name: str, check: bool) -> str | None:
    """Pide, comprueba y guarda en el llavero una clave. Devuelve la nueva o None si no cambia."""
    if get_env(name) and not typer.confirm(
        tr("{name} ya está guardada. ¿Cambiarla?", name=name), default=False
    ):
        return None
    optional = name in setup_app.OPTIONAL_KEYS
    while True:
        value = typer.prompt(
            tr("{name} (Enter para omitir)", name=name) if optional else name,
            hide_input=True,
            default="" if optional else None,
            show_default=False,
        ).strip()
        if not value:
            return None
        if check:
            try:
                setup_app.check_key(name, value)
            except ValueError as e:
                _fail(e)
                continue
            except setup_app.Unreachable as e:
                _warn(tr("no se pudo comprobar la clave ({e}); se guarda igual", e=e))
        console.print(
            tr("{name} guardado en el {where}.", name=name, where=keychain.store(name, value)),
            markup=False,
        )
        return value


def _models(provider: str, local_url: str | None, api_key: str | None) -> list[str]:
    try:
        return setup_app.list_models(provider, local_url, api_key)
    except setup_app.Unreachable as e:
        _warn(tr("no se pudo leer la lista de modelos ({e}); no se comprueba el nombre", e=e))
        return []


def _ask_model(
    provider: str, local_url: str | None, api_key: str | None, default: object, check: bool
) -> str:
    models = _models(provider, local_url, api_key) if check else []
    if provider == "local" and models:
        console.print(tr("Modelos del servidor local: ") + ", ".join(models), markup=False)
    if not default:
        default = models[0] if provider == "local" and models else setup_app.DEFAULT_MODEL
    while True:
        model = typer.prompt(tr("Modelo"), default=default).strip()
        try:
            if models:
                setup_app.check_model(model, models)
        except ValueError as e:
            _fail(e)
            continue
        return model


def _wizard(values: dict[str, object], fixed: set[str], check: bool) -> None:
    """Pregunta, en orden, todo lo que no vino en las opciones; escribe en values."""

    def ask(key: str, text: str, default: object, valid=None) -> object:
        """Repite la pregunta hasta que valid (si hay) acepte la respuesta."""
        while key not in fixed:
            # Con Enter, prompt devuelve el defecto tal cual (puede ser un int).
            answer = str(typer.prompt(text, default=_current(key, values, default)))
            try:
                values[key] = valid(answer) if valid else answer.strip()
                break
            except ValueError as e:
                _fail(e)
        return values[key]

    def choose(key: str, text: str, default: str) -> object:
        options = config.CHOICES[key]

        def valid(answer: str) -> str:
            if answer.strip() not in options:
                raise ValueError(tr("elige uno de {options}", options=", ".join(options)))
            return answer.strip()

        return ask(key, f"{text} ({', '.join(options)})", default, valid)

    def positive(answer: str) -> int:
        if not answer.strip().isdigit() or int(answer) < 1:
            raise ValueError(tr("escribe un entero mayor que cero"))
        return int(answer)

    console.print(
        tr("[bold]{name}[/bold] · configuración. Enter acepta el valor entre corchetes.", name=NAME)
    )
    i18n.set_language(str(choose("general.language", tr("Idioma"), "es")))
    choose("ui.theme", tr("Apariencia"), "auto")
    provider = choose("llm.provider", tr("Proveedor del modelo"), "openrouter")
    if provider == "local":
        ask("llm.local_url", tr("URL del servidor local"), setup_app.DEFAULT_URL)
        local_url = str(values["llm.local_url"])
        api_key = get_env("VIGIL_LOCAL_LLM_API_KEY")
    else:
        local_url = None
        api_key = _ask_secret("OPENROUTER_API_KEY", check) or get_env("OPENROUTER_API_KEY")
    if "llm.model" not in fixed:
        current = _current("llm.model", values)
        values["llm.model"] = _ask_model(provider, local_url, api_key, current, check)
    policy = choose(
        "general.data_policy",
        tr("Política de datos"),
        "local" if provider == "local" else "remote_pseudonymized",
    )
    if provider != "local" and policy == "local":
        _warn(tr("con la política local el modelo remoto no recibirá datos de los casos"))
    ask("general.analyst", tr("Nombre del analista"), getpass.getuser())
    ask("general.artifact_dir", tr("Carpeta de originales"), str(config.data_dir() / "artefactos"))
    if "general.internal_domains" not in fixed:
        domains = _current("general.internal_domains", values, [])
        text = typer.prompt(
            tr("Dominios internos, separados por comas (nunca se consultan fuera)"),
            default=",".join(domains),
            show_default=bool(domains),
        )
        values["general.internal_domains"] = _split(text)
    if "intel.providers" not in fixed:
        active = _current("intel.providers", values, [])
        chosen = []
        for name, secret in setup_app.INTEL.items():
            question = tr(
                "¿Consultar la reputación de los IOC en {name}? (salen de esta máquina)", name=name
            )
            if typer.confirm(question, default=name in active):
                _ask_secret(secret, check)
                chosen.append(name)
        values["intel.providers"] = chosen
    limits = setup_app.default_limits()
    ask(
        "limits.max_tool_calls",
        tr("Máximo de herramientas por caso"),
        limits.max_tool_calls,
        positive,
    )
    ask("limits.max_tokens", tr("Máximo de tokens por caso"), limits.max_tokens, positive)


def _missing_secrets(values: dict[str, object]) -> list[str]:
    provider = _current("llm.provider", values, "openrouter")
    needed = [] if provider == "local" else ["OPENROUTER_API_KEY"]
    intel = _current("intel.providers", values, [])
    needed += [setup_app.INTEL[n] for n in setup_app.INTEL if n in intel]
    return [n for n in needed if n not in setup_app.OPTIONAL_KEYS and not get_env(n)]


@app.command()
def init(
    yes: Annotated[
        bool, typer.Option("--yes", "-y", help="Sin preguntas: solo las opciones y --from-file")
    ] = False,
    from_file: Annotated[
        Path | None,
        typer.Option("--from-file", help="config.toml de partida", exists=True, dir_okay=False),
    ] = None,
    language: Annotated[Literal["es", "en"] | None, typer.Option(help="Idioma")] = None,
    theme: Annotated[
        Literal["auto", "dark", "light", "plain"] | None, typer.Option(help="Apariencia")
    ] = None,
    provider: Annotated[
        Literal["openrouter", "local"] | None, typer.Option(help="Proveedor del modelo")
    ] = None,
    model: Annotated[str | None, typer.Option(help="p. ej. openai/gpt-4o-mini")] = None,
    local_url: Annotated[str | None, typer.Option(help="URL del servidor local")] = None,
    data_policy: Annotated[
        Literal["local", "remote_pseudonymized", "remote"] | None,
        typer.Option(help="Política de datos de los casos nuevos"),
    ] = None,
    analyst: Annotated[str | None, typer.Option(help="Nombre del analista")] = None,
    internal_domains: Annotated[str | None, typer.Option(help="Separados por comas")] = None,
    intel_providers: Annotated[
        str | None, typer.Option(help="otx, virustotal o ambos; vacío para ninguno")
    ] = None,
    max_tool_calls: Annotated[int | None, typer.Option(min=1, help="Por caso")] = None,
    max_tokens: Annotated[int | None, typer.Option(min=1, help="Por caso")] = None,
    managed_db: Annotated[
        bool | None,
        typer.Option(
            "--managed-db/--no-managed-db",
            help=f"Crea o arranca PostgreSQL en Docker ({database.CONTAINER}) y lo migra",
            show_default=False,
        ),
    ] = None,
    check: Annotated[
        bool, typer.Option("--check/--no-check", help="Comprueba claves y modelo en línea")
    ] = True,
) -> None:
    """Configura idioma, apariencia, modelo, claves, política de datos, límites y la base.

    Pregunta lo que no viene en las opciones y lo guarda en config.toml.

    Las claves van al llavero del sistema. Con --yes no pregunta ni pide claves: vigil secret set.
    """
    given = {
        "general.language": language,
        "ui.theme": theme,
        "llm.provider": provider,
        "llm.model": model,
        "llm.local_url": local_url,
        "general.data_policy": data_policy,
        "general.analyst": analyst,
        "general.internal_domains": _split(internal_domains),
        "intel.providers": _split(intel_providers),
        "limits.max_tool_calls": max_tool_calls,
        "limits.max_tokens": max_tokens,
    }
    given = {key: value for key, value in given.items() if value is not None}
    try:
        values = config.read(from_file) if from_file else {}
        values.update(given)
        if not yes:
            _wizard(values, set(given), check)
            if managed_db is None:
                # Por omisión sí, salvo que ya haya otra base configurada (p. ej. Compose).
                default = not get_env("VIGIL_DATABASE_URL") or bool(
                    get_env("VIGIL_DATABASE_OWNER_URL")
                )
                managed_db = typer.confirm(
                    tr(
                        "¿Preparar la base de datos PostgreSQL en Docker ({container})?",
                        container=database.CONTAINER,
                    ),
                    default=default,
                )
        elif check and "llm.model" in values:
            chosen = str(_current("llm.provider", values, "openrouter"))
            url = _current("llm.local_url", values)
            secret = "VIGIL_LOCAL_LLM_API_KEY" if chosen == "local" else "OPENROUTER_API_KEY"
            if found := _models(chosen, url, get_env(secret)):
                setup_app.check_model(str(values["llm.model"]), found)
        if managed_db and not _current("general.artifact_dir", values):
            values["general.artifact_dir"] = str(config.data_dir() / "artefactos")
        path = config.save(values)
    except ERRORS as e:
        _fail(e)
        raise typer.Exit(2) from None
    console.print(tr("Configuración guardada en {path}.", path=path), markup=False)
    if managed_db:
        _managed_db()
    for name in _missing_secrets(values):
        _warn(tr("falta {name}: guárdala con vigil secret set {name}", name=name))
    console.print(
        tr("Listo. Prueba vigil demo con un caso sintético, o escribe vigil para abrir la sesión."),
        markup=False,
    )


def _managed_db() -> None:
    console.print(
        tr(
            "Preparando PostgreSQL en Docker ({container}); la primera vez descarga "
            "{image} y tarda unos minutos.",
            container=database.CONTAINER,
            image=database.IMAGE,
        ),
        markup=False,
    )
    try:
        db = database.setup()
    except ERRORS as e:
        _fail(e)
        console.print(tr("Corrígelo y repite: vigil init --yes --managed-db"), markup=False)
        raise typer.Exit(2) from None
    what = tr("creada") if db.created else tr("arrancada")
    console.print(
        tr(
            "Base de datos {what} en 127.0.0.1:{port}, migrada y con el usuario de la "
            "aplicación; las contraseñas están en el llavero.",
            what=what,
            port=db.port,
        ),
        markup=False,
    )


# --- Ajustes después de instalar (H6-06) ---

_CONFIG_KEY = typer.Argument(help="Clave sección.clave, p. ej. llm.model", show_default=False)


def _show_config() -> None:
    console.print(tr("Archivo: {config_path}", config_path=config.config_path()), markup=False)
    for key in config.KEYS:
        value = get_env(config.KEYS[key]) or ""
        console.print(f"{key:24} {config.origin(key):32} {value}", markup=False)


def _show_config_value(key: str) -> None:
    config.check_key(key)
    console.print(get_env(config.KEYS[key]) or "", markup=False)


def _set_config(key: str, value: str) -> None:
    path, shadowed = config.set_value(key, value)
    if key == "general.language" and not shadowed:
        i18n.set_language(value)
    if key == "ui.theme" and not shadowed:
        console.apply(value)
    console.print(tr("{key} guardado en {path}.", key=key, path=path), markup=False)
    if shadowed:
        _warn(
            tr(
                "la variable de entorno {shadowed} sigue mandando sobre el archivo",
                shadowed=shadowed,
            )
        )


@config_app.command("list")
def config_list() -> None:
    """Cada ajuste con su valor efectivo y de dónde sale (archivo, entorno o sin definir)."""
    _show_config()


@config_app.command("get")
def config_get(key: Annotated[str, _CONFIG_KEY]) -> None:
    """Valor efectivo de un ajuste (vacío si no está definido)."""
    try:
        _show_config_value(key)
    except ERRORS as e:
        _fail(e)
        raise typer.Exit(2) from None


@config_app.command("set")
def config_set(
    key: Annotated[str, _CONFIG_KEY],
    value: Annotated[str, typer.Argument(help="Listas separadas por comas", show_default=False)],
) -> None:
    """Guarda un ajuste en config.toml. Los secretos van con vigil secret set."""
    try:
        _set_config(key, value)
    except ERRORS as e:
        _fail(e)
        raise typer.Exit(2) from None


def _editor() -> list[str]:
    command = os.environ.get("VISUAL") or os.environ.get("EDITOR")
    if not command:
        return ["notepad"] if sys.platform == "win32" else ["vi"]
    # En Windows, shlex no posix conserva las comillas de "C:\Program Files\…".
    return [part.strip('"') for part in shlex.split(command, posix=sys.platform != "win32")]


@config_app.command("edit")
def config_edit() -> None:
    """Abre config.toml en $VISUAL o $EDITOR (Bloc de notas o vi si no hay) y lo valida al salir."""
    path = config.config_path()
    try:
        if not path.is_file():
            path = config.save({})  # crea el archivo, partiendo del anterior si existe
        # El editor lo elige el propio analista en su entorno; no hay entrada de terceros.
        subprocess.run([*_editor(), str(path)], check=True)
        config.read(path)
    except subprocess.CalledProcessError as e:
        _fail(
            RuntimeError(tr("el editor terminó con código {returncode}", returncode=e.returncode))
        )
        raise typer.Exit(2) from None
    except ERRORS as e:
        _fail(e)
        console.print(
            tr("Corrige el archivo con vigil config edit: así no arrancará."), markup=False
        )
        raise typer.Exit(2) from None
    console.print(tr("{path} es válido.", path=path), markup=False)


# --- Diagnóstico (H6-07) ---

_CHECK_MARK = {"ok": N_("ok"), "aviso": N_("aviso"), "fallo": N_("fallo")}


@app.command()
def doctor(
    check: Annotated[
        bool, typer.Option("--check/--no-check", help="Comprueba claves y modelo en línea")
    ] = True,
) -> None:
    """Diagnostica Python, configuración, Docker, base de datos, TShark, claves y modelo.

    Cada fallo trae el arreglo sugerido. Sale con código 1 si algo falla.
    """
    checks = doctor_app.run(online=check)
    for c in checks:
        mark = (f"{tr(_CHECK_MARK[c.status]):<5}", theme.STATUS[c.status])
        console.print(Text.assemble(mark, f" {c.name}: {c.detail}"))
        if c.fix and c.status != "ok":
            console.print(f"{'':6}{theme.ARROW} {c.fix}", markup=False, highlight=False)
    failed = sum(c.status == "fallo" for c in checks)
    warned = sum(c.status == "aviso" for c in checks)
    console.print(
        tr("{failed} fallos, {warned} avisos.", failed=failed, warned=warned), markup=False
    )
    if failed:
        raise typer.Exit(1)


# --- Demo (H6-09) ---


@app.command()
def demo() -> None:
    """Investiga un caso sintético de fuerza bruta SSH para probar VIGIL en un minuto."""
    console.print(
        tr(
            "Alerta de demostración: {files} "
            "(fuerza bruta SSH, datos sintéticos; nada sale de la máquina).",
            files=tr(" con ").join(demo_app.FILES),
        ),
        markup=False,
    )
    try:
        ws = workspace.Workspace.from_env()
        try:
            with ws.transaction() as conn:
                result = demo_app.investigate(conn, ws.store, _analyst())
        finally:
            ws.close()
    except ERRORS as e:
        _fail(e)
        console.print(tr("Comprueba la instalación con vigil doctor."), markup=False)
        raise typer.Exit(2) from None
    _show_investigation(result)
    case_id = result.case.id
    steps = [
        (f"vigil review {case_id}", tr("revisar y decidir")),
        (f"vigil report {case_id} --format pdf", tr("informe")),
        (f"vigil verify {case_id}", tr("verificar el ledger")),
        (tr("vigil, y luego /abrir {case_id}", case_id=case_id), tr("seguir en la sesión")),
    ]
    console.print(tr("\nSiguientes pasos:"), markup=False)
    for command, what in steps:
        console.print(f"  {command:42} {what}", markup=False, highlight=False)
