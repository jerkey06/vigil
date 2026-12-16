"""Configuración desde el entorno y transacciones contra la base, para la CLI y la API."""

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import sqlalchemy as sa
from sqlalchemy.engine import Connection

from vigil_investigate.evidence.store import ArtifactStore
from vigil_investigate.i18n import tr
from vigil_investigate.settings import get_env


def required_env(name: str) -> str:
    value = get_env(name)
    if not value:
        raise RuntimeError(tr("Falta la variable de entorno {name}", name=name))
    return value


class Workspace:
    """La base de datos (usuario de vigil_app) y el almacén de originales."""

    def __init__(self, database_url: str, artifact_dir: Path) -> None:
        self.engine = sa.create_engine(database_url)
        self.store = ArtifactStore(artifact_dir)

    @classmethod
    def from_env(cls) -> "Workspace":
        """VIGIL_DATABASE_URL y VIGIL_ARTIFACT_DIR."""
        return cls(required_env("VIGIL_DATABASE_URL"), Path(required_env("VIGIL_ARTIFACT_DIR")))

    @contextmanager
    def transaction(self) -> Iterator[Connection]:
        """Se confirma al salir sin error; cualquier excepción la deshace entera."""
        try:
            with self.engine.begin() as conn:
                yield conn
        except sa.exc.OperationalError as e:
            detail = str(e.orig).splitlines()[0] if e.orig else type(e).__name__
            raise RuntimeError(
                tr("No se pudo conectar a la base de datos: {detail}", detail=detail)
            ) from None

    def close(self) -> None:
        self.engine.dispose()
