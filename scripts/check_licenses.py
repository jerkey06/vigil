"""Lista las licencias de las distribuciones instaladas y falla si alguna es GPL o AGPL.

LGPL se permite (p. ej. docform, usado sin modificar). Una licencia desconocida no falla
pero se marca para revisión manual. Se ejecuta con el Python del entorno a revisar.
"""

import re
import sys
from importlib.metadata import distributions

COPYLEFT = re.compile(r"(?<![L\w])A?GPL|GNU (Affero )?General Public License", re.IGNORECASE)

# Excepciones revisadas a mano, p. ej. licencias duales "MIT OR GPL-2.0":
# {"nombre-distribucion": "motivo"}.
ALLOW: dict[str, str] = {}


def license_of(meta) -> str:
    if meta.get("License-Expression"):
        return meta["License-Expression"]
    classifiers = [
        c.split(" :: ")[-1] for c in meta.get_all("Classifier") or [] if c.startswith("License ::")
    ]
    if classifiers:
        return "; ".join(classifiers)
    text = meta.get("License") or ""
    return text.splitlines()[0][:80] if text else ""


def is_copyleft(text: str) -> bool:
    return bool(COPYLEFT.search(text))


def main() -> int:
    failed = False
    for dist in sorted(distributions(), key=lambda d: d.metadata["Name"].lower()):
        name = dist.metadata["Name"]
        lic = license_of(dist.metadata)
        if not lic:
            status = "REVISAR (sin licencia declarada)"
        elif is_copyleft(lic) and name not in ALLOW:
            status = "NO PERMITIDA"
            failed = True
        else:
            status = "ok"
        print(f"{name:30} {lic[:50]:50} {status}")
    if failed:
        print("\nHay dependencias GPL/AGPL. Quítalas o justifica la excepción en ALLOW.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
