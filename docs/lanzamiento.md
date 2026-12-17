# Publicar una versión

El canal de distribución es GitHub Releases (D4, #147). El flujo
[`release.yml`](../.github/workflows/release.yml) publica al subir una etiqueta `vX.Y.Z`.

1. En un PR, cambia `__version__` en `vigil_investigate/__init__.py` (por ejemplo `0.2.0`) y
   fusiónalo en `main`.
2. Etiqueta ese commit y sube la etiqueta:

   ```bash
   git switch main && git pull
   git tag v0.2.0 && git push origin v0.2.0
   ```

El flujo se detiene sin publicar si la etiqueta no coincide con `__version__`, si el commit no
está en `main`, si falla la CI o si la instalación falla en Linux, macOS o Windows. Si todo pasa,
crea el release con el wheel, `install.sh`, `install.ps1` y `SHA256SUMS`, y registra la
procedencia de cada archivo (*artifact attestation*).

**Versiones preliminares.** Con un sufijo (`0.2.0rc1` → `v0.2.0rc1`) el release se marca como
preliminar y `releases/latest` no apunta a él. Para instalarla se usa la URL
`releases/download/v0.2.0rc1/install.sh`. Conviene publicar una antes de cada versión estable.

**Probar sin publicar.** Un PR que cambie los instaladores, `pyproject.toml` o `release.yml`
construye y prueba la instalación en los tres sistemas. En local:

```bash
pip install build && scripts/build_release.sh
VIGIL_DOWNLOAD_URL="file://$PWD/dist" sh dist/install.sh
```

**uv.** Los instaladores fijan la versión de `uv` que instalan (`UV_VERSION` en `install.sh`,
`$uvVersion` en `install.ps1`); hay que cambiarla en los dos.
