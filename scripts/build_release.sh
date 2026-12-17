#!/bin/sh
# Genera en dist/ los archivos de un release: wheel, instaladores con la versión y SHA256SUMS.
# Necesita `pip install build`.
set -eu
cd "$(dirname "$0")/.."

rm -rf dist
python -m build --wheel
version="$(python -c 'import runpy; print(runpy.run_path("vigil_investigate/__init__.py")["__version__"])')"
for installer in install.sh install.ps1; do
    sed "s/@VERSION@/$version/" "scripts/$installer" >"dist/$installer"
done
cd dist
sha256sum -- * >../SHA256SUMS.tmp
mv ../SHA256SUMS.tmp SHA256SUMS
