#!/usr/bin/env bash
# Set up OpenSAST on macOS or Linux: .venv, the package with test extras, a smoke scan.
#   ./scripts/setup.sh            ./scripts/setup.sh --bedrock
set -euo pipefail
cd "$(dirname "$0")/.."
PY=${PYTHON:-python3}
"$PY" -c 'import sys; assert sys.version_info >= (3, 9), "Python 3.9+ is required"'
[ -x .venv/bin/python ] || "$PY" -m venv .venv
extras=test
[ "${1:-}" = "--bedrock" ] && extras=test,bedrock
.venv/bin/python -m pip install --upgrade pip --quiet
.venv/bin/python -m pip install -e ".[$extras]" --quiet
.venv/bin/python -m opensast --version
.venv/bin/python -m opensast scan samples/vulnerable --fail-on NEVER --no-secrets | tail -n 3
echo
echo "Next: source .venv/bin/activate; python -m unittest discover -s tests; python -m bench.run --gate"
