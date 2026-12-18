#!/usr/bin/env sh
set -eu

# Resolve the project root from this script's own location so the benchmark can
# be launched from any working directory and without installing the package.
SCRIPT_DIR=$(CDPATH= cd -P "$(dirname "$0")" && pwd)
PROJECT_ROOT=$(dirname "$SCRIPT_DIR")
cd "$PROJECT_ROOT"

if [ -n "${PYTHONPATH:-}" ]; then
  export PYTHONPATH="$PROJECT_ROOT/src:$PYTHONPATH"
else
  export PYTHONPATH="$PROJECT_ROOT/src"
fi

python3 -c "import sys, cryptography; from cryptography.hazmat.backends.openssl.backend import backend; print('Python:', sys.version.split()[0]); print('cryptography:', cryptography.__version__); print('OpenSSL backend:', backend.openssl_version_text())"
python3 -m unittest discover -s tests -v
python3 -m fba_uav.benchmark \
  --sizes 5 10 20 40 \
  --warmup 10 \
  --iterations 100 \
  --scenario-iterations 30 \
  --output results/raspi4b_run_01
