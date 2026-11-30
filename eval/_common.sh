#!/usr/bin/env bash
# Shared launcher: run from any directory, resolve relative arguments at project root.
set -euo pipefail

RTLBENCH_SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
RTLBENCH_PROJECT_ROOT="$(cd -- "${RTLBENCH_SCRIPT_DIR}/.." && pwd)"
RTLBENCH_PYTHON_BIN="${RTLBENCH_PYTHON:-${RTLBENCH_PROJECT_ROOT}/.venv/bin/python}"

rtlbench_eval() {
    if [[ ! -x "${RTLBENCH_PYTHON_BIN}" ]]; then
        printf '%s\n' 'Python interpreter not found. Create .venv or set RTLBENCH_PYTHON to an executable path.' >&2
        return 1
    fi
    cd -- "${RTLBENCH_PROJECT_ROOT}"
    exec "${RTLBENCH_PYTHON_BIN}" -m eval.core.cli "$@"
}
