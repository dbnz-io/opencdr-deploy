#!/usr/bin/env bash
set -euo pipefail
shopt -s nullglob

deploy_wheels=("$1"/opencdr_deploy-*.whl)
alias_wheels=("$2"/ocdr-*.whl)
if [[ ${#deploy_wheels[@]} != 1 || ${#alias_wheels[@]} != 1 ]]; then
    echo "Expected one CLI wheel and one ocdr wheel" >&2
    exit 1
fi

smoke_root=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/opencdr-pip-smoke.XXXXXX")
trap 'rm -rf -- "$smoke_root"' EXIT

python -m venv "$smoke_root/venv"
smoke_python="$smoke_root/venv/bin/python"
"$smoke_python" -m pip download --only-binary=:all: --dest "$smoke_root/wheelhouse" \
    "${deploy_wheels[0]}" "${alias_wheels[0]}"
cd "$smoke_root"
"$smoke_python" -m pip install --no-index --find-links "$smoke_root/wheelhouse" --pre ocdr
"$smoke_python" -m pip check
"$smoke_python" - <<'PY'
from importlib.metadata import distribution, version

alias = distribution("ocdr")
cli = distribution("opencdr-deploy")
assert alias.version == cli.version
assert alias.requires == [f"opencdr-deploy=={version('opencdr-deploy')}"]
assert not alias.entry_points
assert {entry.name for entry in cli.entry_points} >= {"ocdr", "opencdr-deploy"}
PY

ocdr="$smoke_root/venv/bin/ocdr"
"$ocdr" --version
"$ocdr" install --help
"$ocdr" configure core --help
"$ocdr" configure fleet --help
"$ocdr" install preflight --help
"$ocdr" release sync --help
"$ocdr" notifications check --help
"$smoke_root/venv/bin/opencdr-deploy" fleet agents --help
if [[ "${3:-}" == "--official" ]]; then
    mkdir -m 700 "$smoke_root/release-home"
    HOME="$smoke_root/release-home" "$ocdr" release sync --official > release-receipt.json
    "$smoke_python" - <<'PY'
import json
from pathlib import Path

receipt = json.loads(Path("release-receipt.json").read_bytes())
if receipt["source"] != "signed-official" or set(receipt["versions"]) != {"core", "fleet"}:
    raise SystemExit("Publication requires a signed, compatible Core and Fleet release pair.")
print("Verified official catalogue", receipt["sequence"], receipt["versions"])
PY
fi
