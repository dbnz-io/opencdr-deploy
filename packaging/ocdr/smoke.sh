#!/usr/bin/env bash
set -euo pipefail
shopt -s nullglob

if [[ $# -lt 1 || $# -gt 2 || ( $# -eq 2 && "${2:-}" != "--official" ) ]]; then
    echo "Usage: smoke.sh DIST_DIRECTORY [--official]" >&2
    exit 2
fi
wheels=("$1"/ocdr-*.whl)
if [[ ${#wheels[@]} != 1 ]]; then
    echo "Expected one ocdr wheel" >&2
    exit 1
fi

smoke_root=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/opencdr-pip-smoke.XXXXXX")
trap 'rm -rf -- "$smoke_root"' EXIT

python -m venv "$smoke_root/venv"
smoke_python="$smoke_root/venv/bin/python"
"$smoke_python" -m pip download --only-binary=:all: --dest "$smoke_root/wheelhouse" \
    "${wheels[0]}"
cd "$smoke_root"
"$smoke_python" -m pip install --no-index --find-links "$smoke_root/wheelhouse" --pre ocdr
"$smoke_python" -m pip check
"$smoke_python" - <<'PY'
from hashlib import sha256
from importlib.metadata import PackageNotFoundError, distribution
from importlib.resources import files

import opencdr_deploy
from opencdr_deploy.fleet_reporting_template import _BLUEPRINT_SHA256

blueprint = files(opencdr_deploy).joinpath("fleet_reporting.json").read_bytes()
if sha256(blueprint).hexdigest() != _BLUEPRINT_SHA256:
    raise SystemExit("The installed Fleet reporting template does not match the release.")

cli = distribution("ocdr")
assert cli.version == opencdr_deploy.__version__
assert {entry.name for entry in cli.entry_points if entry.group == "console_scripts"} == {
    "ocdr", "opencdr-deploy"
}
assert "opencdr_deploy/cli.py" in {str(item) for item in cli.files}
try:
    distribution("opencdr-deploy")
except PackageNotFoundError:
    pass
else:
    raise SystemExit("The ocdr wheel must install without the legacy distribution.")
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
if [[ "${2:-}" == "--official" ]]; then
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
