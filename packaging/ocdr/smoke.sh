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
"$ocdr" install preflight --help
"$ocdr" release sync --help
"$ocdr" notifications check --help
"$smoke_root/venv/bin/opencdr-deploy" fleet agents --help
if [[ "${3:-}" == "--official" ]]; then
    mkdir -m 700 "$smoke_root/release-home"
    HOME="$smoke_root/release-home" "$ocdr" release sync --official
    HOME="$smoke_root/release-home" "$smoke_python" - <<'PY'
from opencdr_deploy import notification_support, official_releases

entries = official_releases.catalogue()
for part in ("core", "fleet"):
    directory, pin, version = official_releases.fetch_component(part, entries[part])
    status, _ = notification_support.package(part, directory, pin)
    if status != "present":
        raise SystemExit(f"Cannot publish with {part} {version}. Notification components {status}.")
    print(f"Checked {part} {version} notification package.")
PY
fi
