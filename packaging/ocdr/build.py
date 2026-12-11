"""Build the pip alias with the exact version of the CLI distribution."""

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--outdir", type=Path, required=True)
    parser.add_argument("--no-isolation", action="store_true")
    args = parser.parse_args()

    metadata = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    cli = metadata["project"]
    build = metadata["build-system"]
    dependency = f"{cli['name']}=={cli['version']}"
    with tempfile.TemporaryDirectory(prefix="opencdr-pip-alias-") as work:
        project = Path(work)
        (project / "pyproject.toml").write_text(
            f"""[build-system]
requires = {json.dumps(build["requires"])}
build-backend = {json.dumps(build["build-backend"])}

[project]
name = "ocdr"
version = {json.dumps(cli["version"])}
description = "Install the OpenCDR deployment CLI"
readme = "README.md"
requires-python = {json.dumps(cli["requires-python"])}
license = {json.dumps(cli["license"])}
license-files = ["LICENSE"]
dependencies = [{json.dumps(dependency)}]

[project.urls]
Homepage = {json.dumps(cli["urls"]["Homepage"])}
Repository = {json.dumps(cli["urls"]["Repository"])}
Issues = {json.dumps(cli["urls"]["Issues"])}

[tool.hatch.build.targets.sdist]
only-include = ["LICENSE", "README.md", "pyproject.toml"]

[tool.hatch.build.targets.wheel]
bypass-selection = true
""",
            encoding="utf-8",
        )
        shutil.copyfile(ROOT / "LICENSE", project / "LICENSE")
        shutil.copyfile(HERE / "README.md", project / "README.md")
        command = [sys.executable, "-m", "build", "--outdir", str(args.outdir.resolve())]
        if args.no_isolation:
            command.append("--no-isolation")
        subprocess.run(command, cwd=project, check=True)


if __name__ == "__main__":
    main()
