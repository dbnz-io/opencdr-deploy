# OpenCDR deployment CLI

Install the CLI in a dedicated Python environment and run the guided installer.

```sh
python -m pip install ocdr
ocdr install
```

The `ocdr` distribution installs the same version of `opencdr-deploy`, which
provides the `ocdr` and `opencdr-deploy` commands.

The CLI obtains the compatible AWS deployment artifacts during installation.
See the [OpenCDR installation guide](https://github.com/dbnz-io/opencdr-deploy/blob/main/docs/manual-installation.md)
for AWS access, supported installation scopes, and artifact verification.
