# Connect an AI assistant to OpenCDR

In a terminal on the computer running your AI client, start the optional
Model Context Protocol (MCP) setup.

```bash
ocdr install mcp
```

You can also choose **Connect an AI assistant (MCP)** from the installer
or Fleet's next steps. Eligible standalone Core installations offer it
after notifications. Skip it and return anytime.

## Four setup steps

1. **Choose Fleet Manager** for managed agents or **standalone Core** for one
   account. If a saved Core URL is missing, approve a read-only stack lookup.
   For manual entry, copy the regional API URL including its stage from
   **AWS CloudFormation → Stacks → Outputs**. In the terminal, enter the URL
   and hosting account ID, then choose a named AWS profile.
2. **Choose access.** Start with **Observer** for read-only tools. Triage adds
   case updates, Operator adds rule and settings changes, Responder adds
   response tools and Administrator exposes full management tools. Saved
   connections may limit your choices. Setup grants no IAM permissions.
3. **Select clients.** Choose all the apps you trust with this access. Close
   them before applying changes.
4. **Review and approve.** Check the account, Region, stage, AWS profile,
   access level, Python installation and file paths. After approval, `ocdr`
   starts MCP, checks its tools and reads deployment status before editing
   client settings. For Fleet it also requests the registered agent count.

Named AWS profiles, including SSO profiles, work with MCP 0.3 and 0.4.
For a temporary Core SSO selection, the wizard reuses it when MCP 0.4 is
already available. Otherwise choose a named profile with access to that Core.

## Load the connection

Restart each app and check that it lists the named server. These settings
apply across projects for your user account. For **Other client**, import
the export yourself. Its paths are specific to this computer.

| Client | Settings or export |
| --- | --- |
| Codex | `~/.codex/config.toml` or `$CODEX_HOME/config.toml` |
| Claude Code | `~/.claude.json` |
| Claude Desktop on macOS | `~/Library/Application Support/Claude/claude_desktop_config.json` |
| Cursor | `~/.cursor/mcp.json` |
| Other client | `~/.config/opencdr/mcp/NAME.json` with an `mcpServers` block |

Use this wizard on macOS or Linux. For Claude Desktop on macOS select
the built-in option. For other clients choose the JSON export and check that
the app can run the local command and access its paths.

## Check or change a connection

Use the name from `ocdr list mcp` in place of `NAME`.

| Command | Result |
| --- | --- |
| `ocdr install mcp --dry-run` | Show local deployment choices without AWS calls or edits. |
| `ocdr install mcp --name NAME` | Add a named connection. |
| `ocdr list mcp` | List saved connections, access and clients locally. |
| `ocdr mcp status --name NAME` | Check saved settings, start MCP and read deployment status. |
| `ocdr mcp test --name NAME` | Repeat the live read-only check including tool discovery. |
| `ocdr mcp setup --name NAME` | Reconfigure. Select every client to keep. Omitted clients are disconnected. |

Omit `--name` from `status` or `test` to check all connections. With none
saved, `test` prompts for setup. `status` then reports the shared package
status if no private environment exists. Otherwise it prompts for setup.

**Agent count unavailable** means the inventory check was incomplete.
Zero means Fleet returned no registrations. Setup can finish with an unknown
count. Both live checks return a failure code in that case. Check Fleet
inventory permissions and, if SSO expired, run
`aws sso login --profile PROFILE` for your named AWS profile. Test again.

## Disconnect or recover

Close the apps. Review with `ocdr remove mcp --name NAME --dry-run`, then
run `ocdr remove mcp --name NAME` to confirm. AWS resources stay in place.
Remove manually imported entries yourself. Restart apps to end sessions.

Setup prefers its private environment, then a compatible `opencdr-mcp`
0.3.x or 0.4.x already installed alongside `ocdr`. New private installs
request MCP 0.4.1 or a later 0.4.x release from PyPI.
An existing private MCP environment keeps its own version. To replace it,
review saved connections with `ocdr list mcp` and `ocdr remove mcp --dry-run`.
Recreate the private environment through setup only after reviewing removal.

Under `~/.config/opencdr/mcp/`, keep `connections/` and `records/`
private. Removing the last connection offers to uninstall `runtime/`.
Use `--local` to keep it. Shared packages stay installed.

If a check or edit fails, the wizard tries to undo its edits. A crash or
concurrent edit can interrupt recovery. Inspect the client settings and
`ocdr list mcp` before retrying. Use a new name to avoid an existing entry.
Run `ocdr remove mcp` to review a leftover private environment.

The older `ocdr mcp install` runs pip in the Python environment running
`ocdr` and leaves client settings unchanged. Use `--dry-run` to inspect the
pip command, `--upgrade` to request an upgrade or `--version VERSION` for a
specific version. In this shared environment, ocdr 0.16 supports MCP 0.4.1
and later 0.4.x releases. Earlier releases can bring in the legacy
`opencdr-deploy` package, which conflicts with `ocdr`. Keep earlier MCP
installations in separate environments.
