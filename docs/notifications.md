# Set up detection notifications

The last installation step is optional. Choose **Finish for now** to leave
your installation as it is. You can return at any time.

```bash
ocdr notifications setup
```

## Check support before choosing a destination

Run `ocdr notifications check` to inspect the original packages saved by the
installer. This reads local plans and verifies their release digests. A named
connection without a saved package will show **Package unverified**.
The offline result can be stale after an AWS upgrade.

For a read-only check of the running service, use the name from `ocdr list`.

```bash
ocdr notifications check --live --name NAME
```

The live check reads the selected service's status and settings. It sends no
test message. **Settings readable** still requires approval to make changes.
Add `--json` for the report. A missing, blocked or unverified result exits
with status 1. If the original guided deployment has changed, verify the
upgrade and choose an independently verified named administrator connection
for that endpoint. Keep the original receipts.

- **Centralized alerts** require a newer Fleet Manager than 0.2.0.
  Core 1.3.1 can already supply eligible live detections to that Fleet.
- **Standalone alerts** require a newer Core than 1.3.1 for setup with
  `ocdr`. Existing integrations may still run on an older Core.
- If Core reports a legacy webhook or disabled global routing conflict,
  review those routes with the owner before adding credentials. A disabled
  destination can still be removed.

## Choose where alerts come from

| Installation | Where you configure alerts | What to check |
| --- | --- | --- |
| Fleet Manager and Core agents | Choose **Fleet Manager**. Fleet sends messages centrally. | Turn on Fleet detection collection first. Select specific enabled IAM agents or all eligible current and future agents where the owner policy permits it. |
| Standalone Core | Choose **One Core**. Core sends from its own AWS account. | Choose the account, Region and stage. Existing rule settings and custom routing can narrow delivery. |

Use the original administrator connection. For a named Fleet connection,
choose `--access administrator` when connecting. A read-only Control Plane
connection cannot manage destinations. The wizard reads the selected
installation and checks its notification API before asking for credentials.

**Version check.** This installer requires the selected service to advertise
`notifications` capability `1.0.0`. Fleet Manager v0.2.0 and Core v1.3.1
lack this management API. Updating only the CLI leaves those services
unchanged. For branch testing use the matching notification-enabled runtime
and infrastructure. Fleet also needs compatible live detection metadata from
each Core. Older records without that evidence cannot trigger alerts.

At the end of a Fleet installation choose **Set up Fleet notifications**.
If collection is still off, finish installing Core and review Fleet collection
first. At the end of Core installation the wizard offers notifications after
the detection package step. A skipped or failed notification step preserves
the installation result.

## Connect a destination

1. Select one or more integrations. Each service keeps one destination per
   integration. Setting up a configured integration replaces its filters and
   destination. Existing alerts on individual Cores keep running. Pointing
   both Fleet and Core at the same channel can send duplicate messages.
2. For Fleet, choose your agents. A selection of current agents excludes
   later additions. Explicit selection supports up to 90 agents, subject to
   the owner's review scope. With an owner policy, use explicit selection.
3. Choose **Critical and high**, **All severities**, or specific severities.
   These choices apply to the integrations selected together.
4. Supply each destination when prompted. Review the account and scope,
   then approve each change separately. If a review needs another person,
   finish that review first. Remaining integrations can be added later.
5. Optionally send a test. Check the destination after the provider accepts
   it. A test bypasses detection and severity filters. It can create a real
   issue or finding or notify all subscribers.

| Destination | What to prepare |
| --- | --- |
| Slack | Incoming webhook URL for the desired Slack channel. |
| Discord | In Server Settings → Integrations → Webhooks, copy the channel webhook URL. |
| Email via Amazon SNS | Fleet uses an existing `opencdr-*` topic in its own account and Region. Core uses `opencdr-<stage>-alerts`. Subscribe recipients and confirm their subscriptions separately. |
| AWS Security Hub | Enable the service in the sending account and Region. |
| Jira Cloud | Site URL, project key, email address and API token. |
| Custom HTTPS webhook | A public endpoint that accepts the selected service's JSON alert payload. |

Paste webhook URLs and tokens only at the hidden prompts. Press Enter
without a value to cancel. The CLI keeps a private request record beside
the installation registry. It excludes webhook URLs and credentials.
The services store destination secrets as SecureString parameters in AWS.
Keep HTTP request-body tracing off when managing credentials.

## Review and recovery

```bash
ocdr list
ocdr notifications list --mode fleet --name NAME --json
ocdr notifications setup --mode core --name NAME --channel slack
ocdr notifications test --mode fleet --name NAME --channel discord
ocdr notifications resume
ocdr notifications remove
```

Replace `NAME` with the installation name from `ocdr list`. Omit the
options for guided selection. `list --json` requires an unambiguous target
and returns redacted settings. A provider acceptance only confirms the
provider response. Check the actual channel to confirm receipt.

- **Waiting for owner review** — use the approval ID shown by the wizard
  in the service's review workflow. Run `ocdr notifications resume` after
  approval. Fleet may ask for the same credentials again to apply that
  exact change. Core reads the reviewed reference.
- **First standalone setup** — when eligible, you can grant the current
  IAM identity 30 minutes for the exact settings change. Sessions of the
  same role share this grant. Starting another setup can invalidate a
  pending review. Existing detection package restrictions and expiry stay
  in place. An existing custom policy continues to govern approvals.
- **Unknown result** — check the original request with `resume`. It never
  repeats a test message. If no matching receipt remains, check the provider
  and owner history before stopping local tracking. This only clears the
  local record. It cannot cancel an in-flight change.
- **Remove** — stops routing through that destination. Revoke unused provider
  credentials separately. Core retains encrypted destination parameters,
  including any staged before approval. Fleet can report a pending credential
  cleanup. Review remaining references before cleanup. Retained Fleet
  notification storage needs ownership review before reuse.

Only eligible new detections trigger central alerts. Backfill, suppressed
rules and ineligible records do not generate Fleet messages. Delivery tests
cannot establish rule coverage, feed health or receipt by a person.

## Offline developer checks

Before deploying a portable release, check its reviewed manifest SHA-256
and notification components. Substitute `fleet` for `core` for Fleet Manager.

```bash
ocdr notifications check --mode core --directory RELEASE_DIR --sha256 MANIFEST_SHA256
```

The check verifies package digests and inspects the ZIP and template for
the notification components. It cannot establish runtime permissions,
active polling or delivery.

Run the CLI suite from this repository. The optional contract tests exercise
the actual sibling service handlers with mocked AWS and provider delivery.
Use existing checkouts on the corresponding feature branches and their
test dependencies. Run each command from the indicated service directory.

```bash
# From opencdr-internal
PYTHONPATH="$PWD:../opencdr-deploy/src" python -B -m pytest -p no:cacheprovider -o addopts= -p tests.conftest -q ../opencdr-deploy/contract_checks/core_notifications.py

# From opencdr-fleet-manager
PYTHONPATH="$PWD/src:$PWD/tests:../opencdr-deploy/src" python -B -m pytest -p no:cacheprovider -o addopts= -p conftest -q ../opencdr-deploy/contract_checks/fleet_notifications.py

# Also from opencdr-fleet-manager, with Core test dependencies
PYTHONPATH="$PWD/src:$PWD/tests:../opencdr-internal:../opencdr-deploy/src" python -B -m pytest -p no:cacheprovider -o addopts= -p conftest -q ../opencdr-deploy/contract_checks/feed_notifications.py
```
