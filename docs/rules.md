# Manage detection rules

Run `ocdr rules` for the guided menu. It uses the installations saved by
`ocdr`. To find a name, run `ocdr list`. You can inspect rules without
reinstalling Core or changing your AWS logging settings.

## Start with the available packages

```bash
ocdr rules packages
ocdr rules packages --package standard
```

When your saved Core installations share one verified release catalog, the
first command reads it locally. If the catalogs differ, choose one installation.
The second command explains the rules and required event sources for Standard.

| Package in catalog 2.0.0 | Rules enabled by default | Set to notify |
| --- | ---: | ---: |
| Essential | 11 | 11 |
| Standard | 20 | 12 |
| Extended visibility | 26 | 14 |

These are defaults. Package installation leaves logging and response actions
alone. It affects new events. Indexing past detections does not replay events.

## Choose where to check

For a saved standalone Core, use its installation name in place of `training`.

```bash
ocdr rules status --mode core --name training
ocdr rules list --mode core --name training
ocdr rules coverage --mode core --name training
```

For Fleet, replace `security`, `team` and the agent IDs with your own values.

```bash
ocdr rules status --mode fleet --name security --all
ocdr rules coverage --mode fleet --name security --group team
ocdr rules list --mode fleet --name security --agent agent-a --agent agent-b
```

- **Status** compares the stored inventory with the latest evaluator observations.
  A pending evaluator has yet to confirm the current configuration. Unknown
  means the evidence is missing or inconsistent.
- **List** shows each saved rule, revision, severity, enablement and alert flag.
- **Coverage** shows required sources, any available historical processor samples
  and potential alert destinations. One sample only describes one invocation in
  the home Region. It cannot establish current ingestion across Regions.
- Add `--json` to a read command for a redacted report. Choose the scope
  explicitly in scripts. Check each target for errors even when others succeed.

Fleet reads use the observer connection by default. `--all` includes only
enabled IAM agents. Group selection resolves its current members. If observer
access cannot supply all evidence, add `--direct` to status, list or coverage
to use each saved Core administrator profile. For edits or a simulation,
`ocdr` always needs that separate verified Core access. It checks Fleet
registration and group membership again before sending changes. Each Core
has its own review. A pause or failure leaves earlier successes in place.

## Review and apply changes

```bash
ocdr rules install --package standard --dry-run
ocdr rules install --package standard
ocdr rules disable --rule 003_root_console_login --dry-run
ocdr rules enable --rule 003_root_console_login
ocdr rules notify --rule 003_root_console_login --off
ocdr rules update --dry-run
```

Use the same target options as for reads. Repeat `--rule` to change several
rules. Use `signal:ID` or `correlation:ID` if two rules share a name.
An interactive terminal is required to submit edits. Dry runs show planned
edits and skips without checking every permission needed to apply.

- **Install** uses the original guided review for an empty guided installation.
  Switching a package enables its rules and disables other recognized package
  rules. Existing alert preferences are preserved. No rule is deleted.
- **Update** preserves both switches and changes only recognized, already
  installed rules with newer versions. It reads the verified release catalog
  available on disk. It does not fetch a release or upgrade Lambda code.
- **Notify** uses `--on` to allow alerts or `--off` to mute the rule. This
  flag affects Core and Fleet. Destination filters, collection and GuardDuty
  settings still apply. Use `ocdr notifications setup` for destinations and
  `ocdr notifications test` for a separate delivery test. Fleet excludes
  GuardDuty findings and forwards only new live detections.
- Package changes preserve unrecognized or customized rules. Rules with
  automated responses require a separate owner review. Check any skipped
  rules before relying on the resulting configuration.

To inspect another trusted release, supply `--catalog DIR --runtime-sha256 SHA`
with a directory containing `runtime.zip` and its independently verified digest.
The same pair works for install and update. For a changed definition, the CLI
must also match the old rule to the original saved catalog or an explicitly
pinned `--previous-catalog DIR --previous-sha256 SHA`. A digest proves the
selected bytes only. Verify publisher and release provenance separately.

## Approvals and recovery

Core v1.3.1 lacks the new guided edit permission. A compatible Core advertises
`rule_changes` version `1.0.0` to an administrator. The original installer
identity can request up to 30 minutes of access for the exact reviewed change
to bundled rules. This advances the policy revision and can invalidate pending
reviews. Applying the change needs a separate decision. For custom policies
or different definitions, obtain the appropriate owner grant. Peer approval
remains required when the policy calls for it.

Use `ocdr rules resume` with the same installation, IAM identity and Fleet
selection after an interruption or peer approval. The private record beside
the registry contains rule definitions and review IDs. Keep it private.
The CLI checks the original request before continuing. It never resends a
submitted step with an unknown result. If it stays unknown or membership has
changed, have the Core owner reconcile the original review ID. For a paused
first package, run `ocdr rules install` and select the same package again.

## Simulate a match

```bash
ocdr rules test --rule 003_root_console_login
ocdr rules test --rule 003_root_console_login --file sample.json
```

The built-in example is a fictional root console sign-in. A file can contain
one JSON event, an array, or an object with `events` and optional `lists`.
Use up to 500 records and 1 MB. For a correlation, supply a sequence of
signals. Core receives this data only after confirmation. Use synthetic
or sanitized inputs. The terminal shows counts only. Even a disabled rule
can match during simulation. This sends no alert and triggers no response.
