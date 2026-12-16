# Customize Core with ocdr 0.16

Use `ocdr install core` for a new deployment. To inspect a running deployment, use
`ocdr configure core --show` or `ocdr configure fleet --show`. Inspection reads AWS
and can finish recording an earlier update locally. It makes no changes in AWS.

## During installation

1. Select your AWS accounts, Regions and Core release as usual.
2. At **Core configuration**, choose **Recommended** to keep the release
   defaults, **Customize settings and detection coverage** to change settings,
   or **Load a saved configuration preset** to reuse a YAML file.
3. In **Event sources**, select the CloudTrail services to keep. Use Space to
   toggle, **+** for all, **-** to clear, then Enter. Turn off **CloudTrail
   events** to stop that entire input. **GuardDuty findings** is separate.
4. Optionally choose a detection package. Check which rules would lose
   inputs, then review your selection and the installation plan.
5. Review the AWS changes before approving them. After activation, review and
   approve the actual detection rules separately. You can also set up
   [alert destinations](notifications.md).

A single installation plan uses the same settings across its selected targets.
Regional forwarders follow the two event switches. The home Core processes
individual service exclusions. Existing saved plans keep their original settings.

The installed **Core template** determines which controls appear. The full set
needs a release with `CoreConfigurationVersion` set to `1`. An older release,
including Core v1.4.0, can expose the replay window if its template supports it.
Updating ocdr alone leaves existing infrastructure unchanged.

| Setting | What to expect |
| --- | --- |
| Event sources | Filter supported CloudTrail services, or turn the CloudTrail and GuardDuty feeds on or off independently. Your AWS logging, trail selectors and detector configuration stay unchanged. Event forwarding, invocations and AWS charges can continue for filtered services. |
| Observability | Control X-Ray tracing, OpenCDR custom CloudWatch metrics and operational alarm actions. Existing alarms and dashboards may lose data when custom metrics are off. Configure the operational email subscription at installation. AWS may ask the recipient to confirm. |
| Security and recovery | Extend DynamoDB point-in-time recovery to additional tables. Extra backups can cost more. Removing that protection requires separate review. The release sets the storage protection profile. |
| Storage and retention | Control new S3 archive delivery, log retention and the detection replay window of 7–30 days. Shorter retention can expire existing data. Stopping archive delivery leaves existing objects in place. |
| Cost controls | Set the monthly AWS budget alert amount in USD. An alert does not cap spending. |

Check [detection coverage](rules.md) after the change. Enabling an input
cannot establish whether AWS actually delivers the events a rule needs.

## After installation

Use the computer with the original ocdr records and a signed-in AWS profile.
Choose the saved installation when prompted, or supply its name from `ocdr list`.

```bash
ocdr configure core
ocdr configure fleet
ocdr configure fleet --all --show
ocdr configure fleet --account 111111111111 --account 222222222222 --region us-east-1 --show
```

Fleet supplies its enabled IAM agents. Choose individual agents, a Fleet group
or all eligible agents. Use `--agent ID`, `--group ID`, `--account ID`, or
`--ou ID` for one selection method. Use `--region` to narrow it.
OU selection matches directly recorded StackSet parents and rechecks them
in AWS. It excludes nested OUs. If membership cannot be established, select
the accounts explicitly.

ocdr checks the original physical stack, release template and installation
profiles. Each Fleet agent must match a locally recorded administrator route.
An observer connection alone cannot apply changes. Restore missing local
records or select a narrower scope if verification fails. The installer
checks every selected target before asking to apply updates. Editing a setting
leaves other settings on each deployment unchanged.

- **Single stack** — Approve preparation of a CloudFormation change set,
  inspect the proposed resource changes, then decide whether to execute.
  Declining execution can leave a prepared change set in AWS.
- **StackSet** — Review and approve one member at a time. Each update targets
  one account and Region through the StackSet administrator. AWS applies
  the override directly. Runtime upgrades on a StackSet with member
  overrides are paused until those overrides can be preserved.
- **Limits** — Keep both feed switches unchanged when forwarding is active
  or cannot be verified. Compatible releases still allow service filters.
  Changing an operational email subscription requires a separate infrastructure
  change. Recovered or rejoined StackSet deployments may need manual review.

Use **View details** for resource names. Stopping leaves completed updates
in place. If an outcome is uncertain, rerun `ocdr configure core --show` or
`ocdr configure fleet --show` with the same target selection. Keep the original
installation files. ocdr checks the submitted operation before allowing
another update.

## Reuse a preset

```bash
ocdr configure core --export production.yaml
ocdr configure fleet --all --import production.yaml --dry-run
ocdr configure fleet --all --import production.yaml
```

Export creates a new private file. Choose targets with identical settings
to export them together. Review any included alarm email before sharing.
The preset carries settings only. Specify the destination again at import.

To apply a few changes, save a file such as the following.

```yaml
schema: opencdr.core-settings/v1
settings:
  cloudtrail: true
  disabled_sources: [aws.rds, aws.ssm]
  guardduty: true
  xray: false
  custom_metrics: true
  recovery: true
  alarm_actions: true
  log_days: 90
  archive: true
  replay_days: 14
  budget_usd: 100
```

Omitted fields keep the current value or release default. Use `disabled_sources: []`
to clear service exclusions. Optional `require_hardened: true` rejects a release
without hardened storage protection. At installation, `alarm_email` specifies
one address and `package` can be `aws-essential`, `aws-standard` or
`aws-extended` when available. For existing Core deployments, omit `package`
and use `ocdr rules install` separately. Omit `alarm_email` to retain each
deployment's subscription.
