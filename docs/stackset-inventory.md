# Read StackSet rollout and drift inventory

## Guided reporting for Fleet Manager

Guided organization installs offer Fleet deployment reports after Core registers.
Connect the workspace before or after installing Core. If you connect later, run
`ocdr install connect` on the machine that holds the original installation plans.
Use the same workspace values to resume an additional connection.

Review the Fleet account, observer, Core targets and exact StackSets together.
One approval creates or updates the reporting stack. Fleet checks rollout every
five minutes and requests drift detection daily at 03:10 UTC. AWS can charge for
the collector and storage. A drift check reports differences and never repairs them.
The private S3 bucket is retained when the reporting stack is removed.

The collector checks each StackSet against the reviewed release, template and
membership. A change in membership blocks the daily scan. For a new set, rerun
the guided installer and review the combined scope. Keep the private plans and
receipts for every Region. Missing receipts, a replaced role or a changed stack
require review. If an AWS change is unconfirmed, inspect the original operation
before retrying. You can defer reporting without undoing Core registration.

In **Control Plane → Fleet → Deployments**, check AWS rollout, drift and Core
reporting separately. A current rollout can have drift. A new deployment can show
**Not checked** until the first daily scan. Standalone Core has its own health
check and no StackSet. The read-only inventory command below remains available.

## Manual inventory

Use `ocdr stacksets inventory` from the account and Region that
administer a CloudFormation StackSet. It compares the instances AWS returns for
one exact StackSet with a reviewed set of OpenCDR targets. It reads existing
drift results. The command does not run drift detection or add, update, delete,
repair, or import any stack. It does not publish the report.

To provision Core with a reviewed StackSet plan, or to start and monitor a
drift check, see the [StackSet deployment guide](stacksets-deployments.md).

## Approved targets

Keep one UTF-8 JSON manifest per StackSet and Core stage in your deployment
repository. Add one entry for every intended account and deployment Region.
Review the manifest with the corresponding Terraform or deployment change,
then provide its approved byte digest from your reviewed Git revision or
artifact record. Any byte change, including whitespace, changes the digest.

```json
{
  "schema": "opencdr.stackset-targets/v1",
  "stack_set_arn": "arn:aws:cloudformation:us-east-1:111111111111:stackset/opencdr-core:3f3a3fbe-c937-4eb3-a87d-e36a0af3f663",
  "stage": "sandbox",
  "management": "gitops",
  "release_version": "v1.2.3",
  "targets": [
    {"account_id": "333333333333", "region": "us-west-2"},
    {"account_id": "444444444444", "region": "us-west-2"}
  ]
}
```

`management` is `gitops` or `cli`. `release_version` is optional. These
values reflect the reviewed deployment intent. The StackSet inventory cannot
verify a runtime Core version, the Git revision, or a release artifact digest.
The manifest accepts up to 1,000 unique account/Region pairs and up to 128 KiB.
Use one manifest per exact StackSet. For example, a separate StackSet for
regional forwarding needs its own manifest.

## Collect a report

Use a trusted AWS profile with CloudFormation `DescribeStackSet` and
`ListStackInstances` on the pinned StackSet ARN. The command verifies the
caller account with STS before requesting CloudFormation inventory. The
administration Region must match the ARN's Region. Use `--call-as
delegated-admin` for an AWS Organizations delegated administrator of a
service-managed StackSet, with the delegated administrator account supplied to
`--account-id` and the StackSet's owning account retained in its ARN. The
default `self` mode requires the caller account to equal the account in the
ARN. [CloudFormation IAM action and resource scopes](https://docs.aws.amazon.com/service-authorization/latest/reference/list_cloudformation.html)

```sh
ocdr stacksets inventory \
  --profile fleet-inventory-reader \
  --account-id 111111111111 \
  --region us-east-1 \
  --stack-set-arn 'arn:aws:cloudformation:us-east-1:111111111111:stackset/opencdr-core:3f3a3fbe-c937-4eb3-a87d-e36a0af3f663' \
  --targets ./approved-targets.json \
  --targets-sha256 "$APPROVED_TARGETS_SHA256" > stackset-inventory.json
```

The command prints one JSON object to standard output after a valid local
manifest. It exits `0` for a complete scan, `1` with a partial or unavailable
report, and `2` for invalid local input. A complete scan can still find
missing, outdated, inoperable, or drifted targets. Capture the report and the
exit status independently in CI.

## Interpret the report

Each `opencdr.stackset-inventory/v1` report includes the collection time in
UTC, pinned StackSet ARN, administration account and Region, exact manifest
SHA-256 and approved target count, stage, management mode, and desired release
version when supplied. The output includes one row per approved account and
Region sorted by account ID and Region. A complete scan also reports a count
of instances outside the approved set without naming them.

- **Complete** means the read reached the end of AWS pagination. An approved
  pair absent from that scan is `missing`.
- **Partial** means at least one valid page was read before collection could
  finish. Rows from those pages retain their reported status. Every unobserved
  pair is `unavailable`.
- **Unavailable** means no valid inventory page was collected. All expected
  pairs are `unavailable`. Incomplete reports have a coarse `error_code` and
  omit the out-of-scope count.

Stack instance state and drift are independent. `current` means AWS reported
that the instance is up to date with the StackSet. It does not confirm that
Core is running or processing events. `in_sync` and `drifted` include the
timestamp of the drift check recorded by AWS. A missing or unusable timestamp
leaves drift `unknown`. A new collection does not refresh that drift check.
CloudFormation pagination is a series of reads, so a concurrent StackSet
operation can change the evidence as pages are collected. [AWS stack instance summary](https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_StackInstanceSummary.html)

Collection uses a bounded page count, a time budget checked between inventory
pages, and request timeouts. A denied request, invalid page, repeated token,
or exhausted budget does not imply that an unobserved target is missing. The
report omits raw AWS messages, continuation tokens, roles, templates,
parameters, stack IDs, and unapproved account IDs. Treat it as operational
metadata and keep it with your deployment evidence.

## Show the report in Fleet Manager

In a compatible Fleet release, add `--stackset-evidence-object
BUCKET/fleet/stackset.json` to the normal reviewed `release plan` command.
The bucket belongs to the AWS account hosting Fleet Manager. This adds the
reader for that one object and the authenticated Fleet report route. Execute
only the reviewed change set. Omit the flag on later upgrades to retain the
existing binding. Use `--disable-stackset-evidence` on a compatible release
when an approved change calls for removing it.

A customer publisher supplies the exact Fleet deployment identity around the
inventory report. Publish to the configured object in a private, versioned
bucket. Keep the publisher's exact-object write scope separate from the
collector's read access. See the Fleet Manager StackSet reporting guide for the
envelope and the GitOps starter for protected publication.

Run AWS drift detection independently from inventory collection. For routine
operations, a nightly AWS drift scan and hourly report collection give the
web console fresh evidence. It treats reports older than three hours and
AWS drift checks older than 26 hours as expired.
