# Install OpenCDR manually on AWS

Choose a standalone Core for one AWS account, or Fleet Manager and one or more
member Cores for an AWS Organization. Each command below runs directly on your
workstation. The interactive wizard and an AI assistant are optional. Install
the matching guided release from PyPI or use an exact reviewed local wheel
while it is a candidate. Verify `ocdr install --help` first.
For a guided alternative, start with `ocdr install fleet` for multiple accounts
or `ocdr install core` for a single account. The [interactive walkthrough](regional-installation.md)
covers saved plans, AWS approvals, `ocdr install delegate` for a verified Fleet
and `ocdr install connect` for the workspace handoff.
The instructions below are an independent path and require no assistant prompt.

When a matching Core or Fleet Manager already exists, use **Connect an existing
installation** in the Control Plane and its supported connection contract.
Review any infrastructure changes separately.

## Prepare and review the installation

1. Use a named AWS profile for each account and role. Check the AWS account for
   each profile before selecting Regions and stages. For an Organization,
   record the management account, the StackSets administrator, the Fleet
   Manager account, and the initial member account and Region pairs. The same
   profile may serve more than one purpose only if it has the corresponding
   authorized role.
2. Look up existing Core and Fleet stacks in the chosen accounts and Regions.
   An existing matching stack goes through identity verification and the
   connection flow. Treat access denied, expired credentials and incomplete
   inventory as unknown. Reconcile an unfinished change set or StackSet
   operation using its original identifier.
3. Obtain the reviewed Core and Fleet artifacts and verify their recorded
   digests before upload. Use an approved artifact bucket owned by the selected
   installation account, or by the StackSet administrator for Organization
   Core artifacts. Prepare a separately reviewed bucket bootstrap if needed.
   [Prebuilt releases and artifact storage](prebuilt-releases.md)
4. Review the exact CloudFormation change set or StackSet plan. Review IAM
   roles, cross-account trust, PassRole, existing resources, source logging,
   retention and AWS Organizations changes. Consider charges for compute,
   log and artifact storage, events and telemetry, data transfer, and the
   Regions and accounts selected. Review the AWS prices for your Region and
   expected volume. [AWS Pricing Calculator](https://calculator.aws/)

Verify local identity with the AWS profile that will perform the operation:

```sh
aws sts get-caller-identity --profile "$PROFILE"
```

Keep profile credentials, API keys, and connection bundles in local tools
or approved secret storage. Use the Control Plane's protected connection form
when providing the bundle.

## Approved release catalogue

### Official releases

A CLI distribution with the official public signer checks for signed releases
when you start a new installation. Use OpenSSH with `ssh-keygen -Y verify`.
To refresh and download packages in advance without AWS access, run one of
these commands.

```sh
ocdr release sync --official --component core
ocdr release sync --official --component fleet
ocdr release sync --official
```

The last command checks both components. A signed response reports
`source: signed-official`, the sequence number, expiry in Unix seconds and
verified versions. Sync leaves AWS, existing installations, drafts and any
administrator catalogue unchanged. A new setup downloads only the component
you select. If you reuse Fleet Manager, you can skip the Fleet download.

If GitHub cannot be reached, the wizard can use a previously verified, unexpired
catalogue. An offline install also needs the matching cached package. Explicit
sync requires a successful refresh. If verification fails, keep your saved plan
and check your system clock, OpenSSH and access to GitHub before retrying.
Never delete the catalogue to bypass a rollback warning.

### Organization releases

Provision the independent trust file below, then run `ocdr release sync` with
the HTTPS URL of `approved-releases.json` from your release administrator. The
command checks the detached signature before downloading Core and Fleet artifacts,
verifies every artifact against its signed manifest pin, and activates that
verified set for the installer. The endpoint requires no AWS credentials.

To let the wizard do this on the first installation, set
`OCDR_RELEASE_INDEX_URL` to your administrator's full HTTPS URL ending in
`/approved-releases.json`. Install the independent `release-allowed-signers`
file first. The wizard uses an existing active or local catalogue before
contacting that URL. Use `ocdr release sync` to refresh an existing set.

Release administrators publish `approved-releases.json` with schema
`opencdr.release-set/v1` and `installer_contract` set to `guided-install/1`.
Its `releases` object contains `core` and `fleet`, each with the HTTPS
`release.json` URL under `url` and its `manifest_sha256`. Sign the index with
the signer and namespace below. Host the resulting `approved-releases.json.sig`
beside the index and place each artifact beside its manifest.

An administrator can also install a local catalogue and compatible prebuilt
releases under `~/.config/opencdr` for offline use. Keep the signer trust
file independent of the release download.

- `release-allowed-signers` contains the independently provisioned SSH public
  key for principal `opencdr-release`. Keep that file owned by your local user
  and protected against writes by other users.
- `approved-releases.json` contains
  `{"schema":"opencdr.approved-releases/v1","releases":{"core":{"directory":"core","manifest_sha256":"<verified release manifest SHA-256>"}}}`.
  Add a `fleet` entry for an Organization installation. Directories are
  relative to the catalogue and contain the actual release files. The approved
  signer signs the exact catalogue bytes with `ssh-keygen -Y sign` using the
  `opencdr-release-index` namespace, producing `approved-releases.json.sig`.
- The guided installer verifies the catalogue signature and the exact artifacts
  before offering them. For an offline custom artifact, supply a separate
  approved manifest SHA-256. The packaged guide describes the required
  compatibility and permissions for both paths.

If you need an artifact bucket, follow the
[reviewed bootstrap commands](prebuilt-releases.md) for the exact account and
Region. Review the returned CloudFormation change set, execute it explicitly
and verify the stack result before using the bucket.

## One account

### Prepare a new IAM-only Core

1. In the protected target Control Plane workspace, download the Core IAM
   bootstrap JSON. It contains `bootstrap_role_arn` and the workspace's
   `external_id`. Save it as a regular file readable only by its owner
   (`chmod 600`). Compute the SHA-256 of the exact downloaded file. Keep it
   alongside the plan until export.
2. Select a pinned Core release with a regional AWS_IAM
   `GET /management/observer/status` route, the native observer handler and
   the legacy API disabled by default. The plan rejects an older or
   incompatible template. The installer adds the observer to a new
   standalone Core change set and disables the legacy API keys. Keep
   `enable_direct_console_api_key` false or omit it.
3. Confirm that the hosted bootstrap role is allowed to call
   `sts:AssumeRole` on
   `arn:aws:iam::<core-account>:role/opencdr-<stage>-<region>-console-observer`.
   The Core role trusts only the specified bootstrap role with the matching
   `sts:ExternalId`. It grants only `execute-api:Invoke` for the exact
   API ID, stage and GET health route. The CloudFormation review includes
   the named IAM role, and the external ID is passed as a `NoEcho`
   parameter.

Create a local configuration file from this example using your reviewed values.
The two SHA-256 fields pin `release.json` and the exact bootstrap file.

```json
{
  "mode": "standalone",
  "core": {
    "profile": "core-installer",
    "account_id": "111122223333",
    "region": "us-east-1",
    "stage": "pilot",
    "release_directory": "./reviewed-core",
    "release_sha256": "<release manifest SHA-256>",
    "artifact_bucket": "opencdr-artifacts-111122223333-us-east-1",
    "principal_arns": [],
    "platform_connection_file": "./core-bootstrap.json",
    "platform_connection_sha256": "<downloaded file SHA-256>"
  }
}
```

```bash
ocdr install discover --profile core-installer --account-id 111122223333 \
  --region us-east-1 --stage pilot
ocdr install plan --config install-config.json --output install-plan.json
```

Record the returned `plan_sha256` as `PLAN_SHA` and keep the original files.
Preparation uploads the reviewed artifacts to the approved bucket and creates
an unexecuted change set. Review its exact resource changes, role ARN and scope
before approving the returned `review_sha256`.

```bash
PLAN=install-plan.json
ocdr install prepare --plan "$PLAN" --plan-sha256 "$PLAN_SHA" --part core
ocdr install apply --plan "$PLAN" --plan-sha256 "$PLAN_SHA" --part core \
  --review-sha256 "$CORE_REVIEW_SHA"
ocdr install status --plan "$PLAN" --plan-sha256 "$PLAN_SHA"
```

### Activate and connect

After CloudFormation verifies completion, use the authorized Core member
profile and the [native detection activation procedure](detection-activation.md)
to check the source and backfill. Inspect the job before approving each
bounded advancement. Use the verified completed job ID for the activation
review and apply the returned digest.

```bash
ocdr install backfill --plan "$PLAN" --plan-sha256 "$PLAN_SHA"
ocdr install backfill --plan "$PLAN" --plan-sha256 "$PLAN_SHA" --apply
ocdr install activation-plan --plan "$PLAN" --plan-sha256 "$PLAN_SHA" \
  --backfill-id "$BACKFILL_ID" --reason "Activate reviewed Core" --output activation.json
ocdr install activate --plan "$PLAN" --plan-sha256 "$PLAN_SHA" \
  --activation-review activation.json --activation-sha256 "$ACTIVATION_SHA"
ocdr install connection --plan "$PLAN" --plan-sha256 "$PLAN_SHA" --output core-connection.json
```

The exporter needs read access to the reviewed CloudFormation stack and its
API and IAM role resources. For the role, it reads `iam:GetRole`,
`iam:ListRolePolicies`, `iam:ListAttachedRolePolicies` and
`iam:GetRolePolicy` to verify the exact trust and policy. The output is an
owner-only file with `schema: "opencdr.core-iam-connection/v1"`, `endpoint`,
`accountId`, `region`, `stage`, `roleArn` and `externalId`. The older
`opencdr.core-connection/v1` metadata file belongs to a different connection
contract.

In the same Control Plane workspace, choose **One AWS account → Connect an
existing installation**, import the private IAM bundle and verify hosted Core
identity. This connection checks health only. A standalone Core runs without
Fleet, and the observer has no application write permissions. Follow the
[reviewed standalone upgrade procedure](standalone-core-upgrade.md) to preserve
the role and trust parameters when updating Core.

## AWS Organization

1. Verify Organizations membership and the selected AWS OUs. Confirm
   CloudFormation StackSets trusted access with the management account owner.
   If you use a delegated administrator, confirm its registration and use its
   approved profile. The guided installer can inspect both named profiles,
   reuse verified access, or prepare a separate reviewed bootstrap for missing
   trusted access or delegation. Delegated administration for this AWS service
   takes effect across the Organization. The installation plan separately
   constrains which accounts and OUs receive Core. Service-managed StackSets
   exclude the management account.
   To monitor it, review a standalone deployment there.
   [AWS trusted access](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stacksets-orgs-activate-trusted-access.html),
   [AWS delegated administration](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stacksets-orgs-delegated-admin.html)
2. Install Fleet Manager first with detection polling paused. Review and
   execute its exact change set. Verify the manager identity and deployed
   cross-account role outputs. Use those roles in the Core plan.
   For a hosted connection, open the authorized Fleet connection screen in
   the target Control Plane workspace and download the private Fleet JSON
   containing `bootstrap_role_arn` and `external_id`. With the AWS console,
   supply those values as `PlatformBootstrapRoleArn` and
   `PlatformExternalId` on the matching Fleet CloudFormation template.
   With the CLI, use the private file and its SHA-256 in the `fleet` object
   as shown below. Use a pinned Fleet release whose template declares
   `PlatformExternalId` with `NoEcho`. Confirm the expected account, Region,
   stage and hosted read role during review.
3. Plan and apply the pinned Core StackSet for the exact initial OU and member
   account intersection and selected Regions. Record the approved plan digest,
   completion of the parent operation and each account/Region result.
   [StackSet deployment and recovery](stacksets-deployments.md)
4. Resolve each member from its original reviewed plan and StackSet
   observation. Use the approved member profile to complete the
   [first activation and backfill](stacksets-implementation-guidelines.md).
   Verify the activated member endpoint. Register that exact member with Fleet
   using its documented owner role and review any later write or polling grant
   separately. Read the registry back and verify the distinct deployment,
   activation and registration results.
5. In the Control Plane, connect with the protected Fleet connection bundle
   from the exact verified deployment and workspace. The Fleet bundle has
   `version: 1`, `endpoint`, `accountId`, `region`, `stage`, `roleArn` and
   `externalId`. With the AWS console, find the stack's exact
   `PlatformConnectionSecretArn` output. An authorized operator reads that
   secret in AWS Secrets Manager in the Fleet account and Region and transfers
   its JSON directly into the protected form. The CLI export also checks the
   stack, observer role and secret identities. Use **Connect Fleet Manager** to
   verify the Fleet identity and sync its registry. Use a separately authorized
   Fleet owner connection for reviewed policy changes.

### Run each Organization phase explicitly

Use the same installation fields shown in the standalone example for both
`fleet` and `core`. Set `mode` to `organization`. For `fleet`, use the
Fleet host, release, artifact bucket and the private Fleet bootstrap file/hash.
For `core`, use the StackSet administrator profile/account and reviewed Core
release and artifact bucket. The optional workspace Core observer applies to
standalone Core only. In `organization`, set these exact fields:

| Field | Reviewed value |
| --- | --- |
| `organization_id`, `management_account_id` | The AWS Organization and its management account |
| `call_as` | `self` for the management-account caller or `delegated-admin` for an authorized member-account caller |
| `management_profile` | Optional separate management-account profile for inspecting or preparing delegation when using `delegated-admin` |
| `stack_set_name` | Exact new Core StackSet name |
| `organizational_unit_ids`, `target_account_ids` | Lists of initially approved AWS OUs and member accounts |
| `enrollment_mode` | `review-first` or `automatic` as the requested future policy |

Use the original plan and separate review digests through both deployments:

```bash
ocdr install plan --config organization-config.json --output org-plan.json
PLAN=org-plan.json
ocdr install prepare --plan "$PLAN" --plan-sha256 "$PLAN_SHA" --part fleet
ocdr install apply --plan "$PLAN" --plan-sha256 "$PLAN_SHA" --part fleet \
  --review-sha256 "$FLEET_REVIEW_SHA"
ocdr install status --plan "$PLAN" --plan-sha256 "$PLAN_SHA"
```

After verifying Fleet, inspect StackSet administration with
`ocdr install stackset-admin-inspect --plan "$PLAN" --plan-sha256 "$PLAN_SHA"`.
For a missing delegated setup, add an authorized `management_profile` to the
reviewed configuration before planning. Prepare with
`ocdr install stackset-admin-prepare --plan "$PLAN" --plan-sha256 "$PLAN_SHA"`.
Review the scope and the management account's permissions. The trusted access
operation uses `cloudformation:ActivateOrganizationsAccess` and may require
`organizations:EnableAWSServiceAccess`, `iam:GetRole` and
`iam:CreateServiceLinkedRole`. Registration uses
`organizations:RegisterDelegatedAdministrator` for the selected account and
the StackSets service principal `member.org.stacksets.cloudformation.amazonaws.com`.
The delegated profile must be able to make the required CloudFormation and
Organizations reads. A successful delegated read verifies connectivity and
authorization for those reads. The later StackSet review checks the deployment
scope. [AWS trusted access permissions](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_integrate_services.html)

When the approval includes a change, use the exact delegation review digest
with `stackset-admin-apply`. Use `stackset-admin-status` with the same flags
for a read-only check after propagation or an uncertain response.

```bash
ocdr install stackset-admin-apply --plan "$PLAN" --plan-sha256 "$PLAN_SHA" \
  --review-sha256 "$ADMIN_REVIEW_SHA"
ocdr install stackset-admin-status --plan "$PLAN" --plan-sha256 "$PLAN_SHA" \
  --review-sha256 "$ADMIN_REVIEW_SHA"
```

Once the reviewed administrator is ready, prepare and apply Core and keep
the original operation identity and receipt:

```bash
ocdr install prepare --plan "$PLAN" --plan-sha256 "$PLAN_SHA" --part core
ocdr install apply --plan "$PLAN" --plan-sha256 "$PLAN_SHA" --part core \
  --review-sha256 "$CORE_REVIEW_SHA"
ocdr install status --plan "$PLAN" --plan-sha256 "$PLAN_SHA"
ocdr install stackset-receipt --plan "$PLAN" --plan-sha256 "$PLAN_SHA" \
  --output stackset-receipt.json
```

Complete the standalone backfill and activation sequence for each verified
member with its own credentials. For `backfill` and `activation-plan`, also
supply `--target-account-id "$MEMBER"`, `--profile "$MEMBER_PROFILE"`,
`--stackset-receipt stackset-receipt.json` and
`--stackset-receipt-sha256 "$RECEIPT_SHA"`. Give `activate` the exact reviewed
activation file and member `--profile`. If the administrator account is also
a target, you can reuse its profile for Core there. Retain separate files
for each member.
Then review and submit its read-only Fleet registration:

```bash
ocdr install registration-plan --plan "$PLAN" --plan-sha256 "$PLAN_SHA" \
  --target-account-id "$MEMBER" --profile "$MEMBER_PROFILE" \
  --stackset-receipt stackset-receipt.json --stackset-receipt-sha256 "$RECEIPT_SHA" \
  --output "$MEMBER.registration.json"
ocdr install register --plan "$PLAN" --plan-sha256 "$PLAN_SHA" \
  --registration-review "$MEMBER.registration.json" --registration-sha256 "$REGISTRATION_SHA"
ocdr install registration-status --plan "$PLAN" --plan-sha256 "$PLAN_SHA" \
  --registration-review "$MEMBER.registration.json" --registration-sha256 "$REGISTRATION_SHA"
ocdr install connection --plan "$PLAN" --plan-sha256 "$PLAN_SHA" --output fleet-connection.json
```

Fleet bundle export requires a verified Fleet change set, read access to the
exact CloudFormation role and secret resources, and
`secretsmanager:GetSecretValue` for that stack's connection secret. The hosted
bootstrap role needs `sts:AssumeRole` for the exact Fleet observer role. The
CLI saves the bundle locally with owner-only access. Import it in the same
Control Plane workspace and verify the resulting Fleet identity.

## Future accounts

In Fleet enrollment settings, review the requested AWS Organization or OUs and
Regions and choose **Review first** or **Automatic**. A distinct authorized
owner reviews the proposal. Apply it and confirm the Fleet readback. Fleet
stores the requested policy, including retention on removal. AWS and
end-to-end enrollment remain unverified until there is independently observed
execution evidence.

### Save a reviewed policy from the terminal

Use this path when Fleet supports enrollment policy and your Control Plane
connection has observer access only. Connect to the same Fleet with separate
named IAM profiles for the proposer and reviewer. The Fleet administrator
must already have authorized the proposer to read and mutate and the reviewer
to read and approve `configuration.write` for `fleet:enrollment-policy`.
Keep existing review policy and grants intact. Use separate immutable IAM
principal IDs for the two profiles and exact Fleet management API invoke
permissions. Run `ocdr fleet status --fleet "$PROPOSER"` to verify
the connection before using the commands below.

1. Read the current revision using
   `ocdr fleet request GET /v1/enrollment-policy --fleet "$PROPOSER"`.
   If you used the guided installer, export the exact reviewed mode and scope
   with `ocdr install enrollment-intent --plan "$PLAN" --plan-sha256 "$PLAN_SHA" --output enrollment-intent.json`.
   Review the explicit scope and retention on removal. To prepare the native
   proposal directly from the same plan, run
   `ocdr install enrollment-proposal --plan "$PLAN" --plan-sha256 "$PLAN_SHA" --expected-revision "$CURRENT_REV" --reason "Review future enrollment scope" --output proposal.json`.
2. Submit `POST /v1/reviews` with `--fleet "$PROPOSER" --file proposal.json`.
   If you prepare the file manually, include `request_id` (a locally generated 32-character lowercase
   hex ID), `reason`, a short-lived `expires_at` (Unix seconds), and an
   `operation` with `kind: "enrollment.configure"`, `expected_rev` set to
   the observed policy revision, and `policy` set to the reviewed policy.
   Keep the resulting approval ID and the original request file.
3. The reviewer reads `GET /v1/reviews/$APPROVAL_ID` and submits
   `POST /v1/reviews/$APPROVAL_ID/decisions` with their own profile. The
   decision file contains a new `request_id`, `reason`, the review's
   `expected_rev`, `mode: "peer"`, and `approve: true`.
4. The proposer submits `POST /v1/reviews/$APPROVAL_ID/execute` with the
   approved review revision as `expected_rev`, a new `request_id`, and
   `reason`. Confirm the same request ID under both `/execution` and
   `/verification` on that review, then reread `/v1/enrollment-policy`.
   After a timeout, check the original review and request before proceeding.

### Discover and enroll additional members

- **Review first.** Run `ocdr install discover-enrollment --profile "$READER"
  --reader-account-id "$READER_ACCOUNT" --organization-id "$ORG"
  --management-account-id "$MANAGEMENT_ACCOUNT" --organizational-unit-id "$OU"
  --region "$REGION"` with the authorized local reader. OU and Region flags can
  be repeated. Compare the current account IDs with your prior roster and
  bring each proposed addition for review. For an approved additional cohort,
  use a separately reviewed new StackSet or standalone rollout supported by
  your release. Complete the member activation and registry checks above.
- **Automatic.** End-to-end automatic enrollment is currently unavailable.
  Leave AWS StackSet automatic deployment disabled for this workflow. An AWS
  automatic deployment can deploy a stack to new accounts in a targeted
  Organization or OU hierarchy and ignores the initial account filter. It
  uses StackSet defaults for new accounts. Completing enrollment would also
  require verified account-local activation and Fleet registration.
  [AWS automatic deployment behavior](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stacksets-orgs-manage-auto-deployment.html)
- **Expiry and pause.** The installer cannot supply production unattended
  executor authority. Its separate enablement contract requires a current
  owner-verified executor lease of at most five minutes, bound to the reviewed
  operation, scope and actual executor configuration. An AWS automatic
  deployment setting already enabled persists until changed in AWS. Expiry or
  loss of executor health leaves the future enrollment workflow unavailable
  while CloudFormation may continue deploying. Review a separate AWS change
  to disable or revise automatic deployment and verify the original operation
  and retention setting readback.
- **Existing automatic StackSet pilot.** If AWS already deployed a later
  member under a separately authorized, retention-enabled StackSet, a
  compatible installer can prepare its first Core detection activation.
  Use `release detection-activation plan --action activate` with the member
  stack ARN, original `--stackset-plan` and `--stackset-plan-sha256`,
  the independently reviewed `--later-stackset-scope` and
  `--later-stackset-scope-sha256`, and the exact
  `--later-stackset-operation-id`. Supply the normal pinned release,
  member profile, authorized StackSet read profile, and completed retained-source
  backfill. The later scope digest is the SHA-256 of the canonical JSON
  object using `opencdr_deploy.deployment_template.digest`. The original
  artifact plan supplies release and storage identity. Authorization to
  activate comes from the member operator and the separately reviewed
  activation plan. Verify activation, then register the member explicitly.
- **Removal.** The requested policy keeps retained resources as the default.
  Bring any departure to review and confirm its actual StackSet, Core and
  Fleet registration state before planning removal. Retained resources may
  continue to incur charges.

## Verify or recover

Record each account and Region as deployed, activated, registered, connected
and reporting only as each step is observed. If a request times out, keep its
original change-set ARN, StackSet operation ID, activation receipt or Fleet
approval ID and check the same operation. Capture a sanitized error or
pending state for any unavailable step. Event delivery and reporting require
their own observations after connection.
