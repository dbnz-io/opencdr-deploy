# Deploy OpenCDR Core across an AWS Organization

Use service-managed CloudFormation StackSets for a new multi-account Core
deployment. Use the single-stack release workflow for standalone accounts,
the Organizations management account, and explicitly independent stacks.
An existing Core installed as a standalone stack does not become a StackSet
instance when the CLI is upgraded.

The [draft implementation guidelines](stacksets-implementation-guidelines.md)
cover the initial permissions, manual and GitHub rollouts, per-member activation
and the Fleet drift pilot.

## Review the scope

Start with an approved multi-account pilot in one Region. Use an AWS
Organizations management or delegated-administrator profile for a customer
Organization that has already enabled CloudFormation trusted access.
Choose the exact OUs **and** member account IDs. AWS applies the intersection.
The management account is outside the target set. Automatic enrollment and
automatic deletion on account removal stay disabled.

Use a digest-pinned, hardened Core release and a customer artifact bucket
in the same Region with versioning enabled. The `opencdr-stacksets/` prefix
requires a bucket policy that denies public access, grants only the required
template/runtime access, denies `PutObject` without `If-None-Match`, and
denies object and version deletion. Keep lifecycle expiration and archive
transitions out of that prefix. Record the expected administrator account,
Organization, management account, artifact bucket owner and Region before
planning. These IDs are independent even when some values match.

## Plan and deploy

```sh
ocdr stacksets plan ./core-release --sha256 "$CORE_RELEASE_SHA256" \
  --profile "$STACKSET_PROFILE" --account-id "$ADMIN_ACCOUNT" \
  --organization-id "$ORGANIZATION_ID" --management-account-id "$ORG_MANAGEMENT_ACCOUNT" \
  --region "$AWS_REGION" --stage "$CORE_STAGE" --stack-set-name "$STACK_SET_NAME" \
  --organizational-unit-id "$PILOT_OU" \
  --target-account-id "$PILOT_ACCOUNT_A" --target-account-id "$PILOT_ACCOUNT_B" \
  --artifact-bucket "$ARTIFACT_BUCKET" --artifact-bucket-owner "$ARTIFACT_BUCKET_OWNER" \
  --principal-arn "$FLEET_CORE_ROLE_ARN" > core-stackset-plan.json
```

Add `--call-as delegated-admin` when using a delegated administrator. For
a supported update, use the existing exact `--stack-set-arn`. The
`ocdr release plan` command chooses the same StackSet planner when
you pass the Organization or OU target flags. A single-account release
continues to produce a CloudFormation change set. A source-based TOML batch
requires an explicit `--per-account` to deploy independent stacks.

Review the plan, its exact target pairs, pinned artifacts and requested
scope. Independently record the SHA-256 of the reviewed plan bytes. Before
applying, have the artifact bucket owner review an `s3:GetObject` grant for
the exact `artifact.runtime_key` in the plan. Each target outside the bucket
account needs access through its StackSets execution role. Keep the grant
limited to the reviewed ZIP, accounts and Organization. Preserve the existing
write protections and S3 Block Public Access. See the
[member permissions guide](stacksets-implementation-guidelines.md#member-account-roles).

The direct `ocdr stacksets apply` command checks for an existing grant and
leaves the bucket policy unchanged. In the [guided Core installation](regional-installation.md#deploy-and-verify-core),
the infrastructure approval can include a policy update on the original
OpenCDR deployment bucket. Both paths check the policy before submission.
Another AWS policy can still deny access. Apply only the approved plan
using the approved administrator credentials.

```sh
ocdr stacksets apply --plan core-stackset-plan.json \
  --plan-sha256 "$REVIEWED_PLAN_SHA256" --directory ./core-release \
  --profile "$STACKSET_PROFILE"

ocdr stacksets observe --plan core-stackset-plan.json \
  --plan-sha256 "$REVIEWED_PLAN_SHA256" --profile "$STACKSET_PROFILE"
```

If the operation fails, keep the original plan and results. Inspect the failed
members' CloudFormation events for the first failure and check resources
marked `DELETE_SKIPPED`. A rollback can leave tables and buckets behind.
The low-level observe command keeps the original result. For an eligible
guided installation, resume the saved plan with `ocdr install core` and
review the [same-stage recovery steps](regional-installation.md#when-a-stackset-partially-succeeds).
A separate recovery receipt links the failed operation and verified replacements.

Observe each account and Region. A successful parent operation is not a
substitute for its per-instance result. Before enrolling the next batch,
verify the Core identity and reported version and explicitly register each
new Core with the customer Fleet. For a fresh StackSet installation, preserve
the verified `observe` JSON and its exact byte digest. Use `stacksets member`
with the original plan and observation to resolve the member stack ARN. Complete
the reviewed first feed activation with an authorized StackSet reader and
member profile. In the administrator account, one profile can provide both
sets of permissions.

## Upgrade activated Core members

Use a new compatible, pinned Core release and the exact existing StackSet ARN.
Run `ocdr stacksets upgrade-plan` with the same scope options as `stacksets plan`
and one `--member-profile ACCOUNT=PROFILE` for every account in the current
StackSet. You may reuse the administrator profile for its own account.
For each other account, supply a profile that resolves to that account.
Save the JSON as a private reviewed plan and record its file SHA-256.
Review the full member list, each physical Core and feed generation, and the new
runtime. The guarded path accepts only runtime changes that preserve storage,
deployment parameters, guard configuration and account/OU/Region ownership.
Automatic deployment and managed execution must be disabled for this path.

```sh
ocdr stacksets upgrade-apply --plan core-upgrade.json \
  --plan-sha256 "$REVIEWED_UPGRADE_SHA256" --directory ./new-core-release \
  --profile "$STACKSET_PROFILE" --member-profile "$MEMBER_ACCOUNT=$MEMBER_PROFILE"
```

Repeat the member flag for each target. The first call verifies the whole
original scope, then atomically pauses detection reads and records a durable
claim on each member's feed. CloudFormation dispatch waits at least 16 minutes
after consistent DynamoDB reads of all durable pause records. Member profiles
need permission to read and conditionally update their own feed activation
records. If the command reports `paused-waiting-drain`, keep
the original plan and member profiles and run the same command after
`resume_not_before`. A partial pause can resume with the same unexpired plan.
An uncertain AWS dispatch leaves reads paused. Use `stacksets observe` with the
original plan and operation ID to reconcile it. The dispatch claim prevents
sending the original update again. Coordinate recovery with the StackSet
administrator if the original result stays unknown or the plan has expired.

After `stacksets observe` verifies every target, save its exact JSON and SHA-256.
Resolve each original member with `stacksets member` using that plan and receipt.
For each one, run `ocdr stacksets upgrade-backfill` with the original plan, plan
SHA-256, receipt, receipt SHA-256, release directory, administrator profile,
member account and member profile. Add `--apply` to advance one reviewed native
backfill batch. The Core must settle and complete its own 16-minute drain before
the backfill can start. Keep its original backfill ID, then plan and apply
`ocdr release detection-activation` for that exact member, release, backfill,
StackSet plan and receipt using the authorized StackSet reader profile. Check the
live Core and Fleet consumption per target. The AWS success receipt by itself
does not establish runtime activation.

## Verify drift

Use a target manifest for the exact StackSet ARN and every approved
account/Region pair. Run `stacksets start-drift` using the same scope flags
as `stacksets inventory`, plus a stable `--operation-id`. It checks the
whole StackSet, so the live member account/Region pairs must exactly match
the reviewed manifest. Keep the operation ID and use `stacksets drift-status`
with the same flags before collecting new evidence. After an uncertain
submission, look up that ID before making a new request.

Collect and publish the report using the Fleet integration. During a
dedicated pilot, verify both an initial result and a controlled change to a
disposable StackSet resource that CloudFormation supports for drift. Restore
the resource to the exact template value and verify a subsequent result.
Confirm the checked account, Region, provider timestamp and displayed state
in Fleet Manager. [StackSet inventory and Fleet reporting](stackset-inventory.md)
