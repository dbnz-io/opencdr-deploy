# OpenCDR StackSets implementation guidelines

Draft for a manual staging pilot. Start with one new Core instance in an
approved member account and one Region. After the pilot passes, use the same
process for the reviewed account/OU pairs in the next rollout. Keep the
existing standalone staging stack on its current deployment path.

## 1. Choose the AWS accounts and release artifacts

| Role | Required for the staging pilot |
| --- | --- |
| AWS Organizations administrator | Enable CloudFormation StackSets trusted access from the Organizations management account. If a member account will administer StackSets, register it as a delegated administrator. For dbnz, the previously verified Organizations management account is `062699727140`. |
| StackSet administrator | Use the management account or a registered delegated administrator in the StackSet Region. Use `--call-as delegated-admin` for the latter. The Organizations management account cannot be a target of a service-managed StackSet. |
| Pilot Core account | Select an exact approved AWS OU, member account and Region. The proposed staging member is `711699152753` in `us-east-1`. Confirm the actual AWS OU and use a new Core stage, for example `stackset-pilot`, after checking for name and resource conflicts. |
| Fleet security account | Host Fleet in the approved security account. Fleet can run outside the Organizations management account. For a new Fleet pilot, use a separate Fleet stage with detection polling paused. |
| Release operator | Obtain a reviewed OpenCDR Deploy build, a digest-pinned **hardened** Core package and a digest-pinned Fleet package with StackSet evidence support. Keep each `release.json`, `template.json` and `runtime.zip` together. |

Use short-lived AWS identities. Before applying anything, verify each profile's
account with `aws sts get-caller-identity --profile PROFILE`. Get the actual
Organizations OU and confirm the direct account membership in the AWS setup.
AWS uses the intersection of the reviewed OUs and account IDs. AWS Organizations
controls that membership separately from OpenCDR Context and Fleet groups.
Delegated administrator registration is organization-wide at AWS. Restrict the
actual caller roles and keep the target manifest and Apply approval under review.
[AWS service-managed StackSets](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stacksets-orgs-associate-stackset-with-org.html)
· [Register a delegated administrator](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stacksets-orgs-delegated-admin.html)

For dbnz, the staging login identified the expected member account, while the
delegated StackSets access check was denied for that session. Use a verified
management or delegated role for the AWS control plane. The approved pilot OU
and compatible licensed release bundles still need to be confirmed before Apply.
For a manual rehearsal, install Deploy from the verified local candidate in a
dedicated virtual environment. Check that `opencdr-deploy stacksets member --help`
and `opencdr-deploy release detection-activation plan --help` show the options
used below. Use the normal licensed build and release export process for the
Core and Fleet artifacts. [Prebuilt releases](prebuilt-releases.md)

## 2. Bootstrap permissions

Use `docs/stackset-permissions.md` in `opencdr-gitops-starter` for both deployment
methods. The bootstrap prepares reviewable CloudFormation templates offline.
Review the generated policies and change sets in their owning accounts. The
Organizations administrator handles trusted access and delegation separately.

The initial pilot uses AWS's default service-managed execution roles. AWS
creates a `stacksets-exec-*` role with `AdministratorAccess` in each selected
member. The narrow Plan and Apply role policies govern who can submit the
reviewed rollout. Review the execution role separately before expanding the
pilot. AWS now supports a custom execution-role template for service-managed
StackSets. OpenCDR's initial deployment lane uses the default AWS role today.
[AWS execution roles](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stacksets-custom-execution-role.html)

Use the temporary Apply role through the reviewed Deploy command or GitHub
job. Deploy checks direct membership and sends the exact OU/account
intersection with automatic enrollment disabled. The AWS IAM role scopes
resources and Regions. The reviewed runner enforces the operation fields.
Use a dedicated pilot OU that contains only the approved accounts, and verify
that automatic deployment is disabled after creation. [AWS automatic deployments](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stacksets-orgs-manage-auto-deployment.html)

| Function | Manual CLI | GitHub Actions |
| --- | --- | --- |
| Plan and observe | Separate IAM Identity Center-backed role profiles in the StackSet administration account | Separate OIDC roles restricted to the exact repository and protected Plan/Observe environments |
| Apply | Dedicated short-lived operator role after review of the exact plan digest | Separate OIDC Apply role, protected default branch, independent required reviewer, and same-run plan digest |
| Inventory and drift | Read role for inventory and an authorized operator for a whole-StackSet AWS drift scan | Protected evidence reader for inventory. Run drift under the separately scoped AWS operator or customer infrastructure automation |
| Publish reports | Exact-object publisher role in the Fleet account | Separate OIDC publisher bound to the protected evidence environment |
| Activate a fresh member | Member operator for direct AWS reads and activation, plus the StackSet administrator-side rollout and quarantine readers | Complete the same reviewed per-member procedure with the member operator after observing the CI rollout |

Use two buckets. Put release templates and ZIPs in the versioned artifact bucket,
owned by the StackSet caller and in the Core Region. Use immutable
`opencdr-stacksets/` writes and the specific approved cross-account runtime
readers. The separate versioned evidence bucket is owned by the Fleet account.
Fleet reads one report object, and the publisher writes that object. Fleet's
hosted observer role uses its documented invoke route.

1. Copy the starter's `examples/stackset-rollout.json.example` and
   `examples/stackset-permissions.json.example`. Review both and record their
   byte digests. For CLI-only, set `github_repository` to `null` and fill in
   the exact SSO-backed IAM role principals. For GitHub, set the exact
   repository and use the protected OIDC environments.
2. Run `scripts/stackset_permissions.py` from that starter. In manual mode use
   `--rollout ./stackset-rollout.json`. In GitHub mode use `--commit "$MERGED_COMMIT"`.
   Both modes use the same digest flags. Here is the manual command.

   ```sh
   python -B scripts/stackset_permissions.py --rollout ./stackset-rollout.json \
     --rollout-sha256 "$ROLLOUT_SHA256" --permissions ./stackset-permissions.json \
     --permissions-sha256 "$PERMISSIONS_SHA256" --output ./reviewed-bootstrap
   ```

3. Review and provision `stackset-administration.json` in the StackSet caller
   account/Region and `fleet-stackset-evidence.json` in the Fleet account/home
   Region. Use their Plan, Observe, Inventory, and Publisher role outputs.
   Use your customer provisioning role to create a CloudFormation change set
   for each file. For the initial administration stack, run the command below
   from the parent of `reviewed-bootstrap`. Use the Fleet template, Fleet
   bootstrap profile and Fleet Region for the second stack.

   ```sh
   aws cloudformation create-change-set --profile "$ADMIN_BOOTSTRAP_PROFILE" \
     --region "$AWS_REGION" --stack-name "$ADMIN_BOOTSTRAP_STACK" \
     --change-set-name "$BOOTSTRAP_CHANGE_SET" --change-set-type CREATE \
     --template-body file://reviewed-bootstrap/stackset-administration.json \
     --capabilities CAPABILITY_IAM --query Id --output text
   ```

   Describe and review the returned change-set ARN. Use the same profile and
   Region with `aws cloudformation execute-change-set --change-set-name ARN`.
   After deployment, check `ApprovedScopeMatched` and the role and bucket
   outputs. The scoped read roles are now ready for the rollout plan.
4. After installing Fleet and reviewing the Core plan in Steps 3 and 4, rerender
   into a new output directory with the exact
   `--plan`, `--plan-sha256` and `--release` of the approved installation.
   Review the administration bootstrap update that adds `ApplyRoleArn` and
   access to the pinned runtime object. For GitHub, do this while the same
   workflow run waits for Apply approval. End the bootstrap write access by
   rerendering with the observed StackSet ARN after rollout. Preserve the
   original plan and release for the approved ZIP policy.

### Member-account roles

Use the verified `stacksets member` result and its CloudFormation resource IDs
to scope the operator policy before activation. Set `observed_stack_set_arn`
and `activation_member_stacks` in the refreshed bootstrap manifest to provision
`ActivationProofRoleArn` for the administrator-side proof. Grant these separate
permissions to the short-lived member profiles in the customer's IAM IaC.

| Member access | IAM scope |
| --- | --- |
| Backfill API | `execute-api:Invoke` on the exact member API and stage, for the administrator `GET /status`, `POST /detections/backfills/<job>`, job status/results `GET`, and `POST .../step` routes. Bind the operator in the reviewed Core IAM trust. |
| Stack and runtime reads | `cloudformation:DescribeStacks`, `GetTemplate`, `ListStackResources` on the exact member stack ARN. `lambda:GetFunctionConfiguration` and `ListAliases` on the reviewed Core function ARNs. AWS requires `Resource: "*"` for `lambda:ListEventSourceMappings`. Use a separate read statement bounded to the member role and Region. |
| EventBridge and table reads | `events:ListTargetsByRule` on the exact template-owned default-bus rules. `dynamodb:DescribeTable` on the reviewed source and feed tables and `dynamodb:GetItem` on the feed head, reviewed backfill row and activation receipt. |
| Activation write | `dynamodb:UpdateItem` for the `detections` head and `dynamodb:PutItem` for `activation#*` on the exact feed table. Use separate key conditions and `dynamodb:EnclosingOperation=TransactWriteItems` for the write statements. |

[Lambda IAM actions](https://docs.aws.amazon.com/service-authorization/latest/reference/list_lambda.html)
· [DynamoDB transaction permissions](https://docs.aws.amazon.com/amazondynamodb/latest/developerguide/transaction-apis-iam.html)

## 3. Install Fleet before provisioning the Core members

1. Verify the pinned Fleet package. Prepare its change set in the Fleet account
   using the normal [prebuilt release procedure](prebuilt-releases.md).
2. For a fresh pilot Fleet release, include `--pause-detection-polling` and
   `--stackset-evidence-object "$FLEET_REPORT_BUCKET/$FLEET_REPORT_KEY"` in
   `release plan`. Review and execute the exact change set. Verify the Fleet
   stack and its reported deployment identity after completion.
3. Record the exact AWS role ARNs exported by the Fleet stack. Use the
   [Fleet IAM onboarding contract](https://github.com/dbnz-io/opencdr-fleet-manager/blob/main/docs/iam-and-rollouts.md)
   to choose the principals for the reviewed Core plan and the intended access
   level. For StackSets, supply the approved Core trust principals before first
   deployment, including the approved human administrator path for backfill.
4. Connect the hosted workspace to the verified Fleet deployment using the
   [Fleet connection bundle](https://github.com/dbnz-io/opencdr-fleet-manager/blob/main/docs/access.md#connect-the-hosted-platform).
   Keep the bundle in the authorized connection workflow. Use the Fleet API and
   CLI for registration if hosted onboarding is unavailable.

## 4. Deploy the new Core member

### Manual CLI

Run from the administration Region, which is also the member deployment Region
for this pilot. Set `STACKSET_CALL_AS` to `self` or `delegated-admin`.
Add one `--principal-arn` per reviewed IAM principal.

```sh
opencdr-deploy release verify ./core-release --sha256 "$CORE_RELEASE_SHA256"
(
  set -C
  opencdr-deploy stacksets plan ./core-release --sha256 "$CORE_RELEASE_SHA256" \
    --profile "$STACKSET_PLAN_PROFILE" --account-id "$ADMIN_ACCOUNT" \
    --organization-id "$ORGANIZATION_ID" --management-account-id "$ORG_MANAGEMENT_ACCOUNT" \
    --call-as "$STACKSET_CALL_AS" --region "$AWS_REGION" --stage "$CORE_STAGE" \
    --stack-set-name "$STACK_SET_NAME" --organizational-unit-id "$PILOT_OU" \
    --target-account-id "$MEMBER_ACCOUNT" --artifact-bucket "$ARTIFACT_BUCKET" \
    --artifact-bucket-owner "$ADMIN_ACCOUNT" --principal-arn "$FLEET_CORE_ROLE_ARN" \
    --principal-arn "$CORE_BACKFILL_OPERATOR_ARN" > core-stackset-plan.json
)
```

Review the release hashes, every account/OU pair, the new StackSet name, trusted
Core principals and the bucket. Record the SHA-256 of the exact reviewed file as
`REVIEWED_PLAN_SHA256`. Apply uses the reviewed file within its 24-hour window.
Use `shasum -a 256 core-stackset-plan.json` on macOS or `sha256sum` on Linux.

```sh
opencdr-deploy stacksets apply --plan core-stackset-plan.json \
  --plan-sha256 "$REVIEWED_PLAN_SHA256" --directory ./core-release \
  --profile "$STACKSET_APPLY_PROFILE"

opencdr-deploy stacksets observe --plan core-stackset-plan.json \
  --plan-sha256 "$REVIEWED_PLAN_SHA256" --profile "$STACKSET_OBSERVE_PROFILE" \
  > core-stackset-observe.json
```

Save the Apply output and the operation ID. If Apply times out, use the original
plan and digest to observe that operation. Repeat observation until the parent
and every approved target succeed and `deployment_verified` is `true`. Keep the
successful observation file and record its byte SHA-256 as `OBSERVE_SHA256`.

### GitHub Actions

1. In the starter, pin the reviewed Deploy wheel and dependencies in
   `deploy-install.lock`. Review and merge `stackset-rollout.json` with the
   release digest, AWS scope, Core IAM trust and storage details above.
2. Configure [protected rollout environments](https://github.com/dbnz-io/opencdr-gitops-starter/blob/main/docs/stackset-rollout.md)
   and their exact OIDC roles. Dispatch **OpenCDR StackSet rollout** on the
   protected default branch with the full commit and manifest byte digest.
   Use plan-only for rehearsal. Rehearse the role and scope checks before
   authorizing an Apply run.
3. In a fresh run with Apply requested, review the same-run plan and digest.
   An independent reviewer approves the protected Apply job. If the result is
   uncertain, use the original plan to observe AWS.
4. Download the exact native plan from `stackset-plan-<run>-1` and
   `observation.json` from `stackset-observation-<run>-1`. Retain `receipt.json`
   and both byte digests. Use those original files as `core-stackset-plan.json`
   and `core-stackset-observe.json` in the member steps below. If the workflow's
   observation is still pending, collect a successful observation of the same
   approved plan using the manual `observe` command. Merge validates the
   requested change. The protected reviewed workflow performs the rollout.

## 5. Verify, activate and register each new Core member

1. Resolve the exact member stack ARN from the original plan, approved
   observation and current AWS StackSet instance. Use the verified member ARN
   with the member profile to read the CloudFormation stack outputs. Inspect
   deployment account, Region, Core version, security profile and
   `ServiceEndpoint`. Use the endpoint to build an IAM administrator connection.
   Check that Core `GET /status` reports the expected deployment and version.

   ```sh
   MEMBER_STACK_ARN=$(opencdr-deploy stacksets member --plan core-stackset-plan.json \
     --plan-sha256 "$REVIEWED_PLAN_SHA256" --receipt core-stackset-observe.json \
     --receipt-sha256 "$OBSERVE_SHA256" --profile "$STACKSET_OBSERVE_PROFILE" \
     --target-account-id "$MEMBER_ACCOUNT" --region "$AWS_REGION")

   aws cloudformation describe-stacks --profile "$CORE_MEMBER_PROFILE" \
     --region "$AWS_REGION" --stack-name "$MEMBER_STACK_ARN" \
     --query 'Stacks[0].Outputs[?contains([`ServiceEndpoint`,`CoreAccountId`,`CoreHomeRegion`,`CoreVersion`,`CoreSecurityProfile`],OutputKey)]'

   opencdr-deploy release connection ./core-admin.json --url "$CORE_URL" \
     --profile "$CORE_BACKFILL_PROFILE" --account-id "$MEMBER_ACCOUNT" \
     --region "$AWS_REGION" --stage "$CORE_STAGE" --access administrator
   opencdr-deploy api request GET /status --connection ./core-admin.json
   ```

2. Wait at least **16 minutes after the latest stack or Lambda change**. Then run a
   new retained-source backfill using the
   [Core backfill procedure](https://github.com/dbnz-io/opencdr/blob/main/docs/detection-backfill.md).
   An empty new installation still requires a completed backfill. Save its
   job ID, final revision and findings. Account for missing retained history.
3. Prepare the fresh-member activation plan. Its AWS checks bind the original
   deployment and current member to the retained runtime and feed evidence.
   Review the output and set `ACTIVATION_PLAN_SHA256` to the `sha256` printed
   by the activation planner. The StackSet plan and observation use byte
   digests. The activation planner uses its own review digest.

   ```sh
   opencdr-deploy release detection-activation plan "$MEMBER_STACK_ARN" \
     --action activate --directory ./core-release --release-sha256 "$CORE_RELEASE_SHA256" \
     --stackset-plan core-stackset-plan.json --stackset-plan-sha256 "$REVIEWED_PLAN_SHA256" \
     --stackset-receipt core-stackset-observe.json --stackset-receipt-sha256 "$OBSERVE_SHA256" \
     --stackset-admin-profile "$STACKSET_ACTIVATION_PROFILE" \
     --profile "$CORE_MEMBER_PROFILE" --account-id "$MEMBER_ACCOUNT" --region "$AWS_REGION" \
     --backfill-id "$BACKFILL_ID" --reason 'Reviewed staging pilot backfill and findings' \
     --output activation.json

   opencdr-deploy release detection-activation apply activation.json \
     --sha256 "$ACTIVATION_PLAN_SHA256" --stackset-admin-profile "$STACKSET_ACTIVATION_PROFILE" \
     --profile "$CORE_MEMBER_PROFILE" --account-id "$MEMBER_ACCOUNT" --region "$AWS_REGION"
   ```

4. Verify the Core indexed detections API and the reported feed generation.
   Register the verified member in Fleet with its exact Core URL, account,
   Region and stage, starting with `allow_writes: false`. Read the registration
   back and verify identity and health. Enable Fleet detection polling through
   the reviewed Fleet change set only after verifying consumer setup and the
   feed activation. Record a healthy poll, checkpoint and lag.

## 6. Verify drift in Fleet Manager

1. Build an approved [target manifest](stackset-inventory.md) for the exact
   StackSet ARN, stage and all member account/Region pairs in that StackSet.
   Set management mode to `cli` or `gitops`. Record the manifest's byte digest.
2. Use the [inventory and drift commands](stacksets-deployments.md#verify-drift)
   to start `stacksets start-drift` with a stable operation ID and follow it
   with `stacksets drift-status`. A drift scan covers the whole StackSet. Use
   the same ARN, reviewed targets, account, Region and `--call-as` mode for
   status and inventory. Inspect the original ID after an uncertain submission.

   ```sh
   stackset_scoped() {
     opencdr-deploy stacksets "$@" --account-id "$ADMIN_ACCOUNT" \
       --region "$AWS_REGION" --call-as "$STACKSET_CALL_AS" \
       --stack-set-arn "$STACK_SET_ARN" --targets ./stackset-targets.json \
       --targets-sha256 "$APPROVED_TARGETS_SHA256"
   }

   stackset_scoped start-drift --profile "$STACKSET_DRIFT_PROFILE" \
     --operation-id "$DRIFT_OPERATION_ID"
   stackset_scoped drift-status --profile "$STACKSET_DRIFT_PROFILE" \
     --operation-id "$DRIFT_OPERATION_ID"
   ```

3. Run `stacksets inventory` and publish its sanitized result with the exact
   [Fleet report envelope](stackset-inventory.md#show-the-report-in-fleet-manager)
   and authorized publisher. The CLI publisher uses the report instructions in
   [Fleet access](https://github.com/dbnz-io/opencdr-fleet-manager/blob/main/docs/access.md#connect-stackset-deployment-reporting).
   GitHub can collect and publish the same evidence through the
   [protected evidence workflow](https://github.com/dbnz-io/opencdr-gitops-starter/blob/main/docs/stackset-evidence.md).

   ```sh
   stackset_scoped inventory --profile "$STACKSET_INVENTORY_PROFILE" > stackset-report.json
   ```

4. In **Fleet Manager → Deployments**, confirm the deployment mode, exact
   account/Region, AWS instance status, drift observation time and Core
   evidence. The report can cover one exact StackSet per Fleet connection.
   Publish a new report after each scan. Reports age out after three hours and
   AWS drift observations after 26 hours.
5. For a dedicated disposable pilot, capture an in-sync baseline. Choose a
   drift-supported low-impact property that is explicit in the reviewed
   template, such as an isolated CloudWatch alarm's description. Record its
   original value, change only that property, rerun drift, and publish the
   report showing the selected member as drifted. Restore the exact value and
   prove a new scan shows it in sync. Keep all three report timestamps.
   [AWS StackSet drift](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stacksets-drift.html)
   · [Resource type support](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/resource-import-supported-resources.html)

Keep AWS deployment, drift, Core identity, detection-feed activation and
runtime/evaluator evidence as separate acceptance checks. CloudFormation drift
covers supported, explicitly configured properties. Once Core reports and its
Fleet registration is verified, a rule GitOps change uses the starter's separate
rule rollout. Commit the rule and matching target request together, then run
**prepare**, obtain independent approval, **apply** and **observe**. In manual
mode, use the equivalent owner review and apply flow. Context list and allocation
changes have their own review scope. The AWS deployment target list is separate
from those memberships.
Guarded updates to an already active StackSet-managed detection runtime remain
a separate release gate. Existing standalone installs, runtime updates and
recovery changes each require their supported procedures and approval scopes.

## Evidence to retain

Keep the bootstrap review, release digests, reviewed plan and digest, Apply
operation ID, verified observation, installed Core identity, backfill review,
activation receipt, Fleet registration and poll evidence, and the baseline,
drifted, and restored reports. Record access refusals and incomplete AWS scans
as unavailable or partial. For routine evidence collection, run drift nightly
and publish the latest inventory hourly.
