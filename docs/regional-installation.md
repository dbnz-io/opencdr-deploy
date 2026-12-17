# Regional installation and AWS preflight

Run `ocdr install` in a terminal with access to your named AWS profiles.
For multiple AWS accounts, start with **Install Fleet Manager**. For one
independent account, go straight to **Install OpenCDR Core**. Fleet
Manager manages Core agents. Core runs detections in the accounts and Regions
you select.

Use the arrow keys and Enter to choose an option. At a multiple-selection
prompt, use **+** to select all, **-** to clear, Space to toggle one item
and Enter to continue. Type `/back` to change
a setup answer or `/exit` to pause. To use simple numbered prompts, run
`OCDR_SIMPLE_TERMINAL=1 ocdr install`. Use `NO_COLOR=1` to turn off color.

## Install Fleet Manager

Use `ocdr install fleet` to start directly. Select the AWS profile and Region
for Fleet Manager. The environment defaults to `prod`. Type `/stage` at the
Region prompt to change it. The environment becomes part of the AWS stack
name, `opencdr-fleet-manager-{stage}`.

Review the proposed changes and approve deployment. The installer checks AWS
automatically and saves a private Fleet configuration file after verification.
It then checks whether Fleet can administer StackSets. For multiple accounts,
choose **Set up StackSets delegation for multiple accounts** if access is
missing. A single-account installation can skip this step.

Choose **Check Fleet Manager status** under **What next?** for a fresh
read-only check. The installer verifies the original CloudFormation stack,
its template and its API endpoint. It then calls the Fleet observer status
route and verifies the account, Region and environment. If the stack is
verified but the API check fails, check the profile's permission to invoke
`GET /management/observer/v1/status`. This check works before connecting
the Control Plane, delegating StackSets access or installing any Core agents.

### Deployment storage in a new Region

After you authorize installation, OpenCDR verifies or sets up the package
bucket automatically in the deployment account and Region. If AWS reports an
error, keep the saved setup. Resolve the indicated permission or stack issue,
then resume to check the original operation.

### Reinstall Fleet after removal

To start fresh in the **same account, Region and environment**, first back up
the data and stop other writers, deployments and integrations. Then run
`ocdr remove fleet --dry-run`. Choose the installation or its **Fleet data
only** entry and review permanent deletion. Check every listed resource.
Repeat without `--dry-run` if you want to proceed.

If a previous install failed before creating resources, the installer can
also clear its empty CloudFormation review. It checks the original plan,
the failed change set, the exact stack ID and an empty resource list. A
deployed or unrecognized replacement blocks cleanup.

After verified deletion, run `ocdr install fleet`. Choose **Start over** if
an earlier attempt is saved. Select the original Region and environment.
The new attempt gets its own plan and change-set name.

If you **keep data**, the retained DynamoDB table names can block a fresh
install. The installer checks the names with `dynamodb:DescribeTable` before
uploading packages. Keep the original receipts and review storage recovery
before reusing that data. The recovery command does not cover a full Fleet
with Case and Library storage. Choose another environment to start separately.

### Set up access for multiple accounts

Run `ocdr install delegate` to check the saved Fleet again without reinstalling.
Use the profile for the **Organizations management account** shown by the
installer. The installer suggests matching role or SSO profiles and checks
the account with AWS. If you selected a member by mistake, choose the
management profile at the next prompt. Use `/exit` if you need to configure it.
To check a profile independently, run
`aws sts get-caller-identity --profile PROFILE --query Account --output text`.

Review the missing changes. Enabling trusted access lets CloudFormation use
Organizations. Registering the Fleet account as a delegated administrator
gives it [StackSets authority across the Organization](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stacksets-orgs-delegated-admin.html).
The Core target list is separate. Select **View details** to see the
full review. Choose the named action only if authorized. While confirmation is pending, the installer
shows elapsed time and checks AWS every five seconds, then every 30 seconds
after five minutes. Press Ctrl+C to pause and use `ocdr install delegate`
to resume. Checks never resubmit an accepted change. If Fleet runs in
the management account, it needs no delegation. Check trusted
access for that account before using it directly.

Choose **Install OpenCDR Core** to use this Fleet or **Finish for now**.
The workspace connection is separate from StackSets access.

## Install Core

Core builds from source use the hardened storage profile. Tables and buckets
remain after removal and can incur charges. For Organizations, the installer
checks that the package retains every table and bucket before setup proceeds,
including when you resume a saved installation.

Use `ocdr install core` to continue later. Choose your account scope and
verify the saved Fleet by account, Region and environment. If you already
manage a different Fleet, select the existing Fleet option and choose a saved
connection or enter its endpoint, account, Region and stage. Use an AWS
profile authorized to register agents. The installer verifies the Fleet
stack and its IAM roles for reading Core.

Choose the Regions to monitor from the list AWS returns for your profile.
You can type Region codes such as `us-east-1,eu-west-1`, enter `list` to see
available Regions or enter `all-enabled` to select all enabled Regions for
this profile. Type `/stage` here to change the default Core environment.
One Region uses a single regional deployment. For more Regions, choose
one of two layouts.

- **Forward to a home Core.** Choose a Core home Region. For Organization setup,
  each selected account has its own home Core. A reviewed EventBridge stack in
  each additional source Region forwards supported events to that account's home
  Region. Source and destination permissions are checked before the routing
  change. After installing, verify actual event delivery in each source Region.
- **Deploy a Core in each selected Region.** Review the account, Region and stage
  for each Core. The installer creates a separate deployment for each Region.
  For AWS Organizations each regional plan has its own reviewed StackSet scope.
  When the same account has multiple Core deployments, their stages are distinct
  to avoid reusing account-wide resource names.

## Choose Organization targets

For the multi-account Core deployment, the StackSet uses the selected AWS
organizational units (OUs) and the accounts you choose within them. The
installer offers OUs and eligible accounts discovered using the selected
management, Core, or Fleet profile with verified access to the same
Organization. When AWS returns a complete inventory, select accounts directly.
The wizard derives their immediate OUs. For an incomplete hierarchy choose
which direct OUs to inspect. Space selects a row and Enter confirms the list.
Press **+** for all listed eligible accounts, or enter `all` in simple mode.
Simple mode also accepts numbers or IDs separated by spaces. The management
account is excluded. Review up to 50 accounts per plan. If the inventory is
partial, only the verified accounts shown can be selected.

### Use one sign-in for multiple accounts

StackSets deploys Core centrally. The installer also needs
[member permissions](stacksets-implementation-guidelines.md#member-account-roles)
to check each target, verify the deployed code, index retained detections and activate
detections. With a named AWS CLI v2 IAM Identity Center session you can do
this without setting up a local profile for each account.

1. Run `ocdr install core`, select your Organization and choose accounts.
2. Choose **Use AWS SSO** to look up your assigned roles in those accounts.
   If the installer already found a profile for every account, you can
   confirm those suggestions together or choose one SSO session instead.
3. Pick a role when there are several choices. You can choose once for
   accounts with the same options or choose separately. When the deployment
   account is also a target, its profile can verify and activate Core there
   if it has the required member permissions.
4. Review the accounts and roles and select **Verify these accounts with AWS**.
   For missing access, choose an existing named profile or select **Skip this
   account**. You can also type `skip` in simple mode. Check the coverage
   summary before deployment.

The installer uses temporary credentials with your existing assignments.
It creates no profiles and grants no new permissions. The plan saves a
reference to the session, account and role. Sign in again with the same
session to resume. The AWS CLI and SDK manage their own login cache.
The plan applies only to selected accounts. Future enrollment requires
separate review in Fleet Manager.

## Choose a version

A saved installation resumes with its verified package. For a new installation,
your organization's approved package takes priority.

**Official signed releases**

1. Start `ocdr install core` or `ocdr install fleet`.
2. Press Enter on **Latest compatible release** for the displayed version.
   **Choose another version** lists earlier signed packages when available.
3. The installer checks and downloads your selected package. Review the AWS
   plan before approving deployment. Existing stacks stay unchanged until then.

A signed package needs no local compilation. You can still choose
**Build from a local checkout** for a patch or supply a reviewed directory
and the approved SHA-256 of its `release.json`. See the
[manual installation guide](manual-installation.md#approved-release-catalogue)
for offline use and organization catalogues.

**Source builds**

Development builds without the official signer or bundled pins use reviewed
GitHub source tags. The installer verifies the commit, build inputs, project
version and output package. A newly published tag alone cannot authorize a build.
The installer can also offer **Review local Core** for a detected checkout.
Review its directory, commit and working-tree changes before confirming.

Source builds use the repository build tools, Serverless credentials and
the selected AWS profile. Core also uses Docker for Linux dependencies.
The [Core v1.3.1 source](https://github.com/opencdr-io/opencdr/releases/tag/v1.3.1)
includes detection activation, the IAM observer and all three detection packages.
Core v1.3.0 and earlier lack the required guided installation features.
Resuming a saved plan keeps its original verified package.
Fleet v0.2.0 supports the [separate workspace connection](#connect-a-workspace-later)
when the installer verifies its IAM observer API. For guided organization
installs, you can approve a [separate reporting stack](stackset-inventory.md)
to check rollout and drift. Native StackSet operation reports and centralized
alerts require a newer Fleet build.

### Require every selected Region to pass preflight

By default, a partial preflight can return exit code 0. Use
`ocdr install preflight --profile team --region us-east-1 --region us-west-2 --require-all`
to keep the same JSON report and return 1 unless both Regions are available.
This requires at least one explicit Region. Write permissions remain advisory.

## Set up the deployment bucket

After read-only identity checks, OpenCDR reuses verified storage automatically.
Before a required write, review the selected account and bucket names. One
review covers the listed Regions for this preparation pass. Policy changes
require separate approval. Choosing **Pause setup** leaves earlier changes in
place. Keep the draft and resume the same installation to check pending changes.

Automatic setup uses a small CloudFormation stack in the deployment account.
It creates a private encrypted versioned bucket before the Lambda ZIP and
application template can be uploaded. For StackSets it can upgrade a verified
legacy OpenCDR bucket policy. It verifies the exact storage template and
changes before application and checks the resulting storage. S3 requests
and retained storage can incur charges. Fleet and Core deployments still
require their own infrastructure approvals.

## Check AWS permissions before writing

If the installer encounters an expired or missing IAM Identity Center session
while checking your selected profile, it can start AWS CLI v2 sign-in with
your approval. Complete sign-in in the browser, then the wizard retries the
original AWS identity check in the same terminal. For role profiles, it signs
in using the configured SSO source profile. [AWS CLI sign-in](https://docs.aws.amazon.com/cli/latest/reference/sso/login.html)

The preflight runs automatically in the guided installer. Run it separately to
see more detail or check a profile before starting.

```sh
ocdr install preflight --profile member

ocdr install preflight --profile member --account-id 111122223333 \
  --kind core --stage prod --region us-east-1 --region eu-west-1

ocdr install preflight --profile stackset-admin --account-id 444455556666 \
  --kind stackset-admin --call-as delegated-admin --stack-set-name opencdr-prod \
  --region us-east-1 --artifact-bucket us-east-1=approved-artifacts
```

`available` means AWS verified Region availability and the required reads for
this profile. `blocked` includes Regions disabled for that account and known
denials. `unverified` identifies an inconclusive AWS response or missing read
evidence. The report includes the precise action when AWS denies one, and
identifies an SCP when AWS reports that policy source. Optional IAM simulation
is reported separately from AWS observations and cannot establish every
deployment permission. Review the real AWS change set before applying.
[AWS Region API](https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeRegions.html)
and [IAM simulator limits](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_testing-policies.html).

The installer lists excluded account and Region pairs before asking whether
to continue with the passing subset. Its private plan and status keep the
excluded pairs visible. A block that appears later stops the affected
operation. Other reviewed Regions can continue. To add excluded targets,
resolve the reported access issues and create a separate plan for them.

## Choose Core settings

Before you review the plan, choose recommended defaults, customize the
selected Core release or load a saved preset. The initial settings apply to
all selected deployments. After setup, use `ocdr configure core` for one
deployment or `ocdr configure fleet` for selected members. See
[Core configuration](core-configuration.md) for options and compatibility.

## Deploy and verify Core

The installer saves a private plan beside your local registry and works
through the reviewed Regions in order. For a new multi-account StackSet the
installer requests parallel deployment to the selected accounts in that
Region. AWS can run fewer accounts concurrently. The first failure stops
new work, but queued operations can finish. Previously prepared serial plans
keep their original settings. Activation and registration remain per account.

### Core ZIP access for member accounts

When a new StackSet needs cross-account access, **Deploy Core**
shows the exact ZIP, member accounts, Organization and role pattern. Select
**View details** to inspect the full change. Approval lets CloudFormation update the
policy on the original OpenCDR deployment bucket before Core rolls out.
Use a deployment profile that can inspect the stack and bucket, create and
execute change sets and update the bucket policy. Leave other changes to
this stack on hold until the operation finishes.

The grant permits only `s3:GetObject` over TLS for this immutable ZIP.
It remains in place for roles in the listed accounts in this Organization
named `stacksets-exec-` followed by 32 characters. It excludes role paths
and the `stacksets-exec-custom-` prefix. The [IAM pattern](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html#Conditions_ARN)
can match future roles and cannot prove who created them. Review this access
with the bucket owner. The installer keeps existing protection rules and
previous guided grants. Custom buckets require owner-managed access.

The installer checks the updated stack and S3 policy before deployment.
It stops on unexpected changes. A separate AWS policy can still deny a read.
If interrupted, resume the same plan to check the recorded change set.
If its original ID is missing or AWS rolled back the update, ask the bucket
owner to reconcile the change set and stack events before preparing another
review. Previously approved plans gain no new permissions. A failed StackSet
with retained resources needs separate recovery.

### Install Core in additional accounts

In `ocdr install core`, select one Region and only the new accounts. Keep
your existing stage. If the default StackSet already covers other accounts,
the guided review-first flow checks the existing StackSets and proposes a
separate name such as `opencdr-prod-cohort-<id>`. The original membership,
operation and recovery plan stay unchanged. A failed account still belongs to
its original rollout until that membership is removed.

Review the **StackSet name**, **AWS accounts** and any **Core ZIP access**
change. The installer checks member stacks, fixed storage names from the
selected release and registrations in the connected Fleet. The added reads
include CloudFormation ListStackSets, ListStacks and DescribeStacks, DynamoDB
DescribeTable and S3 GetBucketTagging. If a conflict or uncertain read blocks
the review, check the reported account before continuing. Use `ocdr list core`
to find an existing local plan. Resume the original plan for a deployment
that has already started.

If an interruption leaves the new StackSet empty, keep its original child
plan, member profiles and approval. The wizard checks for an existing
operation. If the result is uncertain, stop and reconcile it in CloudFormation.
Only after confirming the exact empty StackSet has no operations or instances
and resolving the reported conflict, use the [guided Core apply command](manual-installation.md)
with the original child plan and review digests. It rechecks the members before
requesting instances. Do not create another plan to bypass this check.

### Identify the failed rollout first

Use `ocdr list core` to find an unfinished rollout, even if you previously
removed its member records from the local list. Match the Region and stage.
Keep the original plan and private receipts. A failed operation can leave
instance records, a rolled-back stack or storage. The installer lists the
physical IDs recorded at rollback separately from verified live resources.
Use the exact reference from the list in place of `REFERENCE`.

```sh
ocdr remove core --name REFERENCE --dry-run
```

A rollout has one review path, so the `--aws` flag is optional for that
reference. This checks the original rollout and storage metadata without scanning
table contents or applying changes. Unverified ownership stops cleanup.
For a compatible regional plan, `ocdr install core --resume-rollout REFERENCE`
opens that plan even when another setup was saved more recently.

After the failed accounts are cleared, use `ocdr list core -a` to find
the original rollout name. Each row shows one account. **Cleared** means
that the installer recorded cleanup for that account. **Stack kept** means
the original stack was outside that cleanup. Both describe the recorded
operation. Check AWS separately for current health. If you want to
reinstall the cleared members, resume that same rollout. You don't need
to run removal again.

If the first check in interactive removal detects an expired SSO sign-in,
the installer offers to open AWS sign-in. With your approval it verifies
the identity again and repeats the read once. Signing in never approves
removal. A dry run prints the login command for the saved profile or SSO
session when available. Use the same rollout reference to check again.
If AWS denies access, review the account, profile and operation in the error.

### Archive bucket name conflicts

Older Core templates reused names across Regions. New guided StackSet
creates qualify the archive bucket, dashboard and monthly budget names
with the Region. Multiple budgets with the same cost filters and
subscriptions can generate duplicate alerts. Older approvals keep their
original template.

For the reviewed legacy Core 1.3.1 archive conflict on `prod`, the installer
can retire a failed regional StackSet when **every** original member failed.
It checks the original deployment, account ownership, archive in another
Region, deleted stacks and absence of the regional tables and buckets,
including any generated bucket names. An unexpected target, active stack
or ambiguous read stops this path.

Run `ocdr remove core`, choose the unfinished rollout and review the exact
accounts and StackSet. After you enter the displayed phrase, the installer
detaches the failed instance records, checks the empty StackSet again and
removes it by its original ID. It leaves all storage and other Regions alone.
After confirmation, run `ocdr install core` and choose **Start over** for that
Region to review a new plan. Reopening the old plan keeps its original names.

### When a StackSet partially succeeds

Run `ocdr install core` and resume the saved plan. Keep the original private
files, including the regional plan and every companion file. Leave the
successful members and the retained storage in place.

Guided recovery supports the pinned Core 1.3.1 release on `prod`, one Region,
review-first Organization enrollment, no forwarding or exclusions, and up to
10 failed member accounts. It checks for a failed initial StackSet CREATE
where every failure was an S3 GetObject denial for the Core ZIP, the failed
stacks have rolled back to DELETE_COMPLETE, and the administrator's artifact
bucket is outside the failed accounts. Other failures need separate review.

**Check ownership first.** The installer reads the original operation, live
StackSet membership, member identities and CloudFormation retention history.
It requires all 14 tables and four buckets in each failed account, including
the two buckets with generated names. It checks the account, Region, physical
IDs, current table IDs, the six original OpenCDR deployment tags, the
CloudFormation template and creation events, and the original execution
role in CloudTrail. S3 also needs a matching creation time and history.
Any conflicting CloudFormation ownership tags stop recovery. Missing
CloudFormation tags alone can be resolved using this other evidence.
The CloudTrail lookups require recent [event history](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html).
If a resource is missing, ambiguous or inaccessible, stop and
reconcile the original stack history and resource metadata with the AWS
administrator. Do not recreate tags, delete storage or start a new plan to
bypass this check. A resource name or a DELETE_SKIPPED event alone cannot
prove ownership.

**Review the changes.** Select **View details** for the exact review.
Approve the named recovery action or keep **Pause setup** selected. The approval lasts 24 hours. An eligible
recovery keeps every account on `prod` and performs these steps.

1. Verify both immutable deployment objects. If needed, update the managed
   deployment bucket through CloudFormation to allow the affected StackSets
   roles to read the exact ZIP. If a member recovery role also needs access,
   the review shows its temporary read grant for the ZIP and template.
   This second grant expires with the review. The expired statement remains
   in the policy. The installer does not edit custom bucket policies.
2. In each failed account, import the existing storage into a replacement
   stack. Verify the physical IDs and drift. Review the runtime changes
   automatically against the pinned template. Only additions and the
   in-place ingestion notification change are permitted. This restores IAM
   resources and can start event processing or incur charges.
3. Detach only the failed StackSet entries with `RetainStacks=true`, import
   the verified replacement stacks by ID and check every original target.
   A separate receipt records the recovery. The original operation remains
   failed. Detection backfill, activation, Fleet registration, collection
   checks and detection package setup continue through their usual steps.

The operator needs read access to the deployment history, IAM role metadata,
storage metadata, notifications, policy, queue and drift checks. Restoring a
member also requires permission to import resources, create and execute
change sets and deploy the reviewed runtime under that member profile.
The StackSet administrator needs permission to maintain the scoped artifact
policy and detach and import the selected stack instances.

If interrupted, resume the same plan. The installer checks recorded
operations and stops on uncertain execution, expired approval, changed
ownership, missing change-set IDs or unexpected changes. An AWS administrator
must reconcile these cases with the original change sets and operation IDs
before further changes. Recovery does not automatically undo partial work.

### Start fresh on the failed members only

For the supported ZIP access failure, `ocdr remove core` offers a separate
permanent removal review. This applies only to the original failed accounts.
The healthy accounts, Fleet Manager, deployment bucket, delegation and
StackSet remain. Live, ambiguous and mixed rollback states stop the process.
A supported rolled-back stack shell is removed through the StackSet only
after explicit review. Its retained storage is verified separately.

1. Stop external writers and consumers and back up any data you need.
2. Select the unfinished rollout. Keep the storage to exit, or explicitly
   allow inspection of its contents. For nonempty tables this reads rows
   and compares hashes. AWS read charges may apply.
3. Review each listed resource, data count and protection change.
   Only the exact confirmation phrase authorizes permanent removal.
   The installer may disable table deletion protection and delete tables,
   bucket contents, versions, markers, unfinished uploads and the buckets.
4. If interrupted, reopen the same rollout in `ocdr remove core`.
   Each action has a private record. An uncertain operation is checked
   without resubmission. Expired approvals or changes in evidence require
   reconciliation. Cleanup across resources is irreversible and non-atomic.
5. After verified removal, use the displayed `ocdr install core --resume-rollout`
   command. Review the ZIP grant and replacement deployment separately.
   Only failed accounts are targeted. Detection setup requires independent
   verification of the whole cohort.

### Deployment steps

Core releases that include read-only CloudTrail management events can
increase the number of events processed or forwarded, and AWS charges.
This is a property of the infrastructure template and applies even if
you defer rule setup. The installer leaves your trail selectors unchanged.

1. **Deploy Core.** Review the proposed AWS changes and approve them when
   ready. For an Organization, confirm the StackSet scope and any requested
   changes to trusted access or delegated administration. The installer
   checks deployment and saves the StackSet receipt before activating members.
2. **Index retained detections.** Core gives older functions 16 minutes from the
   last deployment change to finish. The timer shows the remaining time and
   the next check. Indexing existing detections does not replay old AWS events.
   The installer checks the same job again when the wait ends. Each approval
   covers up to 100 calls for that job in one account and Region, processing
   at most 10 items per batch. If more batches are needed, resume the plan
   and review the next set.
3. **Activate the detection feed.** Approve activation for the displayed Core.
   The installer supplies the reason and reads the detection feed to confirm
   that it is active.
4. **Register with Fleet Manager** if you chose a Fleet. Review the
   registration for each agent. Writes and triage stay disabled. The
   installer reads back the registration and checks detection collection
   separately.
5. **Review event forwarding** if you selected a home Core. Approve each
   source Region's change set after its home Core is active. The installer
   verifies the configuration. Check actual delivery using observed traffic.
   For the new receiver, the member profile needs `events:DescribeRule`
   and `events:ListTargetsByRule` for both home Region processor rules,
   `opencdr-<stage>-processor-rule-1` and `opencdr-<stage>-processor-rule-2`.

The summary shows deployment, detection activation, Fleet registration and
collection for each account and Region. A registered Core can still show
**paused** or **catching up** for collection.

**If Core is active and Fleet registration is unverified**, run
`ocdr install core` and choose **Continue setup**. Check the displayed plan,
account and Region. The wizard rechecks the deployed Core and its feed.
If Fleet confirms the agent is missing and no earlier submission is pending,
review the proposed read-only registration. Approve it to add the agent.
A lost response requires checking the original registration before any
further action. Keep the plan and its receipts.

The guided installer skips package setup for agents awaiting registration.
It checks for previously stored packages on resume. The final summary
reports registration, collection and package status separately. After
registration, [sync the connected Fleet in the Control Plane](#sync-accounts-in-the-control-plane)
to refresh the account list.

## Get agent.json from an existing Core

Run `ocdr fleet agents register` in a terminal without `--file`. You can
also run `ocdr install` and choose **Connect an existing Core to Fleet Manager**.

1. Pick the saved Core by account, Region and stage. If it is missing, choose
   **Find Core in an AWS account**. Choose a profile for the Core account and
   its home Region, then select its CloudFormation stack. StackSet members are
   supported. You can also provide `--core-profile` and `--region` on the command.
2. The wizard verifies the physical stack, API ownership, Core identity and
   active detection feed. It saves a private, credential-free IAM registration
   at `agents/<agent-id>/agent.json` beside your deployment registry. Use
   `--output PATH` for a different file in an existing directory. The wizard
   displays the full path and never overwrites a different file.
3. Choose **Finish with the file only** to stop without contacting Fleet,
   or **Review registration with Fleet Manager**. A saved Core plan keeps
   its original Fleet. Otherwise, choose a saved Fleet or pass `--fleet NAME`.
4. Check both accounts, Regions and stages before approving. Registration
   requires all three Fleet read roles in the Core stack settings. The wizard
   leaves writes and triage disabled. A matching registration needs no new
   submission. If the result is uncertain, rerun the wizard with the same
   registry and Fleet to check the original attempt.
5. Once Fleet confirms the registration, [sync accounts in the Control Plane](#sync-accounts-in-the-control-plane).

Discovery requires access to STS caller identity, CloudFormation
`DescribeStacks` and `DescribeStackResource`, and the Core observer status
and feed. Selecting a saved physical stack avoids listing other stacks.
For a new named Fleet connection, run `ocdr fleet connect --help` and use
`--access administrator` with the appropriate Fleet profile.

**Already have a reviewed file?** The direct command
`ocdr fleet agents register --fleet <saved-name> --file agent.json`
submits it without the wizard or an approval prompt. Use the Core agent
file for that command. The workspace connection JSON is for the Control Plane.

## Sync accounts in the Control Plane

1. Open **Control Plane → Fleet → Deployments**.
2. In **Fleet Managers**, find the verified manager that matches the AWS account,
   Region and stage shown in your terminal.
3. Select **Sync accounts** next to **Add AWS accounts**.
4. Check the linked account count. Open **Accounts & groups** to find your Core account.

On older versions, select **Add AWS accounts** on the same row. Choose
**Continue to Install Core**, **Continue to Register Core**, then
**Continue to Sync accounts**. Select **Sync accounts**. These steps move
through the guide. You can leave your existing installation in place.

Check detection collection separately in Fleet Manager.

## Turn on collection after registration

For a new, dedicated Fleet, the wizard checks that every registration
belongs to this installation and is ready for first collection. Keep the
original Fleet and Core plans. Avoid other deployments, registration changes
and recovery operations while the update runs. Polling affects the whole
Fleet, including future enabled IAM agents, and can incur AWS charges.

1. Approve preparing a CloudFormation change set. Review the Fleet, profiles,
   Core accounts and Regions. You can decline and leave the feeds active.
2. Review the schedule and Lambda environment updates, then approve applying
   the change set. The wizard rechecks the registrations and change set before
   execution. It keeps the existing template and other parameters.
3. The wizard checks for collection for up to two minutes. If an agent still
   shows a pending receipt, resume the original Core plan later to check
   again. If interrupted, resume that same plan to check the AWS operation.

The Fleet profile needs access to read agent recovery status, check the
recovery lock, scan the registry (`dynamodb:Scan`) and review and execute
CloudFormation change sets. The Core profiles need permission for transactional
reads of the relevant records (`dynamodb:GetItem`). For a shared Fleet,
changed registrations or incomplete evidence, the wizard leaves the polling
decision to the Fleet administrator.

## Choose a detection package

This is the last step in guided Core installation. Choose once for all verified
Core accounts and Regions with an empty rule catalog. A forwarding Region uses
the package on its home Core. Review the affected targets and profiles before
you approve. **Set up later** leaves the rule catalog unchanged. Select
**Compare rules and required event sources** for the bundled rules,
their notification settings and their input requirements.

| Package | Enabled rules | Rules configured to notify | Focus |
| --- | ---: | ---: | --- |
| Essential | 11 | 11 | Root access, security controls and GuardDuty findings |
| Standard | 20 | 12 | Essential plus identity, secrets and storage |
| Extended visibility | 26 | 14 | Standard plus network, database and additional GuardDuty activity |

These packages have no automatic response actions. They apply to new events.
The earlier indexing step processes existing detection records only. Check
CloudTrail and GuardDuty delivery and the notification destination separately.
Read-only management activity needs read event delivery. The DynamoDB Scan
rule also needs CloudTrail data events for the relevant tables. Enabling
additional logging can incur charges. This step leaves logging settings alone.

The installer reuses each member's verified AWS identity to call its Core
administrator API. It reads the embedded catalog from the reviewed Core ZIP.
It compares its contents, the current account and the live Core deployment
before proposing any changes. Matching rules are reported as stored. If the
catalog contains different rules, the installer leaves them in place for
the Core owner to review. A stored package alone does not establish that
the evaluator loaded it or that events are arriving.

**First installation.** If both the Core review policy and grants are empty,
a separate approval initializes a policy for package changes. It designates
the displayed IAM identity as sole reviewer with self-approval and grants
30 minutes of access for the selected package only. Every session of that
IAM role shares this access. The policy remains after the grant expires.
This approval leaves AWS IAM unchanged. The installer then asks you to
approve the actual package. Select **View details** to inspect the exact rules.

**Existing review policy.** The installer keeps existing grants and approval
requirements. If another reviewer is required, share the displayed review ID
with the authorized Core reviewer and continue the same saved plan after
approval. An expired grant requires help from the Core owner.

**Resume.** Run `ocdr install` and select **Resume OpenCDR Core**, or use
**Configure detection packages** in the original plan's step menu. Keep the
plan, runtime ZIP and local receipts together. After a lost response, the
installer checks the original review before proceeding. If a write remains
unconfirmed, review the request ID before explicitly retrying it. Results
are reported separately for each account and Region.

## Connect a workspace later

1. **Control Plane website.** Open **Fleet Manager → Setup** in this workspace.
   Find the Role ARN (`PlatformBootstrapRoleArn`) and External ID
   (`PlatformExternalId`). Older pages may show them under **I don’t see
   this output**.
2. **Terminal.** Choose **Connect to Control Plane** or run `ocdr install connect`.
   Enter both values, one at a time. The fields are visible. If you need
   hidden input, enter `/paste` at Role ARN. You can also enter the path to
   the private installer input there. Review the account, Region, role and
   access. Choose **Create workspace connection** once. `ocdr` prepares the
   changes and applies them only if they match this review. If you pause
   before execution, review and approve again when you resume. After
   verification the installer saves `*.fleet.connection.json`. Choose **Show private JSON**
   only if the screen and scrollback are private.
3. **Control Plane website.** Return to the same workspace, paste the entire
   connection JSON, select **Connect Fleet Manager** and check the result.
   Keep `*.fleet.installation.json` for the local Core setup only.

### Use a different Role ARN or External ID

1. Open **Fleet Manager → Setup** in the new Control Plane workspace.
   Copy its Role ARN and External ID together.
2. Run `ocdr install connect` and choose **Connect another workspace**.
   Enter the two new values. To resume or reopen an additional connection,
   choose this same option and enter its original pair again.
3. Review the account, Region and proposed read-only access. Choose
   **Create workspace connection**. A new connection creates a
   separate CloudFormation stack with its own IAM role and Secrets Manager
   secret. AWS charges can apply.
4. After verification, paste the **new** JSON into the same workspace.
   If the Control Plane reports `FLEET-02`, ask the platform administrator
   to check the exact observer role and External ID for this workspace.

**Use the original connection JSON** reopens the first connection. Each
additional workspace has its own file and access. The original stays active.
Removing access to an old workspace requires a separate review of that
workspace’s IAM role and connection. Keep your original installation plan,
connection files and receipts private. Never edit the JSON to switch workspaces.

### Connecting Fleet v0.2.0

This version has an observer API but lacks built-in workspace parameters.
The installer checks the original Fleet stack, its template and its deployed
API Gateway stage. For compatible installations, it offers a separate
`opencdr-fleet-workspace-…` CloudFormation stack in the same account and
Region. Review the workspace role, then approve the connection to create
a read-only IAM role and a connection secret in AWS Secrets Manager.
The existing Fleet stack stays in place. The private JSON becomes available
after the installer verifies the new stack, role and secret.

Keep the original plan and receipts. Run `ocdr install connect` again to
check that connection. If a review or execution has an uncertain result,
check the original operation in CloudFormation before proceeding. A role
with access to the observer API still needs a successful connection check
in your workspace.

The workspace stack has its own lifecycle. When retiring the integration,
disconnect it in the Control Plane and review the separate stack in
CloudFormation for removal. Confirm its identity against the original
connection review. `ocdr remove fleet` leaves this separate stack in place.

## Remove one installation

Run `ocdr list` for a compact table of local installations and rollouts
that need review. Filter it with `ocdr list fleet` or `ocdr list core`.
Each row shows the AWS account, Region, profile, stage, local status and
name. Listing makes no AWS calls.

Use `ocdr list -a` or `ocdr list all` to include retained Fleet storage and
Core rollout history. You can also add `-a` to either filter. A **Data**
row represents storage left after Fleet removal. It may still incur costs.
A **Rollout** name identifies the whole operation across its member rows.
Use the interactive picker to forget a single local member record.

You can run `ocdr remove core` or `ocdr remove fleet` without flags in a
terminal. Use `--aws` to go straight to AWS review or `--local` to forget a
record. A noninteractive dry run for an individual installation requires
`--name` and one of those two flags. A unique rollout name needs only
`--name` and `--dry-run`.

- `ocdr remove fleet` and `ocdr remove core` let you choose one record.
  Add `--dry-run` to inspect the selection without applying changes.
- **Local** removes the selected entry from the list and preserves installer
  evidence. AWS resources stay active and can continue to incur costs.
- **AWS** appears only when the local evidence identifies the original
  deployment and physical stack. A configured name or observed endpoint alone
  offers local removal and Cancel. To uninstall from AWS, select the original
  installation from `ocdr list`. Forcing `--aws` on a local-only record stops
  without removing it. For a Core StackSet member the
  installer targets that one member in one Region and keeps the StackSet.
  It leaves Organization-wide trusted access and delegation in place.

The Fleet AWS choices have different consequences.

- **Keep Fleet tables and data buckets** removes the application stack and
  leaves its storage. This is the default for `--aws`. The retained entry
  appears in `ocdr list fleet -a` after a confirmed uninstall.
- **Permanently delete** checks the stack first and requires a second exact
  phrase for storage after stack removal. It erases the verified Fleet
  DynamoDB tables, data buckets, object versions, delete markers and unfinished
  uploads. Shared package storage, separate backups, Core and delegation stay.
  Previously retained data needs only the storage confirmation.
- Preview the full scope without writes using
  `ocdr remove fleet --name REFERENCE --aws --delete-data --dry-run`.
  Use the reference from `ocdr list fleet -a`. A read-only check cannot prove
  that the profile can perform every delete operation.

Keep private receipts and leave external writers stopped throughout removal.
AWS history must confirm the original stack and storage identities. In
particular, the original S3 creation event must still be available within
the 90-day CloudTrail lookup window. If evidence is missing or storage is
protected, the CLI stops. Removal across resources is not atomic. After an
interruption, use `ocdr list fleet -a` to find the current retained reference
and reopen that data review. Confirmed absences are checked again on resume.

For a read-only AWS review of one Core installation, use
`ocdr remove core --name REFERENCE --aws --dry-run`. Before confirming a
real uninstall, stop incoming work, disable dependent registrations,
disconnect integrations and back up data. The installer checks resource
policies, worker activity and retained storage. It refuses unverified or
unsafe targets. Type `details` to see affected resources. Only the exact
confirmation phrase starts the AWS changes. Lambda workers are paused
and drained before removal. Retained resources and separate buckets can
still incur charges.

If interrupted, keep the review files and reopen the original record with
the same command. Workers may still be paused. After submission, the
installer checks the original operation without submitting another delete.
An unconfirmed result keeps the local record for investigation.

## Continue a reviewed plan

Press Ctrl+C during a wait to pause monitoring. AWS operations already
submitted may continue. Run `ocdr install` and choose **Resume OpenCDR Core**
or **Resume Fleet Manager**. The installer rechecks identity, access and the
original deployment before moving on. If AWS has yet to confirm a change,
keep the original files and check that operation before approving any further
changes. Starting over keeps existing plans, receipts and AWS resources.

For manual control, keep the original regional plan, its SHA-256 and its
companion files. Substitute the actual plan path and digest in these commands.

```sh
ocdr install resume --plan ./regional-install.json --plan-sha256 "$PLAN_SHA"
ocdr install status --plan ./regional-install.json --plan-sha256 "$PLAN_SHA"
```

The explicit `resume --plan` command lets you select individual deployments
and routes. Use `ocdr install core` to continue the guided sequence.
