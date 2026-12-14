# Regional installation and AWS preflight

Start with `ocdr install` in a terminal and choose **Fleet Manager installation**
or **OpenCDR Core installation**. Fleet Manager manages and registers Core
agents. Core runs detections in the AWS accounts and Regions you select.

## Install Fleet Manager

Use `ocdr install fleet` to configure Fleet, review its change set, apply it
and verify the deployed stack. The stage becomes part of the
`opencdr-fleet-manager-{stage}` AWS stack name. The installer saves a private Fleet
configuration JSON for later Core setup. To get a Control Plane connection
JSON as well, supply that workspace's private Fleet bootstrap file during
setup. The installer shows the file paths after verifying Fleet. Choose
**Continue to Core installation** or **Finish for now**.

## Install Core

Use `ocdr install core` to continue later. Choose **Use Fleet from this
installer** to verify and reuse the original Fleet, or select another
existing Fleet. Single-account Core also supports independent installation.
The installer verifies your named AWS profile, discovers its AWS Regions
and asks which Regions you want to monitor.
Type Region codes such as `us-east-1`. At a Region prompt, enter `list` to see
the available Regions.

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

Choose **Reuse an existing Fleet Manager** and use a saved Fleet connection or
enter its endpoint, account, Region and stage. Select the AWS profile authorized
to manage its registrations. The installer verifies the Fleet, its physical
stack and the IAM roles it uses to read Core. Each new Core is verified and
activated before its reviewed registration. One verified Fleet can be shared
across the regional Core plans.

## Choose Organization targets

For the multi-account Core deployment, the StackSet uses the selected AWS
organizational units (OUs) and the accounts you choose within them. The
installer offers OUs and eligible accounts discovered using the selected
management, Core, or Fleet profile with verified access to the same
Organization. When AWS returns a complete list with one choice, press Enter
to use it. For other choices, enter the numbers shown or paste the IDs from
**AWS Organizations → AWS accounts**.

## Set up the deployment bucket

Enter an approved S3 bucket name in the selected account and Region, or press
Enter to review setting up the default bucket. The wizard first asks permission
to prepare a CloudFormation change set. Review the AWS resource changes, then
approve applying them. The wizard shows stack progress and continues after it
verifies the bucket. If you close the wizard, continue setup to check the same
operation. This step prepares storage for deployment packages. Fleet and Core
deployment have their own review and apply steps.

## Build from a local repository

Under the release source for each new component, choose **Build from a local
source repository** and enter the path to the Core or Fleet Manager checkout.
Review the selected Git commit and any working-tree files included in the
build. The CLI packages the reviewed source in an isolated directory, verifies
the resulting portable release and records the manifest digest in the plan.
This path requires the repository's build tools and Serverless credentials.
The Core build also uses Docker for its Linux Lambda dependencies. Packaging
uses the named AWS profile for account and configuration reads.

The signed catalogue and reviewed release directory options remain available.
For a custom prebuilt directory, use the independently approved SHA-256 for
`release.json` in that directory. A local source build records its own digest.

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
regional operation. Choose another reviewed Region from the same plan.

## Continue a reviewed plan

If a setup step fails, retry it or save and exit. You can enter `/exit` at a
setup prompt or press Ctrl+C. Run `ocdr install` again to continue the saved
setup or start over. Progress is stored beside your local registry. The wizard
rechecks AWS identity and access on resume. If a plan already exists, continuing
checks the original plan's deployment status before showing the reviewed steps.
Starting over keeps existing plans and receipts on disk.

Keep the original regional plan, its SHA-256 and its companion files.

```sh
ocdr install resume --plan ./regional-install.json --plan-sha256 "$PLAN_SHA"
ocdr install status --plan ./regional-install.json --plan-sha256 "$PLAN_SHA"
```

The menu keeps separate progress for each Core deployment and each forwarding
route. For an uncertain AWS response, reconcile the original result from the
same plan and receipts. Deployment, activation, Fleet registration and
forwarding configuration each have separate status. Event delivery must be
verified from observed traffic.
