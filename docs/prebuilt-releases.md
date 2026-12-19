# Prebuilt releases

The `release` commands deploy a reviewed CloudFormation template and runtime ZIP
using Python and AWS credentials. Customers do not need Node, Docker, Serverless
Framework or a Core source checkout for this path.

A release directory contains `release.json`, `template.json` and `runtime.zip`.
The [official catalogue](#signed-official-catalogue) authenticates the manifest
digest. For manual installations, obtain that SHA-256 through your reviewed
release channel. The installer checks the manifest and both artifact hashes.
Only the official GitHub path allows a redirect to the GitHub release asset host.

If the account has no artifact bucket, prepare one using the same CLI. Review and
execute the returned change set, then wait for the bootstrap stack to reach
`CREATE_COMPLETE`. This is a one-time operation per account and region; reuse its
bucket for later releases. It blocks public access, enforces TLS and bucket owner
ownership, enables encryption and versioning, and retains the bucket on deletion.

```sh
ocdr release bootstrap --profile customer-admin \
  --account-id 123456789012 --region us-east-1
ocdr release execute REVIEWED_BOOTSTRAP_CHANGE_SET_ARN \
  --profile customer-admin --account-id 123456789012 --region us-east-1
```

The bucket name is `opencdr-artifacts-ACCOUNT_ID-REGION`. An existing customer-owned
bucket can be used instead. Bootstrap creates a new stack; it does not adopt or
modify an existing bucket. AWS authentication must already be configured.

```sh
ocdr release verify ./release --sha256 MANIFEST_SHA256
ocdr release plan ./release --sha256 MANIFEST_SHA256 \
  --profile customer-admin --account-id 123456789012 --region us-east-1 \
  --stage prod --artifact-bucket CUSTOMER_OWNED_ARTIFACT_BUCKET
ocdr release execute REVIEWED_CHANGE_SET_ARN \
  --profile customer-admin --account-id 123456789012 --region us-east-1
```

`plan` verifies the AWS account and bucket owner, uploads immutable artifact paths,
preserves existing optional template parameters, refuses to remove retention
protection, and returns the complete CloudFormation change set. `execute` accepts
only an available change set in the selected account and region. Inspect stack
completion in CloudFormation before connecting. Pass exact trusted Fleet role ARNs
with repeated `--principal-arn` options. New installations disable legacy access.
Upgrades preserve the existing `LegacyApiEnabled` and `ManagementPrincipalArns`
parameters unless explicitly overridden. Pass `--legacy-api` when first migrating
a source-compiled stack that has no such parameters; use `--disable-legacy-api`
after all clients have migrated.

Compatible Fleet artifacts also accept `release plan --poll-interval-minutes 5
--full-refresh-minutes 60`. These configure health/configuration observation, not
detection delivery. The CLI validates bounds and preserves omitted settings on
upgrades. It rejects these options for Core and older Fleet artifacts that do not
advertise the corresponding template parameters.

Compatible Core artifacts with the durable detection feed accept
`release plan --detection-replay-days 14` (7–30 days; default 7 for new
installations). Omitted values preserve an existing stack's setting. This controls
feed replay, independently of searchable detection or case retention. It does
not backfill historical detections or configure Fleet's detection cadence. The
CLI rejects the option for Fleet and older Core artifacts without the parameter.

Keep using prebuilt releases for stacks created from these artifacts. Moving a
new artifact-created stack back to a source deployment can rename generated IAM
roles and requires a separate migration review.

Create one secret-free connection file usable by both CLI and MCP:

```sh
ocdr release connection ./customer.json --url CORE_STAGE_URL \
  --profile customer-operator --account-id 123456789012 \
  --region us-east-1 --stage prod --access operator
ocdr api request GET /status --connection ./customer.json
OPENCDR_CONFIG_FILE=./customer.json opencdr-mcp
```

For source-based development, `installations add` defaults to IAM and requires the
expected account ID. Existing saved installations retain legacy behavior until
explicitly replaced with IAM configuration. Content operations use the management
API; the deprecated shell loader now delegates to that same API.

Maintainers compile and audit their templates and Linux runtime ZIPs in CI, then
run `release export TEMPLATE ZIP OUTPUT --product opencdr --version VERSION
--account-id BUILD_ACCOUNT --region BUILD_REGION --stage BUILD_STAGE`.
The exporter preserves CloudFormation logical IDs, parameterizes deployment
identity, and rejects templates containing multiple distinct runtime archives.
Feature and security profiles remain properties of the reviewed template; publish
and test each supported profile as a separate artifact. A release is ready only
after installing its exported artifact in a clean stack and upgrading a retained
stack, including a runtime code change. Validate supported account and regional
configurations before advertising them. Source compilation and local unit tests
alone do not satisfy that gate.

The candidate workflow's automatic profile builds hardened Core and standard
Fleet Manager, matching the installer. A standard Core build cannot be used
for Organization StackSets because it allows storage deletion.

The candidate build runs from `main` with approval in GitHub's `release-build`
environment. Set its `SERVERLESS_LICENSE_KEY` secret and the
`OPENCDR_RELEASE_BUILD_ROLE_ARN` variable. Keep credentials out of dispatch inputs.
It uploads review artifacts without publishing a public release. Core v1.3.1 supports
[guided source builds](regional-installation.md#choose-a-version). The
prebuilt path separately requires verified deployment assets.

### Prepare the release build account

Choose a dedicated AWS packaging account with an existing GitHub OIDC provider
for `token.actions.githubusercontent.com` and audience `sts.amazonaws.com`.
Review [the build role](../examples/release-build-role.yaml) with its administrator.
The template uses the [GitHub immutable OIDC subject](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-aws)
for repository 1436057056 in owner 366256653 (`opencdr-io`). Only the two names for the
approved rename and the `release-build` environment are listed. Keep that
environment restricted to `main` with required reviewer approval. Remove the
old name after cutover. Before using a role created before the transfer, review
and update its trust policy against this template. Verify the actual subject
before issuing credentials. Changing this file does not update a deployed role.

Use CloudFormation to review this template in the chosen build account and
set the environment variable above to the resulting `ReleaseBuildRoleArn`.
The role has no attached permission policies. The build reads its own
[account identity](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html)
to make the exported template portable. If a service build requests more
AWS access, inspect that call before changing permissions. Keep deployment
roles and customer accounts out of the build. The first real packaging run
must verify the service's build requirements.

### Signed official catalogue

The public installer reads a signed list of compatible prebuilt Core and
Fleet Manager releases. The public verification key ships in the CLI once.
Routine component releases require no CLI edits, rebuild or PyPI upload.
A different signer, deployment format or installer contract needs a coordinated
installer update. New releases never upgrade installed AWS stacks automatically.

When migrating, keep previously signed catalogue entries intact. Historical
component addresses remain valid in signed records. The installer retrieves
their assets from `opencdr-io` and checks the original manifest and file
digests. Signing a renewal carries forward an old address only when the
entire active pin matches the previous signed entry. New releases must use
the current owner.

#### Prepare a component

1. Run **Build deployment candidate** on Deploy main with the immutable service
   tag `vMAJOR.MINOR.PATCH` and **automatic** profile. The stable candidate step
   checks the same package requirements as the catalogue publisher.
2. Test a clean install and a retained-stack upgrade. Verify IAM, notifications,
   Core detection packages, activation and Fleet registration as applicable.
   Keep the build's `MANIFEST.sha256` and approval evidence.
3. Attach the exact `release.json`, `template.json` and `runtime.zip` to that
   stable public GitHub release in `opencdr-io/opencdr` or
   `opencdr-io/opencdr-fleet-manager`. Keep all three files accessible without
   a GitHub login. A source tag or SBOM alone is insufficient. Corrections
   require a new version. Never overwrite previously signed assets.

#### Start the official channel once

1. Establish a dedicated Ed25519 signing key under your release team's control.
   Confirm its public fingerprint independently. Commit **only the public key**
   in `src/opencdr_deploy/data/official-allowed-signers` on Deploy main.
   Use one OpenSSH allowed-signers line in the form
   `ocdr-official ssh-ed25519 BASE64_PUBLIC_KEY`. Keep it a regular file with
   mode 0644 or stricter. The installer never downloads a trust key.
2. Protect the GitHub environment `release-catalogue` with required reviewers
   and restrict deployments to main. Store the corresponding private OpenSSH
   key as the environment secret `OCDR_CATALOGUE_SIGNING_KEY` only. The signing
   runner requires a key usable without an interactive passphrase. Do not
   put the key in workflow inputs, repository files or build artifacts.
3. With the workflow changes on main, create one public, non-draft **prerelease**
   tagged `ocdr-catalogue-v1` on repository 1436057056. Both
   `opencdr-io/opencdr-deploy` and `opencdr-io/ocdr` work during the rename.
   Keep the original release and asset sequence after renaming. Leave its assets
   empty for bootstrap. It must allow appending new assets. Reserve this
   prerelease for catalogue entries. It is excluded from PyPI publication.
4. Prepare both components. Run **Review and publish signed release catalogue**
   on main in **bootstrap** mode with `core_tag`, `core_sha256`, `fleet_tag`
   and `fleet_sha256`. Each digest is the lowercase 64-character SHA-256 of
   the corresponding reviewed `release.json`.
5. Compare the review summary against the build digests and deployment evidence
   before approving the signing job. Verify `ocdr release sync --official`
   using a fresh installation with the approved signer. Expect both versions
   and sequence 1. To check the signed pair against a built CLI wheel, run
   `bash packaging/ocdr/smoke.sh dist/ocdr --official` from the installer
   repository. This service release check needs the approved signer in the
   wheel and the live catalogue. PyPI publication checks the CLI independently.

#### Publish further versions

Set the repository variable `OCDR_CATALOGUE_AUTOMATION=true` for daily discovery,
or run **discover** manually. The workflow proposes the newest complete stable
version of each component. Check the proposed tags and checksums against
independent test evidence. Discovery alone grants no approval.

Use **update** to supply a specific newer tag and digest for one or both
components. The unchanged component is rechecked. Each approval signs the
exact candidate using the `ocdr-catalogue-v1` namespace. Publication checks
the baseline again, validates the signed pair and appends a unique asset
such as `catalogue-00000000000000000002.json`. If another publication won the
race or readback is uncertain, inspect that original asset and run a new review.

The catalogue lasts 90 days. When no release is pending, discovery proposes
renewal on Mondays during the last 30 days. Use **renew** to request it earlier
or recover from expiry. Renewal rechecks both packages and advances the
sequence without changing their versions. Approve it before expiry to avoid
interrupting new installs.

#### Verification and recovery

The signed payload uses `opencdr.official-catalogue/v1` and `guided-install/1`.
It binds exact GitHub release URLs and manifest digests for up to 20 versions
per component. The installer verifies the latest sequence against its private
cache at `~/.config/opencdr/official-catalogue-v1.json`. It rejects conflicting
pins, rollback, invalid signatures and expired catalogues. A new machine relies
on the bundled signer, the current public listing and the signed validity period
until it has a local history. Keep the cache when troubleshooting.

For release practice, run the catalogue tests in the Deploy checkout. They use
temporary test keys, synthetic deployment packages and simulated GitHub transport.

```sh
python -m pytest tests/test_signed_catalogue.py tests/test_catalogue_client.py \
  tests/test_catalogue_publish.py tests/test_release_catalogue_workflow.py
```

## Deploy across multiple AWS accounts

Use the [StackSet workflow](stacksets-deployments.md) for a new installation
across AWS Organizations member accounts. Providing the Organization/OU
scope to `release plan` chooses the StackSet planner. Run a reviewed
StackSet plan with `stacksets apply`.

## Detection read activation

Core releases containing the durable feed require the
[reviewed activation procedure](detection-activation.md) after installation or
upgrade. Detection processing continues while new indexed reads and receipt
progress remain gated. Before upgrading an activated feed, pause its reads with
Deploy. Release execution rechecks this boundary and claims a deployment barrier.
For a new compatible Fleet, the installer includes enabled detection polling in
the reviewed change set, even when the pinned template defaults to paused. Use
`--pause-detection-polling` to prepare a paused installation with `release plan`.
Existing Fleet updates retain the saved setting unless explicitly changed. A
Core needs an activated feed, a verified Fleet registration, and the required
read access before Fleet can collect its detections.
