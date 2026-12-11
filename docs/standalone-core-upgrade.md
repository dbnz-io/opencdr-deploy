# Upgrade a standalone Core with a Console IAM connection

Use a compatible prebuilt Core release with the native IAM observer. Keep the
workspace bootstrap file used for installation in private storage. Record the
trusted release manifest SHA-256 and the exact bootstrap SHA-256. The bootstrap
file must be a regular file readable only by its owner. You can download the
bootstrap again from the same Console workspace and confirm its exact scope.

The deployment profile needs its usual release permissions plus read access to
the exact stack's API and IAM role. The CLI reads `iam:GetRole`,
`iam:ListRolePolicies`, `iam:ListAttachedRolePolicies`, and `iam:GetRolePolicy`
to check the live observer. Keep AWS credentials and the bootstrap file private.

## Pause and prepare the update

For Core with an active detection feed, [review and apply the read pause](detection-activation.md#later-upgrades-of-an-activated-feed)
before preparing the release. Serialize other infrastructure changes with this
operation.

```sh
ocdr release plan "$CORE_RELEASE" --sha256 "$CORE_RELEASE_SHA" \
  --profile "$DEPLOY_PROFILE" --account-id "$CORE_ACCOUNT" \
  --region "$CORE_REGION" --stage "$CORE_STAGE" --artifact-bucket "$ARTIFACT_BUCKET" \
  --core-console-bootstrap "$BOOTSTRAP_FILE" --core-console-bootstrap-sha256 "$BOOTSTRAP_SHA"
```

Review the returned change set ARN, release and deployed template digests, and
resource changes. The CLI preserves the installed IAM role, API endpoint,
workspace principal and external ID. CloudFormation retains the previous
bootstrap parameters. Legacy API keys stay disabled. A release that drops the
native observer or a role with changed trust or additional policies fails
verification before artifacts are uploaded. Resolve those cases through the
existing workspace and AWS ownership process.

## Apply and verify the reviewed release

```sh
ocdr release execute "$REVIEWED_CHANGE_SET_ARN" \
  --profile "$DEPLOY_PROFILE" --account-id "$CORE_ACCOUNT" --region "$CORE_REGION" \
  --core-console-bootstrap "$BOOTSTRAP_FILE" --core-console-bootstrap-sha256 "$BOOTSTRAP_SHA"
```

Execution rechecks the role, exact route, reviewed workspace parameters, and
the paused-read barrier. Wait for the original CloudFormation update to reach
`UPDATE_COMPLETE` and verify that the existing Console connection still reports
the expected Core identity. If execution is uncertain, check the original
change set and stack before preparing another update.

## Restore detection reads

[Allow the runtime drain and finish a new retained-source backfill](detection-activation.md#first-install-or-upgrade-from-a-core-without-a-feed).
Create a new reviewed activation plan using the updated release and completed
backfill. Include the same workspace bootstrap reference so Deploy can verify
the installed observer overlay as well as the new runtime ZIP.

```sh
ocdr release detection-activation plan "opencdr-$CORE_STAGE" --action activate \
  --directory "$CORE_RELEASE" --release-sha256 "$CORE_RELEASE_SHA" \
  --backfill-id "$BACKFILL_ID" --reason "Reviewed retained backfill after Core upgrade" \
  --output activation.json --profile "$DEPLOY_PROFILE" \
  --account-id "$CORE_ACCOUNT" --region "$CORE_REGION" \
  --core-console-bootstrap "$BOOTSTRAP_FILE" --core-console-bootstrap-sha256 "$BOOTSTRAP_SHA"
```

Review the new activation and apply its exact digest using
`ocdr release detection-activation apply`. Apply reopens the pinned local
bootstrap file, verifies the role, and checks the runtime and completed backfill
again. Check detection reads after activation and reconcile any Fleet consumers
through their normal procedure.
