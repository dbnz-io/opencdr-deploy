# Changelog

## 0.16.3 (2026-12-19)

- Enable detection polling by default when installing a new compatible Fleet
  Manager. The guided installer shows the polling setting in the AWS change-set
  review. To start paused, use `release plan --pause-detection-polling`.
- Preserve the saved detection polling setting on Fleet upgrades. Reject
  upgrade packages that cannot retain the setting before uploading artifacts.

## 0.16.2 (2026-12-17)

- After Core registers with Fleet Manager in an AWS Organization, review
  the selected StackSets and approve scheduled reporting in one step.
  Fleet checks rollout every five minutes and requests a drift check daily
  at 03:10 UTC. Drift checks never change Core resources.
- Connect your workspace before or after installing Core. To set up reporting
  later, run `ocdr install connect` where you saved the installation plans.
- Retry temporary connection failures during read-only reporting checks.
  AWS changes still require a confirmed outcome before you can proceed.

## 0.16.1 (2026-12-17)

- Choose the original Fleet connection or enter another workspace’s Role ARN
  and External ID with `ocdr install connect`. Keep separate AWS reviews,
  private JSON files and resumable operations for each connection.
- Approve a new Fleet workspace connection once. The installer checks the
  AWS changes against that approval before applying them in the same run.
- Explain which workspace resources remain after a Fleet uninstall.

## 0.15.0 (unreleased)

- Discover compatible prebuilt Core and Fleet Manager versions from an
  independently signed catalogue. Keep saved plans and administrator choices.
  The official channel needs a trusted public key and a first approved pair.
- Add release review, signing, renewal and publication to GitHub Actions.
  Component updates within the supported contract can ship independently of the CLI.

- Add `ocdr rules` for package comparison, status, coverage and sample tests
  across standalone Core and Fleet selections. Review edits, preserve custom
  rules and alert preferences, and resume an interrupted owner review.

- Offer optional, reviewed notifications at the end of installation. Configure
  one central destination per channel on Fleet or send directly from one Core.
- Check saved or candidate packages offline with `ocdr notifications check`.
  Use `--live` for one service. Report blocked Core settings before requesting
  a destination and preserve pending requests when a review expires.
- Preserve existing Fleet workspace parameters during reviewed release updates.
- Add guided setup, list, test, remove and resume commands. Private prompts
  keep webhook credentials out of command arguments and local setup records.
- Include Fleet delivery resources in collection review and storage checks.
  Preserve Core package restrictions when adding a notification review.

## 0.14.0 (unreleased)

- Use named guided approvals with a safe initial selection. Keep exact
  target confirmations for destructive AWS operations.
- Ask for workspace values directly, label website and terminal steps,
  and reveal the saved connection JSON only on request.
- Review storage changes for the selected account and Regions before writes.
  Show storage observations and the original plan on pause.
- Compare packaged rules, notification flags and required event sources.
  Report deployment, activation, rule storage, evaluation and collection
  separately. Retained detection indexing does not replay past events.
- Check earlier Fleet registration and removal attempts before further action.
  Keep feature dry runs and failed Core preparations from changing local settings.
- Keep command help local. Run `ocdr doctor` for offline checks and
  `ocdr --deployment NAME doctor` for a specific deployment.
- Distinguish AWS identity read failures and support `install preflight
  --require-all` for scripts that need every requested Region to pass.

## 0.13.0 (unreleased)

- Default guided Core source builds to the verified public v1.3.1 release.
  Choose Essential, Standard or Extended visibility at the end of setup.
- Reuse the StackSets administrator profile for Core in its own account when
  it has the required permissions. Show **Skip this account** in the profile menu.
- Offer compatible release tags only. If Core has no supported tag, offer a
  detected local checkout for explicit review before building.
- Verify Core member accounts with one named AWS SSO session. Review assigned
  roles together and resume with the approved access without creating profiles.
- Separate retained storage from Fleet Manager and Core installations in
  `ocdr list`. Use aligned columns or compact rows for narrow terminals.
- Connect compatible Fleet v0.2.0 installations to the Control Plane through
  a separate reviewed workspace stack. Save and display the verified private
  JSON without reinstalling Fleet.
- Add **Check Fleet Manager status** to verify the original stack and the live
  Fleet observer API independently of workspace setup.
- Check the correct Organizations service principal for StackSets. Wait for
  AWS to confirm delegation automatically, with progress and safe resume.
- Offer stable GitHub versions in guided setup. Verify the selected tag, Git
  commit, source tree and package. Building a patched checkout is an explicit choice.
- Build Core with hardened storage and reject incompatible saved StackSet
  packages before deployment.
- Manage regional deployment storage automatically. Reuse verified buckets,
  check the original operation on resume and report blocked permissions in place.
- Let Fleet operators keep their data or separately confirm its permanent
  removal, including data retained by earlier recorded AWS uninstalls.
- Give a fresh Fleet installation a distinct plan and change-set name when
  reusing the original account, Region and environment.

## 0.12.0 (unreleased)

- Recognize both missing-stack responses when preparing an artifact bucket
  in a new Region. Resume the same request and keep separate approval for
  bucket creation.
- Check the original Fleet change set after interrupted preparation and
  report confirmed failures and conflicting DynamoDB tables.
- Check the Fleet release's fixed table names before uploading artifacts.
  Keep existing storage in place and offer a separate environment when
  those table names are already in use.

## 0.11.0 (unreleased)

- Offer local removal and Cancel for Fleet and Core records that lack
  original deployment evidence. Never switch an explicit AWS request to
  local removal.
- Recognize CloudFormation's unused-export response during AWS review.
  Keep blocking dependent stacks and incomplete checks, and show when
  the read-only checks are running.

## 0.10.0 (unreleased)

- Save the verified Control Plane JSON separately from the local Core setup
  file. Offer to display it privately when the connection is ready.
- Check StackSets access when Fleet finishes. Use `ocdr install delegate`
  to review missing trusted access and delegation for a saved Fleet.
- Select all enabled Regions and multiple eligible accounts in Core setup.
  New multi-account StackSets request parallel deployment within a Region.
- List Fleet and Core by account, Region and profile with `ocdr list`.
  Remove a local entry or explicitly approve a single AWS uninstall with
  `ocdr remove fleet` or `ocdr remove core`.

## 0.9.0 (unreleased)

- Preserve CloudFormation parameter patterns when packaging Fleet Manager. Report
  malformed cached packages before uploading them to AWS.

- Guide Fleet Manager and Core setup from one terminal, with profile discovery,
  keyboard navigation, resumed plans and a separate workspace connection step.
- Discover approved packages and compatible local sources. Offer a verified
  Fleet Manager source download when a local checkout is missing.
- Guide eligible dedicated Fleets through a reviewed polling update, resume
  the original operation after interruptions and check collection per agent.

## 0.5.0 - 2026-11-02

- Add a step-by-step SOC operator guide for applying a platform-generated file.
- Refuse fleet files that redirect an existing local installation to another
  account, region or stage, or register the same known AWS deployment twice.
- Report missing deployed feature outputs as unknown instead of assuming defaults;
  include the deployed Core version when the stack reports it.

## 0.4.0 - 2026-10-28

- Make `opencdr-deploy` the supported interface for management, catalog loading,
  local/deployed tests, coverage forwarding, cost reporting, and ingestion canaries.
- Retain generic script execution and `api core-cli` as deprecated compatibility paths.

## 0.3.0 - 2026-10-28

- Install, upgrade, and inspect the independently released `opencdr-mcp` package.

## 0.2.0 - 2026-10-27

- Install and retain exact tagged OpenCDR Core releases without a separate clone.
- Upgrade or roll back named installations by switching managed Core versions.
- Reconcile one or more installations from a strict TOML configuration file.
- Target separate AWS profiles and accounts with a fail-closed account-ID guard.
- Document declarative feature flags, multi-account behavior, and source management.

## 0.1.0 - 2026-10-27

- Initial deployment registry, immutable packaging, feature management, operational
  scripts, and complete OpenCDR REST API access.
