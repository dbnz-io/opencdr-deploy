"""Final, account-bound detection package step for guided Core installations."""

import time
from argparse import Namespace
from dataclasses import dataclass
from pathlib import Path

from . import detection_packages as packages
from . import guided_install as guide
from . import guided_members, sso_access, terminal_ui
from . import guided_wizard as wizard
from . import regional_install as regional
from .detection_activation import SCHEMA as ACTIVATION_SCHEMA
from .detection_activation import digest
from .fleet_api import FleetManagerError, aws_client

FAILURES = (*regional.REGIONAL_FAILURES, KeyError, TypeError, AttributeError)
say = wizard.print_wrapped


@dataclass(frozen=True)
class Target:
    plan: Namespace
    config: dict
    account: str

    @property
    def deployment(self):
        core = self.config["core"]
        return {"account_id": self.account, "home_region": core["region"], "stage": core["stage"]}

    @property
    def label(self):
        return " · ".join(self.deployment.values())

    def catalog(self, runtime_sha256):
        return packages.load_catalog(self.config["core"]["release_directory"], runtime_sha256)

    def connect(self):
        """Rebind the saved member to the installed stack and its live IAM endpoint."""
        member = wizard.member_fields(self.plan, self.config, self.account)
        guide.require(member is not None, "Restore this account's reviewed AWS profile.")
        guide.require(
            self.config["mode"] == "organization"
            or member["profile"] == self.config["core"]["profile"],
            "Restore the standalone Core profile selected during setup.",
        )
        args = wizard.step_args(self.plan, **member)
        api, stack, template, runtime = guided_members.verified_core_api(args, self.config)
        guide.require(
            api.access == "administrator" and api.config["deployment"] == self.deployment,
            "Core does not match this installation.",
        )
        review = guide.read_json(
            guide.companion(args.plan, "member", f"{self.account}.activation.json"),
            private=True,
        )
        receipt = guide.read_json(
            guide.companion(args.plan, "member", f"{self.account}.activation-receipt.json"),
            private=True,
        )
        guide.require(
            review.get("schema") == ACTIVATION_SCHEMA
            and review.get("action") == receipt.get("action") == "activate"
            and type(review.get("expected_revision")) is int
            and review["expected_revision"] >= 0
            and type(receipt.get("revision")) is int
            and receipt["revision"] == review["expected_revision"] + 1
            and "later_stackset" not in review
            and review.get("account_id") == self.account
            and review.get("region") == self.deployment["home_region"]
            and review.get("snapshot", {}).get("stack_id") == stack
            and review["snapshot"].get("template_sha256") == template
            and review["snapshot"].get("runtime_sha256") == runtime
            and review.get("release_sha256") == self.config["core"]["release_sha256"]
            and receipt.get("activation_sha256") == digest(review)
            and receipt.get("applied") is True,
            "Finish the original detection feed activation first.",
        )
        if self.config["mode"] == "organization":
            record = guide.read_review(args, "core", self.config)
            native = guide.companion(args.plan, "core", "stackset.json")
            guide.require(
                review.get("stack") == stack
                and review.get("stackset")
                == {
                    "deployment_plan": str(native.absolute()),
                    "deployment_plan_sha256": record["native_plan_sha256"],
                    "receipt": str(args.stackset_receipt.absolute()),
                    "receipt_sha256": args.stackset_receipt_sha256,
                },
                "The activation does not match this member's original StackSet operation.",
            )
        else:
            guide.require(
                review.get("stack") in (stack, guide.stack_name(self.config, "core"))
                and "stackset" not in review,
                "The activation does not match this standalone Core stack.",
            )
        api.verify()
        guide.require(guided_members.active_feed(api), "Core feed activation is unverified.")
        caller = aws_client(api.session, "sts").get_caller_identity()
        uid = caller["UserId"].split(":", 1)[0]
        guide.require(
            caller["Account"] == self.account
            and guide.matches(r"(?:AROA|AIDA)[A-Z0-9]{12,64}", uid),
            "Use the IAM user or role for this Core installation.",
        )
        return api, {
            "actor": f"aws:{self.account}:{uid}",
            "plan_sha256": self.plan.plan_sha256,
            "deployment": self.deployment,
            "profile": sso_access.display_profile(member["profile"]),
            "profile_sha256": digest(member["profile"]),
            "stack_id": stack,
            "template_sha256": template,
            "runtime_sha256": runtime,
            "activation_sha256": receipt["activation_sha256"],
        }


def _targets(args, plan, config, *, active=None):
    """Only physical Core deployments are eligible. Forwarders never own a package."""
    if config is not None:
        guide.require(
            config == guide.read_plan(args.plan, args.plan_sha256)
            and config["mode"] in {"standalone", "organization"},
            "Open the original Core plan.",
        )
        accounts = config.get("organization", {}).get("target_account_ids")
        for account in accounts or [config["core"]["account_id"]]:
            yield Target(args, config, account)
        return

    _, parent = regional.open_parent(args)
    guide.require(plan is None or parent == plan, "The regional plan changed.")
    for cohort in parent["cohorts"]:
        members = [
            account
            for account in cohort["members"]
            if active is None or (account, cohort["region"]) in active
        ]
        if not members:
            continue
        child = regional.receipt_for(args, parent, cohort, create=False)
        guide.require(child is not None, "Finish the original Core deployment first.")
        child_args, child_config = child
        for account in members:
            yield Target(child_args, child_config, account)


def _save(path, document):
    """Never replace a review, pending write or receipt on resume."""
    try:
        guide.private_write(path, document)
    except FileExistsError:
        guide.require(
            guide.encode(guide.read_json(path, private=True)) == guide.encode(document),
            "The original package evidence changed. Check the saved plan.",
        )


def _problem(error):
    if isinstance(error, FleetManagerError):
        return terminal_ui.clean(str(error))
    if isinstance(error, OSError):
        return "Check the saved plan, private receipts and connection, then resume."
    return "Check the original installation, AWS permissions and Core version."


def _initialize(args, ready, profile, results):
    """Never change an existing owner's policy. New registry setup has a separate approval."""
    empty = [item for item in ready if item["setup"] in ("empty", "notification-only")]
    if not empty:
        return
    wizard.heading("Set up detection package approvals")
    if any(item["setup"] == "notification-only" for item in empty):
        say(
            "Adding this package to your existing notification policy can invalidate earlier "
            "setup reviews. Existing notification access will not be renewed.",
            color="33",
        )
    say("These Core installations have no package reviewers yet.")
    for item in empty:
        say(f"{item['target'].label} · {item['binding']['profile']}", color="36")
        say(item["binding"]["actor"], indent="    ")
    say(
        "For 30 minutes, each listed IAM identity can read, propose, approve and apply "
        "only the selected package on its own Core. All sessions of the same IAM role "
        "share this access."
    )
    say(
        "The Core policy stays in place after access expires. It allows this identity "
        "to approve its own package as sole reviewer. "
        "This step does not install rules or change AWS IAM.",
        color="33",
    )
    _confirm(
        args,
        "Set up package review for these installations?",
        {
            "action": "Grant one package for 30 minutes. Keep notification restrictions.",
            "allow_self_if_sole": True,
            "permissions": ["approve", "mutate", "read"],
            "targets": [
                {
                    **item["binding"],
                    "prior_review_setup": item["setup"],
                    "effect": packages.setup_effect(
                        item["target"].deployment, item["binding"]["actor"]
                    ),
                }
                for item in empty
            ],
            "package_id": profile["id"],
            "manifest_sha256": profile["sha256"],
        },
        action="Set up package review",
    )
    for item in empty:
        target = item["target"]
        try:
            api, binding = target.connect()
            guide.require(binding == item["binding"], "Core changed during setup.")
            actor = binding["actor"]
            states, setup = packages.inventory(api, actor, item["catalog"])
            guide.require(
                setup == item["setup"]
                and setup in ("empty", "notification-only")
                and packages.read_authority(api, actor) == item["authority"]
                and states[profile["id"]] == "available",
                "Core setup changed. Check the owner's policy.",
            )
            body = {
                "package_id": profile["id"],
                "manifest_sha256": profile["sha256"],
                "request_id": digest([binding, profile["sha256"], "setup"])[:32],
                "reason": "Initial OpenCDR package review for " + profile["id"],
            }
            _submit_once(api, target, "setup", packages.ROUTE + "/setup", body)
            authority = packages.read_authority(api, actor)
            scope = packages.owner(target.deployment)
            grant = authority["grant"]
            guide.require(
                packages.validate_authority(authority, scope, actor)
                and grant["revision"]
                == authority["policy"]["rev"]
                == item["authority"]["policy"]["rev"] + 1
                and (
                    setup == "empty"
                    or all(
                        grant.get(key) == item["authority"]["grant"][key]
                        for key in ("notification_content_sha256", "notification_expires_at")
                    )
                )
                and grant["permissions"] == ["approve", "mutate", "read"]
                and grant["operations"] == ["package.apply"]
                and grant["target_ids"] == [scope]
                and grant["package_id"] == profile["id"]
                and grant["package_manifest_sha256"] == profile["sha256"]
                and grant["package_content_sha256"]
                == digest(packages.operation(item["catalog"], profile))
                and grant["expires_at"] - grant["updated_at"] == 1800
                and authority["policy"]["policy"]
                == {
                    "reviewers": [actor],
                    "operations": (
                        ["configuration.write", "package.apply"]
                        if setup == "notification-only"
                        else ["package.apply"]
                    ),
                    "allow_self_if_sole": True,
                    "emergency_actors": [],
                    "max_lifetime_seconds": 1800,
                },
                "The initial Core policy could not be confirmed. Review the original setup.",
            )
            item.update(setup="configured", authority=authority)
            say(f"{target.label} · Review policy saved. Rules need separate approval.")
        except FAILURES as error:
            results.append(_report(target, {"state": "attention", "reason": _problem(error)}))


def _file(target, name):
    return guide.companion(target.plan.plan, "member", f"{target.account}.package-{name}.json")


def _prior(target, name):
    path = _file(target, name)
    if path.exists() or path.is_symlink():
        return guide.read_json(path, private=True)
    return None


def _profiles(catalog):
    return {p["id"]: p for p in catalog["profiles"]}


def _description(profile, catalog):
    rules = [row["document"] for row in packages.operation(catalog, profile)["changes"]]
    return {
        "package_id": profile["id"],
        "manifest_sha256": profile["sha256"],
        "title": terminal_ui.clean(profile["title"]),
        "version": terminal_ui.clean(profile["version"]),
        "rules": len(rules),
        "enabled": sum(r["enabled"] for r in rules),
        "notify": sum(r["notify"] for r in rules),
    }


def source_names(sources):
    from .core_config import SOURCES

    names = {
        **SOURCES,
        "cloudtrail-management-events": "CloudTrail management events",
        "cloudtrail-read-management-events": "CloudTrail read-only management events",
        "cloudtrail-signin-events": "CloudTrail sign-in events",
        "cloudtrail-data-events": "CloudTrail data events",
        "guardduty-findings": "GuardDuty findings",
    }
    return ", ".join(names.get(src, terminal_ui.clean(src)) for src in sorted(sources))


def _sources(profile):
    requirements = profile.get("telemetry_requirements", [])
    sources = {source for row in requirements for source in row["telemetry"]}
    if sources:
        listed = source_names(sources)
        say(f"Required event sources · {listed}")
    else:
        say("The package does not list its required event sources. Check with the Core owner.")
    flagged = [row for row in requirements if row.get("known_ingestion_issue")]
    if flagged:
        flagged_sources = {source for row in flagged for source in row["telemetry"]}
        say(
            f"The catalog flags {len(flagged)} event delivery "
            f"{'check' if len(flagged) == 1 else 'checks'}. Verify delivery for each target.",
            color="33",
        )
        if "cloudtrail-management-events" in flagged_sources:
            say("Check CloudTrail delivery of GuardDuty changes.", indent="    ")
        if "cloudtrail-read-management-events" in flagged_sources:
            say("Check read events for Secrets Manager and Parameter Store.", indent="    ")
        if "cloudtrail-data-events" in flagged_sources:
            say("Check DynamoDB exports and table read data events for Scan.", indent="    ")


def _compare(catalog, profiles):
    """Use the approved rule documents and each profile's own source requirements."""
    from .core_config_packages import rule_inputs

    for profile in profiles:
        info = _description(profile, catalog)
        wizard.heading(f"{info['title']} · {info['package_id']} · {info['version']}")
        _sources(profile)
        for change in packages.operation(catalog, profile)["changes"]:
            rule = change["document"]
            title = terminal_ui.clean(rule.get("name") or rule.get("title") or "")
            label = terminal_ui.clean(rule["rule_id"])
            if title and title != label:
                label = f"{title} · {label}"
            state = "enabled" if rule["enabled"] else "disabled"
            notify = "on" if rule["notify"] else "off"
            say(f"{label} · {state} · notify {notify}", indent="    ")
            if inputs := rule_inputs(profile, rule):
                say(f"Needs {source_names(inputs)}", indent="      ")


def package_label(profile, catalog):
    info = _description(profile, catalog)
    count = info["rules"]
    return (
        f"{info['title']} · {count} {'rule' if count == 1 else 'rules'} · {info['notify']} notify"
    )


def _choose(catalog, *, preferred=None, planning=False):
    profiles = _profiles(catalog)
    order = ["aws-essential", "aws-standard", "aws-extended"]
    offered = [profiles[name] for name in order if name in profiles]
    guide.require(offered, packages.UNSUPPORTED)
    choices = {profile["id"]: package_label(profile, catalog) for profile in offered}
    if preferred in choices:
        saved = choices.pop(preferred)
        choices = {preferred: f"{saved} · Selected in setup", **choices}
    elif preferred:
        say("Your saved package is unavailable in this release. Choose another.", color="33")
        preferred = None
    choices["later"] = (
        "Choose after installation" if planning else "Set up later · leave rules unchanged"
    )
    choices["compare"] = "Compare rules and required event sources"
    while True:
        if planning:
            say("Save a preference now. You will review and approve rules after installation.")
        else:
            say("Choose one package to review for the empty catalogs above.")
        say("Notify counts rules configured to send alerts. No automatic responses.")
        question = "Which detection package should Core use?"
        if preferred:
            selected = wizard.choose(question, choices, default="1")
        else:
            selected = wizard.choose(question, choices)
        if selected != "compare":
            return selected
        _compare(catalog, offered)


def _preferred(ready):
    preferences = {
        item["target"].config["core"].get("configuration", {}).get("package") for item in ready
    }
    if len(preferences) == 1:
        return preferences.pop()
    say("The installation plans differ. Choose a package for the accounts above.", color="33")
    return None


def _review_inputs(ready, catalog, profile):
    """Check the chosen package again if the user changed it after deployment."""
    groups = {}
    for item in ready:
        target = item["target"]
        if configuration := target.config["core"].get("configuration"):
            from . import core_config

            disabled = core_config.disabled(configuration)
            if disabled:
                groups.setdefault(disabled, []).append(target.label)
    if groups:
        from . import core_config_packages, rule_status

        rule_status.catalog_report(catalog)
        for disabled, targets in groups.items():
            say("Event sources excluded by the installation plan", color="33")
            for label in targets:
                say(label, indent="    ")
            core_config_packages.report_impact(catalog, profile, disabled)


def _confirm(args, question, document, *, action):
    content = {"plan_sha256": args.plan_sha256, **document}
    pin = digest(content)
    path = guide.companion(args.plan, "packages", pin + ".json")
    _save(path, content)
    wizard.confirm(path, pin, question, digest=digest, show_review=False, action=action)


def _pending(target, binding, profile, authority):
    actor = binding["actor"]
    scope = packages.owner(target.deployment)
    policy, grant = authority["policy"], authority["grant"]
    request_id = digest([binding, profile["sha256"], "propose"])[:32]
    return {
        "binding": binding,
        "actor": actor,
        "package_id": profile["id"],
        "manifest_sha256": profile["sha256"],
        "policy_sha256": policy["policy_sha256"],
        "policy_rev": policy["rev"],
        "grant_rev": grant["revision"],
        "approval_id": packages.review_id(scope, actor, request_id),
        "request_id": request_id,
        "expires_at": min(
            grant["expires_at"], int(time.time()) + policy["policy"]["max_lifetime_seconds"]
        ),
    }


def _submit_once(api, target, step, path, body):
    # Each call follows a fresh read of the native state. Retain the exact intent
    # before transport. Only permit a manual replay under the original native ID.
    record = {"path": path, "body": body}
    previous = _prior(target, step)
    if previous is None:
        guide.private_write(_file(target, step), record)
    else:
        guide.require(digest(previous) == digest(record), packages.UNCONFIRMED)
        say(f"{target.label} · {step} request {body['request_id']} is unconfirmed.", color="33")
        _confirm(
            target.plan,
            "Retry this exact request with its original ID? "
            "Core checks for a matching receipt before applying a change.",
            {"target": target.deployment, "original": record},
            action="Retry the original request",
        )
    try:
        packages.request(api, "POST", path, body)
    except FAILURES as error:
        say(
            f"{step} · {body['request_id']} · {_problem(error)} "
            "Checking the original request with Core. No automatic resubmission.",
            color="33",
        )


def _validate_attempt(attempt, binding, profile):
    actor = binding["actor"]
    scope = packages.owner(binding["deployment"])
    request_id = digest([binding, profile["sha256"], "propose"])[:32]
    guide.require(
        attempt["binding"] == binding
        and attempt["actor"] == actor
        and attempt["package_id"] == profile["id"]
        and attempt["manifest_sha256"] == profile["sha256"]
        and attempt["request_id"] == request_id
        and attempt["approval_id"] == packages.review_id(scope, actor, request_id),
        packages.MISMATCH,
    )


def _can_recover_proposal(target, attempt, authority):
    guide.require(
        attempt["expires_at"] > time.time() + 5
        and attempt["policy_rev"] == authority["policy"]["rev"]
        and attempt["policy_sha256"] == authority["policy"]["policy_sha256"]
        and attempt["grant_rev"] == authority["grant"]["revision"]
        and not any(
            _prior(target, step) is not None for step in ("decision", "execute", "receipt")
        ),
        "The original proposal is unavailable. Check it with the Core owner.",
    )


def _check_installed(api, target, attempt, profile, catalog, review):
    proof = packages.verification(api, review, profile)
    if proof is None:
        return None
    states, _ = packages.inventory(api, attempt["actor"], catalog)
    guide.require(states[profile["id"]] == "stored", packages.MISMATCH)
    _save(
        _file(target, "receipt"),
        {
            "attempt_sha256": digest(attempt),
            "approval_id": review["approval_id"],
            "binding_sha256": review["binding_sha256"],
            "request_id": proof["request_id"],
        },
    )
    return {"state": "stored", **proof}


def _apply(item, profile):
    target, catalog = item["target"], item["catalog"]
    api, binding = target.connect()
    guide.require(binding == item["binding"], "Core identity changed during package review.")
    actor, scope = binding["actor"], packages.owner(target.deployment)
    live, setup = packages.inventory(api, actor, catalog)
    guide.require(
        live[profile["id"]] == "available" and setup == "configured",
        "The original Core is no longer ready. Resume to check its current state.",
    )
    authority = packages.read_authority(api, actor)
    guide.require(authority == item["authority"], "Core review permissions changed.")
    sole = packages.validate_authority(authority, scope, actor)
    expected = packages.operation(catalog, profile)
    attempt = item["attempt"]
    if attempt is None:
        attempt = _pending(target, binding, profile, authority)
        guide.private_write(_file(target, "attempt"), attempt)
    else:
        guide.require(_prior(target, "attempt") == attempt, packages.MISMATCH)
    _validate_attempt(attempt, binding, profile)
    key = attempt["approval_id"]
    path = "/reviews/" + key
    reason = "Initial OpenCDR detection package " + profile["id"]
    say(f"{target.label} · Review {key}", color="36")
    review = None
    if item["attempt"] is not None:
        try:
            review = packages.detail(api, attempt, expected)
        except packages.ReviewUnavailable:
            _can_recover_proposal(target, attempt, authority)
    if review is None:
        body = {
            name: attempt[name]
            for name in ("package_id", "manifest_sha256", "expires_at", "request_id")
        }
        _submit_once(api, target, "proposal", packages.ROUTE, {**body, "reason": reason})
        review = packages.detail(api, attempt, expected)
    if review["state"] == "pending":
        if not sole:
            return {"state": "pending", "approval_id": key}
        _submit_once(
            api,
            target,
            "decision",
            path + "/decisions",
            {
                "mode": "self_exception",
                "approve": True,
                "expected_rev": review["rev"],
                "request_id": digest([key, "approve"])[:32],
                "reason": reason,
            },
        )
        review = packages.detail(api, attempt, expected)
    guide.require(
        review["state"] == "approved" and review["expires_at"] > time.time() + 5,
        "The original review is not currently approved. Contact the Core owner.",
    )
    result = _check_installed(api, target, attempt, profile, catalog, review)
    if result:
        return result
    _submit_once(
        api,
        target,
        "execute",
        path + "/execute",
        {
            "expected_rev": review["rev"],
            "request_id": digest([key, "execute"])[:32],
            "reason": reason,
        },
    )
    result = _check_installed(api, target, attempt, profile, catalog, review)
    guide.require(result is not None, packages.UNCONFIRMED)
    return result


def _observe(target):
    api, binding = target.connect()
    catalog = target.catalog(binding["runtime_sha256"])
    actor = binding["actor"]
    states, setup = packages.inventory(api, actor, catalog)
    attempt = _prior(target, "attempt")
    stored = next((name for name, state in states.items() if state == "stored"), None)
    if stored:
        profile = _profiles(catalog)[stored]
        result = {"package_id": stored, "state": "stored", "rule_count": profile["rule_count"]}
        receipt = _prior(target, "receipt")
        if attempt is None:
            guide.require(receipt is None, packages.MISMATCH)
            return result
        _validate_attempt(attempt, binding, profile)
        try:
            review = packages.detail(api, attempt, packages.operation(catalog, profile))
            proof = _check_installed(api, target, attempt, profile, catalog, review)
        except packages.ReviewUnavailable:
            # Live, exact inventory still proves storage when the review grant expires.
            # Never infer current evaluator state from the historical receipt.
            guide.require(
                receipt is not None
                and receipt["attempt_sha256"] == digest(attempt)
                and receipt["approval_id"] == attempt["approval_id"]
                and guide.matches(guide.SHA, receipt["binding_sha256"])
                and guide.matches(r"[a-f0-9]{32}", receipt["request_id"]),
                packages.UNCONFIRMED,
            )
            return {**result, "request_id": receipt["request_id"], "historical_receipt": True}
        guide.require(proof is not None, packages.UNCONFIRMED)
        return {**result, **proof}
    guide.require(
        set(states.values()) == {"available"} and _prior(target, "receipt") is None,
        "Existing rules differ. Ask the Core owner to review them. No rules replaced.",
    )
    guide.require(
        setup in ("configured", "empty", "notification-only"),
        "Ask the owner to finish Core review setup.",
    )
    authority = packages.read_authority(api, actor)
    if setup == "notification-only":
        policy, grant = authority["policy"], authority["grant"]
        prior = policy["policy"]
        guide.require(
            not attempt
            and grant["actor"] == actor
            and policy["rev"] == grant["revision"]
            and policy["owner"] == grant["owner"] == packages.owner(target.deployment)
            and policy["policy_sha256"] == digest(prior)
            and prior
            == {
                "reviewers": [actor],
                "operations": ["configuration.write"],
                "allow_self_if_sole": True,
                "emergency_actors": [],
                "max_lifetime_seconds": 1800,
            }
            and grant["operations"] == []
            and grant["permissions"] == []
            and guide.matches(guide.SHA, grant["notification_content_sha256"]),
            "Ask the owner to review the earlier notification policy.",
        )
        sole = True
    elif setup == "empty":
        guide.require(
            authority == {"policy": {"rev": 0}, "grant": {"revision": 0}} and not attempt,
            "Check this Core's initial review settings.",
        )
        sole = True
    else:
        sole = packages.validate_authority(authority, packages.owner(target.deployment), actor)
    if attempt:
        name = attempt["package_id"]
        profile = _profiles(catalog)[name]
        _validate_attempt(attempt, binding, profile)
        try:
            review = packages.detail(api, attempt, packages.operation(catalog, profile))
        except packages.ReviewUnavailable:
            _can_recover_proposal(target, attempt, authority)
            say(f"Original proposal {attempt['approval_id']} is unconfirmed.", color="33")
        else:
            guide.require(
                review["state"] in ("pending", "approved")
                and review["expires_at"] > time.time() + 5,
                "Review closed or expired. Check the original package with the Core owner.",
            )
            if review["state"] == "pending" and not sole:
                return {
                    "state": "pending",
                    "package_id": name,
                    "approval_id": review["approval_id"],
                }
    return {
        "state": "available",
        "target": target,
        "binding": binding,
        "catalog": catalog,
        "sole": sole,
        "attempt": attempt,
        "authority": authority,
        "setup": setup,
    }


def _selection(item):
    # First-time review access survives a pause before a proposal exists.
    target = item["target"]
    names = set()
    if item["attempt"]:
        names.add(item["attempt"]["package_id"])
    grant = item["authority"]["grant"]
    if "package_content_sha256" in grant:
        profile = _profiles(item["catalog"])[grant["package_id"]]
        guide.require(
            grant["package_manifest_sha256"] == profile["sha256"]
            and grant["package_content_sha256"]
            == digest(packages.operation(item["catalog"], profile)),
            packages.MISMATCH,
        )
        names.add(profile["id"])
    if item["setup"] in ("empty", "notification-only"):
        previous = _prior(target, "setup")
        if previous:
            names.add(previous["body"]["package_id"])
    return names


def evaluator_status(package):
    if package.get("state") == "stored":
        if package.get("runtime_activation") == "verified":
            return "Evaluator · catalog generation observed"
        if package.get("runtime_activation") == "not_verified":
            return "Evaluator · checks pending"
    return "Evaluator · unverified"


def _report(target, result):
    if result["state"] == "stored":
        say(f"{target.label} · {result['package_id']} stored", color="32")
        say(evaluator_status(result), indent="    ")
        if result.get("historical_receipt"):
            say("The earlier receipt is saved. The review is no longer visible.", indent="    ")
    elif result["state"] == "pending":
        say(f"{target.label} · Awaiting owner approval · {result['approval_id']}", color="33")
        say("Ask the Core reviewer to check this ID, then resume the same plan.", indent="    ")
    elif result["state"] == "attention":
        say(f"{target.label} · {result['reason']}", color="33")
    return {**target.deployment, **result}


def configure(args, targets, *, results=None, package_id=None):
    """One selection for the verified scope, independent outcomes for each physical Core."""
    wizard.heading("Detection packages")
    say("Checking the rules and review settings on each Core…")
    # Preserve earlier observations if another account pauses during a review or write.
    if results is None:
        results = []
    ready = []
    for target in targets:
        try:
            item = _observe(target)
        except FAILURES as error:
            item = {"state": "attention", "reason": _problem(error)}
        if item["state"] == "available":
            ready.append(item)
            say(f"{target.label} · Empty rule catalog · {item['binding']['profile']}", color="36")
        else:
            results.append(_report(target, item))
    if not ready:
        return results
    catalog = ready[0]["catalog"]
    guide.require(
        all(item["catalog"]["sha256"] == catalog["sha256"] for item in ready),
        "Different detection catalogs found. Review each original Core plan separately.",
    )
    resumed = set().union(*(_selection(item) for item in ready))
    guide.require(len(resumed) <= 1, "Resume the individual package reviews with the Core owner.")
    if resumed:
        name = next(iter(resumed))
        guide.require(
            package_id in (None, name),
            "A different package is under review. Resume the original selection first.",
        )
        say("Continuing with the package from the original review.", color="36")
    else:
        name = (
            package_id if package_id is not None else _choose(catalog, preferred=_preferred(ready))
        )
        guide.require(
            name == "later" or name in _profiles(catalog),
            "Choose a package from this Core release.",
        )
    if name == "later":
        say("Package setup deferred. These empty catalogs have no rules for new events.")
        say("Choose a package later with ocdr rules install.")
        results.extend({**item["target"].deployment, "state": "deferred"} for item in ready)
        return results
    profile = _profiles(catalog)[name]
    details = _description(profile, catalog)
    wizard.heading(f"{details['title']} · {name} · {details['version']}")
    say(
        f"{details['enabled']} of {details['rules']} rules enabled · "
        f"{details['notify']} configured to notify on matches · No automated response.",
        color="1;36",
    )
    say("These rules apply to new events. Indexing retained detections does not replay events.")
    _sources(profile)
    _review_inputs(ready, catalog, profile)
    say("This step leaves logging unchanged. Check notification delivery separately.")
    _initialize(args, ready, profile, results)
    ready = [item for item in ready if item["setup"] == "configured"]
    if not ready:
        return results
    for item in ready:
        method = "Sole reviewer · approve and apply" if item["sole"] else "Owner review required"
        if item["attempt"]:
            if not item["sole"]:
                method = "Apply only with owner approval"
            method = f"Resume review {item['attempt']['approval_id']} · {method}"
        say(f"{item['target'].label} · {method}")
    say("Core adds rules only to empty catalogs. Existing rules stay untouched.")
    say("Submission includes self-approval only for the sole reviewers shown above.")
    _confirm(
        args,
        f"Submit {details['title']} for {len(ready)} Core "
        f"{'installation' if len(ready) == 1 else 'installations'} and apply where approved?",
        {
            "package": details,
            "catalog_sha256": catalog["sha256"],
            "telemetry_requirements": profile.get("telemetry_requirements", []),
            "operation": packages.operation(catalog, profile),
            "targets": [
                {k: item[k] for k in ("binding", "sole", "authority", "attempt")} for item in ready
            ],
        },
        action="Submit and apply where approved",
    )
    for item in ready:
        target = item["target"]
        try:
            result = {**_apply(item, profile), "package_id": name, "rule_count": details["rules"]}
        except FAILURES as error:
            result = {"state": "attention", "reason": _problem(error)}
        results.append(_report(target, result))
    return results


def _run(args, plan=None, config=None, summary=None):
    try:
        active = None
        if summary is not None:
            active = {
                (row["account_id"], row["region"])
                for row in summary["targets"]
                if row["deployment"] == "verified"
                and row["detection"] == "active"
                and row.get("fleet_registration", "not used") in {"registered", "not used"}
            }
            if not active:
                return
        targets = list(_targets(args, plan, config, active=active))
        guide.require(
            active is None or active == {(t.account, t.deployment["home_region"]) for t in targets},
            "The verified installations differ from the original plan.",
        )
        guide.require(targets, "Finish deploying and activating Core to set detection packages.")
        results = []
        if summary is not None:
            summary["detection_packages"] = results
        results = configure(args, targets, results=results)
        ready = sum(item["state"] == "stored" for item in results)
        say(f"Detection packages stored · {ready} of {len(results)} checked installations")
        if ready:
            say("Confirm that new events reach Core before relying on these detections.")
            say("Run ocdr rules coverage to check event sources and alert settings.")
        if ready == len(results):
            return
        if summary is not None and any(
            item["state"] not in {"stored", "deferred"} for item in results
        ):
            summary["setup"] = "partial"
    except (EOFError, KeyboardInterrupt, wizard.Back):
        if summary is not None:
            summary["setup"] = "paused"
        say("Package setup paused. Keep the original plan and check any pending review.")
    except FAILURES as error:
        declined = str(error) == "No approval recorded for this step"
        if summary is not None:
            summary["setup"] = "paused" if declined else "partial"
        if declined:
            say("Package setup paused without approval.")
        else:
            say(_problem(error), color="33")
    if summary is not None:
        say("Run ocdr install core and continue the saved setup to check detection packages.")
    else:
        say("Return to this plan's detection package step to check the original review.")


def offer(summary):
    if summary.get("targets") and all("stackset_result" in row for row in summary["targets"]):
        return
    if any(
        row["detection"] == "active" and row["fleet_registration"] == "unverified"
        for row in summary["targets"]
    ):
        say("Skipping package setup for Core agents awaiting Fleet registration.", color="33")
    args = Namespace(plan=Path(summary["plan"]), plan_sha256=summary["plan_sha256"])
    _run(args, summary=summary)


def resume(args, regional_plan=None, *, config=None):
    _run(args, regional_plan, config)
