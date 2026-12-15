"""Actionable, redacted failures for read-only Core StackSet checks."""

import shlex
from contextlib import contextmanager

from botocore import exceptions as sdk

from . import regional_preflight, sso_access
from .fleet_api import FleetManagerError


class StackSetReadError(FleetManagerError):
    """A failed read. Never retry the enclosing deployment or removal here."""

    def __init__(self, message, *, login=None):
        super().__init__(message)
        self.login = login


def _login(profile):
    # Use the wizard's profile chain rules, including the original SSO source
    # for role profiles. Transient member aliases aren't AWS CLI profiles.
    from . import guided_wizard

    try:
        if sso_access.is_managed(profile):
            name = sso_access.session_name(profile)
            if name:
                return "--sso-session", name
        elif source := guided_wizard._sso_source_profile(profile):
            if not source.startswith("-"):
                return "--profile", source
    except (FleetManagerError, sdk.BotoCoreError, OSError, AttributeError, TypeError, ValueError):
        pass
    return None


def _reason(error, profile, login):
    code = (
        error.response.get("Error", {}).get("Code") if isinstance(error, sdk.ClientError) else None
    )
    if regional_preflight.sign_in_expired(error):
        if login:
            return "AWS SSO sign-in is missing or expired."
        if sso_access.is_managed(profile) or not isinstance(error, sdk.ClientError):
            return (
                "AWS SSO sign-in is missing or expired. Check the saved SSO session "
                "and sign in again."
            )
        return "AWS temporary credentials expired. Refresh the credentials for this profile."
    if isinstance(error, sdk.ProfileNotFound):
        return "AWS profile not found. Restore the original profile in your AWS configuration."
    if isinstance(error, (sdk.NoCredentialsError, sdk.PartialCredentialsError)):
        return "AWS credentials are missing or incomplete. Check the saved profile."
    if isinstance(error, (sdk.ConnectionError, sdk.ReadTimeoutError, sdk.ConnectionClosedError)):
        return "Could not reach AWS. Check the network connection and regional endpoint."
    if code in regional_preflight.DENIED_CODES or code == "403":
        return f"AWS denied access ({code}). Check the profile's permissions for this operation."
    if code in {
        "Throttling",
        "ThrottlingException",
        "RequestLimitExceeded",
        "TooManyRequestsException",
    }:
        return f"AWS throttled this check ({code}). Wait a moment before checking again."
    return "AWS could not complete this read. Check the profile, Region and original StackSet."


@contextmanager
def checking(profile, scope, operation):
    """Only render local operation names and validated plan identifiers."""
    try:
        yield
    except (sdk.BotoCoreError, sdk.ClientError) as error:
        label = "selected AWS profile"
        if sso_access.is_managed(profile):
            label = sso_access.display_profile(profile)
        elif isinstance(profile, str) and regional_preflight.PROFILE.fullmatch(profile):
            label = f"profile {profile}"
        # Credential resolution can fail before the intended AWS read starts.
        if isinstance(error, sdk.ClientError):
            operation = {
                "AssumeRole": "sts:AssumeRole",
                "GetRoleCredentials": "sso:GetRoleCredentials",
            }.get(error.operation_name, operation)
        login = _login(profile) if regional_preflight.sign_in_expired(error) else None
        message = (
            f"{_reason(error, profile, login)}\n"
            f"  Account {scope['account_id']} · {scope['region']} · {label}\n"
            f"  Failed check · {operation}"
        )
        if login:
            command = shlex.join(["aws", "sso", "login", *login])
            message += f"\n  Sign in again\n    {command}"
        raise StackSetReadError(message, login=login) from None
