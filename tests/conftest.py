"""Keep installer release discovery offline even on a connected developer machine."""

import pytest


@pytest.fixture(autouse=True)
def offline_release_discovery(monkeypatch, tmp_path):
    from opencdr_deploy import (
        catalogue_client,
        guided_member_sso,
        release_choices,
        signed_catalogue,
    )

    # Unit tests must never look up the developer's configured logins.
    monkeypatch.setattr(guided_member_sso, "available_sessions", lambda: {})

    def unavailable(*args, **kwargs):
        raise OSError("Offline release discovery")

    monkeypatch.setattr(release_choices, "open_request", unavailable)
    monkeypatch.setattr(catalogue_client, "open_request", unavailable)
    monkeypatch.setattr(signed_catalogue, "TRUST", tmp_path / "no-official-signer")
