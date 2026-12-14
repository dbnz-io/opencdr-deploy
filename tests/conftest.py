"""Keep installer release discovery offline even on a connected developer machine."""

import pytest


@pytest.fixture(autouse=True)
def offline_release_discovery(monkeypatch):
    from opencdr_deploy import guided_member_sso, release_choices

    # Unit tests must never look up the developer's configured logins.
    monkeypatch.setattr(guided_member_sso, "available_sessions", lambda: {})

    def unavailable(*args, **kwargs):
        raise OSError("Offline release discovery")

    monkeypatch.setattr(release_choices, "open_request", unavailable)
