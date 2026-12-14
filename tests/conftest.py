"""Keep installer release discovery offline even on a connected developer machine."""

import pytest


@pytest.fixture(autouse=True)
def offline_release_discovery(monkeypatch):
    from opencdr_deploy import release_choices

    def unavailable(*args, **kwargs):
        raise OSError("Offline release discovery")

    monkeypatch.setattr(release_choices, "open_request", unavailable)
