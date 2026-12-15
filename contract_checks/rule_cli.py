"""Offline public command → actual Core review, evaluator and inventory handlers."""

import json
from types import SimpleNamespace

from rule_changes import _client, _install, core, detection_packages

from opencdr_deploy import cli, rule_cli

case_api = core.case_api
journal = core.journal
runtime = core.runtime
empty_review_table = core.empty_review_table


def test_cli_with_interrupted_changes(runtime, empty_review_table, monkeypatch, tmp_path, capsys):
    owner = core.DEPLOYMENT
    service = _client(runtime, monkeypatch, lose=True)
    service.base = "https://example.invalid"
    catalog = detection_packages.catalog()
    _install(runtime, catalog, "aws-essential")
    target = SimpleNamespace(
        name="training",
        mode="core",
        label="Training",
        deployment=owner,
        account=owner["account_id"],
        region=owner["home_region"],
        stage=owner["stage"],
        connect=lambda **options: service,
        actor=lambda api: core.A,
        catalog=lambda: catalog,
        profile="training",
        fleet=None,
        selection_sha256=None,
    )
    monkeypatch.setattr(rule_cli.rule_targets, "discover", lambda *a, **kw: [target])
    monkeypatch.setattr(rule_cli.notifications, "_interactive", lambda: True)
    choices = iter([True, False])
    monkeypatch.setattr(rule_cli.ui, "decide", lambda *a, **kw: next(choices))

    def run(*args):
        capsys.readouterr()
        code = cli.main(["--registry", str(tmp_path / "registry.json"), "rules", *args])
        return code, capsys.readouterr().out

    code, out = run("status")
    assert code == 0 and "11 stored" in out
    args = ("notify", "--off", "--rule", "003_root_console_login")
    code, out = run(*args)
    assert code == 1 and len(service.writes) == 1 and "Stopped" in out
    code, out = run(*args)
    assert code == 1 and len(service.writes) == 1 and "earlier rule review" in out
    monkeypatch.setattr(rule_cli.ui, "decide", lambda *a, **kw: True)
    code, out = run("resume")
    assert code == 0 and len(service.writes) == 4 and "Core verified the saved rules" in out
    assert run("resume")[0] == 1 and len(service.writes) == 4
    code, out = run("install", "--package", "extended")
    assert code == 0 and len(service.writes) == 8
    code, out = run("coverage", "--json")
    assert code == 0
    rows = json.loads(out)["targets"][0]["rules"]
    assert len(rows) == 26
    assert not next(r for r in rows if r["rule_id"] == "003_root_console_login")["notify"]
    assert run("disable", "--rule", "003_root_console_login")[0] == 0
    assert run("enable", "--rule", "003_root_console_login")[0] == 0
    assert run("update")[0] == 0 and len(service.writes) == 16
