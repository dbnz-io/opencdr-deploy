"""Exercise real key presses and terminal restoration without AWS access."""

import os
import pty
import select
import subprocess
import sys
import termios
import time
from pathlib import Path

import pytest

from opencdr_deploy import guided_wizard as wizard
from opencdr_deploy import terminal_ui
from opencdr_deploy.fleet_api import FleetManagerError


@pytest.mark.parametrize(
    ("multiple", "keys", "expected"),
    [
        (False, b"\x1b[B\r", "2"),
        (False, b"\x1b[A\r", "3"),
        (False, b"\x1b", "/back"),
        (False, b"/exit\r", "/exit"),
        (False, b"\x04", "eof"),
        (True, b" \x1b[B\x1b[B \r", "1 3"),
        (True, b"1,3\r", "1,3"),
        (True, b"+\r", "1 2 3"),
        (True, b"+\x1b[B \r", "1 3"),
        (True, b"+-\r\x1b[B \r", "2"),
        (True, b"all-enabled\r", "all-enabled"),
        (True, b"us-east-1\r", "us-east-1"),
        (False, b"+\r", "+"),
    ],
)
def test_terminal_navigation_and_restore(multiple, keys, expected):
    master, slave = pty.openpty()
    original = termios.tcgetattr(slave)
    script = f"""
from opencdr_deploy.terminal_ui import menu
try:
    result = menu('Choose region', ['north', 'south', 'east'], multiple={multiple})
except EOFError:
    result = 'eof'
print('answer=' + result + '!')
"""
    env = dict(os.environ, TERM="xterm", NO_COLOR="1", PYTHONPATH=str(Path("src").resolve()))
    try:
        with subprocess.Popen(
            [sys.executable, "-c", script], stdin=slave, stdout=slave, stderr=slave, env=env
        ) as process:

            def until(marker):
                output = b""
                end = time.monotonic() + 8
                while marker not in output:
                    if not select.select([master], [], [], max(0, end - time.monotonic()))[0]:
                        pytest.fail(f"Waiting for {marker!r}. Terminal output {output!r}")
                    output += os.read(master, 65536)
                return output

            try:
                initial = until(b"3. east")
                assert b"Choose region" in initial and b"\x1b[1;36m" not in initial
                assert (b"Space Select" in initial) == multiple
                assert (b"+ Select all" in initial and b"- Clear" in initial) == multiple
                os.write(master, keys)
                until(f"answer={expected}!".encode())
                assert process.wait(timeout=3) == 0
                restored = termios.tcgetattr(slave)
                # macOS may set the kernel's pending-input flag after a mode transition.
                for settings in (original, restored):
                    settings[3] &= ~getattr(termios, "PENDIN", 0)
                assert restored == original
            finally:
                if process.poll() is None:
                    process.kill()
    finally:
        os.close(slave)
        os.close(master)


def test_terminal_override_and_color(monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True)
    monkeypatch.setenv("COLUMNS", "80")
    monkeypatch.setenv("TERM", "xterm")
    monkeypatch.delenv("OCDR_SIMPLE_TERMINAL", raising=False)
    monkeypatch.delenv("NO_COLOR", raising=False)
    assert terminal_ui.interactive()
    assert terminal_ui.style("visible", "32") == "\x1b[32mvisible\x1b[0m"
    monkeypatch.setenv("OCDR_SIMPLE_TERMINAL", "1")
    monkeypatch.setenv("NO_COLOR", "1")
    assert not terminal_ui.interactive()
    assert terminal_ui.style("visible", "32") == "visible"
    assert "\x1b" not in terminal_ui.clean("name\x1b[2J")
    monkeypatch.delenv("OCDR_SIMPLE_TERMINAL")
    monkeypatch.setenv("TERM", "dumb")
    assert not terminal_ui.interactive()


@pytest.mark.parametrize("mode", ["color", "no-color", "simple", "dumb", "redirected"])
def test_confirmation_instructions_stay_distinct_without_color(monkeypatch, capsys, mode):
    monkeypatch.setattr(sys.stdout, "isatty", lambda: mode != "redirected")
    monkeypatch.setenv("TERM", "dumb" if mode == "dumb" else "xterm")
    monkeypatch.setenv("COLUMNS", "80")
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.delenv("OCDR_SIMPLE_TERMINAL", raising=False)
    if mode == "no-color":
        monkeypatch.setenv("NO_COLOR", "1")
    if mode == "simple":
        monkeypatch.setenv("OCDR_SIMPLE_TERMINAL", "1")
    phrase = "uninstall 096560879047 us-east-2 prod fleet"
    wizard.confirmation_instructions(phrase, details="inspect every resource", cancel="cancel")
    output = capsys.readouterr().out
    if mode == "color":
        assert f"\033[1;36m    {phrase}\033[0m" in output
    else:
        assert "\033[" not in output
        assert output.splitlines()[:2] == ["  Type exactly:", f"    {phrase}"]
    assert "Type details to inspect every resource. Press Enter to cancel." in output


def test_trust_summary_and_native_review_pinned_on_both_sides(tmp_path, monkeypatch, capsys):
    guide = wizard.guide
    native = guide.private_write(
        tmp_path / "native.json",
        {"steps": [{"api": "aws:operation", "effect": "Delegation covers every OU."}]},
    )
    scope = {
        "organization_id": "o-abcdefghij",
        "management_account_id": "111111111111",
        "management_profile": "management",
        "fleet_account_id": "222222222222",
        "fleet_profile": "security",
    }
    wrapper = guide.private_write(
        tmp_path / "review.json",
        {"scope": scope, "native_plan_sha256": wizard.existing_pin(native)},
    )
    pin = wizard.existing_pin(wrapper)

    def change_native(*_):
        before = capsys.readouterr().out
        assert "Delegation covers every OU" in before
        assert "native_plan_sha256" not in before
        native.write_text("{}")
        return "yes"

    monkeypatch.setattr(wizard, "ask", change_native)
    with pytest.raises(FleetManagerError, match="digest mismatch"):
        wizard.confirm(wrapper, pin, "Review", native_path=native)


def test_details_does_not_approve(tmp_path, monkeypatch, capsys):
    path = wizard.guide.private_write(tmp_path / "review.json", {"mode": "standalone"})
    pin = wizard.existing_pin(path)
    replies = iter(["details", "no"])
    monkeypatch.setattr(wizard, "ask", lambda *_: next(replies))
    with pytest.raises(FleetManagerError, match="No approval"):
        wizard.confirm(path, pin, "Prepare", show_review=False)
    out = capsys.readouterr().out
    assert pin in out and '"mode": "standalone"' in out
